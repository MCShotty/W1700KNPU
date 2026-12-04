"""Inventory statically resolved barrier transfers in the final selected RV32 image."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SCRATCH = ROOT / '.local/npu-build-scratch/native-c2'
PAIR = SCRATCH / 'dec03-r38728-cold-probe/pair-main-a/logical/checked-pair'
ORIG = SCRATCH / 'dec03-e5a5-audit/selected-world/current-pair-a/originals/en7581_MT7996_npu_rv32.bin'
MANIFEST = 'c624bd8660f06d0f79aea38aebcd7aca5df01421059e732798b743f6bd7bc2c8'
CONTROL = ('record_drain', 'prepare', 'release', 'arm')
WATCH = (*CONTROL, 'reclaimable', 'poll', 'refreshed', 'workers_parked')
INSN = re.compile(r'^\s*([0-9a-f]+):\s+[0-9a-f]+\s+([a-z][a-z0-9.]*)\s+(.+)$')
BRANCH = {'jal', 'jalr', 'c.j', 'c.jal', 'beq', 'bne', 'blt', 'bge', 'bltu', 'bgeu', 'c.beqz', 'c.bnez'}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def read_edges(disasm, targets):
    found = []
    for line in disasm.splitlines():
        m = INSN.match(line)
        if not m or m[2] not in BRANCH:
            continue
        # GNU prints an absolute target on direct branches and a comment on
        # statically recovered jalr targets. Never guess the target of a register.
        arg = m[3]
        if m[2] == 'jalr':
            if '#' not in arg:
                continue
            arg = arg.partition('#')[2]
        operand = re.search(r'(?:^|[,\s])0x([0-9a-f]+)(?=\s|$)', arg)
        if operand and (dst := int(operand[1], 16)) in targets:
            found.append((int(m[1], 16), m[2], targets[dst]))
    return found


def audit():
    raw = (PAIR / 'manifest.json').read_bytes()
    need(sha256(raw).hexdigest() == MANIFEST, 'Wrong selected pair manifest')
    manifest = json.loads(raw)
    code, data, stock = ((PAIR / 'CODE.bin').read_bytes(), (PAIR / 'DATA.bin').read_bytes(), ORIG.read_bytes())
    for blob, pin in ((code, manifest['code']['sha256']), (data, manifest['data']['sha256']),
                      (stock, manifest['original']['code_sha256'])):
        need(sha256(blob).hexdigest() == pin, 'Changed image input')
    base = manifest['code']['base']
    symbols = {}
    for component in ('base', 'cold-rings'):
        path = PAIR / ('components/base-rv.elf' if component == 'base' else 'cold-ring-gate.elf')
        need(sha256(path.read_bytes()).hexdigest() == manifest['components'][component]['sha256'], 'Wrong linked symbols')
        with path.open('rb') as fd:
            e = ELFFile(fd)
            for s in e.get_section_by_name('.symtab').iter_symbols():
                if s.name == 'w1700k_cold_ring_irq_window' or (s.name and
                        s['st_info']['type'] == 'STT_FUNC' and s['st_size']):
                    symbols[s.name] = (s['st_value'], s['st_size'])
    targets = {symbols['npu_barrier_' + n][0]: n for n in WATCH}
    gate = symbols['w1700k_cold_ring_irq_window'][0]
    spans = [('stock-prefix', base, base + len(stock))]
    spans.extend((s['component'] + ':' + s['section'], s['start'], s['end'])
                 for s in manifest['sections'] if s['flags'] & 4)
    spans.sort(key=lambda r: r[1])
    need(all(a < b <= base + len(code) and (not i or spans[i - 1][2] <= a)
             for i, (_, a, b) in enumerate(spans)), 'Overlapping or invalid executable regions')
    edges = {n: [] for n in WATCH}
    for section, a, b in spans:
        listing = subprocess.check_output(['riscv64-linux-gnu-objdump', '-D', '-b', 'binary', '-m', 'riscv:rv32',
            '-M', 'no-aliases', '--adjust-vma=' + hex(base), '--start-address=' + hex(a), '--stop-address=' + hex(b),
            PAIR / 'CODE.bin'], text=True, timeout=30)
        for site, op, target in read_edges(listing, targets):
            owners = [name for name, (start, size) in symbols.items() if start <= site < start + size]
            edges[target].append(dict(site=site, op=op, section=section, symbol=sorted(owners)))
    need(all(edges[n] for n in ('poll', 'refreshed', 'reclaimable')) and
         any(r['section'] == 'cold-rings:.cold_ring' for r in edges['poll']), 'No positive worker-gate control')
    # Search all byte positions. Report counts, not the contents of private images.
    targets_by_name = {n: a for a, n in targets.items()}
    pointers = {n: {label: blob.count(a.to_bytes(4, 'little')) for label, blob in (('code', code), ('data', data))}
                for n, a in targets_by_name.items()}
    hooked = {n: [v['site'] for v in manifest['hooks'] if v.get('target') == a] for n, a in targets_by_name.items()}
    return dict(manifest=MANIFEST, code=manifest['code']['sha256'], data=manifest['data']['sha256'],
                stock_prefix_bytes=len(stock), executable_regions=len(spans), irq_window=gate,
                symbols=targets_by_name, resolved=edges, hook_targets=hooked, literal_pointers=pointers,
                unresolved_indirect_edges_excluded=True, physical_drain_observed=False)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--write', action='store_true')
    parsed = ap.parse_args()
    result = json.dumps(audit(), sort_keys=True, indent=2) + '\n'
    if parsed.write:
        (HERE / 'ACTIVATION.json').write_text(result)
    else:
        print(result, end='')
