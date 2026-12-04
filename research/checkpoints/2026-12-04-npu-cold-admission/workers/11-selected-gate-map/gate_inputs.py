"""Bind only existing loader publications and their local assembly evidence."""
import hashlib
import io
import stat
from pathlib import Path
from dataclasses import dataclass

from gate_rv import Image, need

CODE, SRAM = 0x84000000, 0x3e900000
CODE_LIMIT, DATA_LIMIT = 0x200000, 0x10000
STOCK_CODE_BYTES, STOCK_DATA_BYTES = 122336, 3084
STOCK_CODE_SHA = 'e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643'
STOCK_DATA_SHA = '61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1'
# s5: loader.rows.{parent,candidate}.{copied,runtime_data}, in s4's order.
PINS = (
    ('selected', '3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b',
     '63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6'),
    ('primary', '9abef96dc13eb115d31989f3c363b54bae2d818941f16eb4724f204c7338e47b',
     '8de9d1fa3a0254a14f7e28a29d7cd2bc2b08041f344a867985f73248c30c896b'),
)
SITE, COLD, STOCK_RING = 0x8400e37a, 0x84047000, 0x8400f832
BEFORE, AFTER = 'ef10804b', 'ef807348'
GATE = 'w1700k_cold_ring_gate'
EXTERNAL = {'npu_barrier_poll', 'npu_admission_idle', 'npu_admission_fail', 'memcpy'}


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def read_local(path, max_bytes):
    p = Path(path)
    st = p.stat()
    need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= max_bytes, f'not a bounded regular file: {p}')
    with p.open('rb') as f:
        raw = f.read(max_bytes + 1)
    need(len(raw) == st.st_size, f'file size changed while reading: {p}')
    return raw


def cache_views(cache):
    """Same existing cache layout as s4; no publication, build or guest import."""
    return tuple(tuple(read_local(Path(cache) / name / file, lim)
                       for file, lim in (('CODE', CODE_LIMIT), ('DATA', DATA_LIMIT)))
                 for name, _, _ in PINS)


def extent(blob, base):
    return {'start': base, 'end_exclusive': base + len(blob), 'bytes': len(blob), 'sha256': sha(blob)}


def bind_views(views):
    need(len(views) == len(PINS), 'expected (selected, primary) loader publications')
    proof = {}
    for pair, (name, code_pin, data_pin) in zip(views, PINS, strict=True):
        need(len(pair) == 2, f'{name}: expected (CODE, runtime DATA)')
        proof[name] = {}
        for blob, unit, base, low, high, pin in (
            (pair[0], 'CODE', CODE, COLD + 2 - CODE, CODE_LIMIT, code_pin),
            (pair[1], 'runtime_DATA', SRAM, STOCK_DATA_BYTES, DATA_LIMIT, data_pin),
        ):
            need(isinstance(blob, bytes) and low <= len(blob) <= high, f'{name} {unit} extent')
            row = extent(blob, base)
            need(row['sha256'] == pin, f'{name} {unit} SHA-256')
            proof[name][unit] = row
    return proof


def stock_projection(selected, manifest):
    """s6-style inverse projection of the stock CODE prefix, only in memory.

    The exact stock digest (not the manifest) authenticates the result. This
    cannot make, amend, or authenticate a loadable CODE/DATA pair.
    """
    need(manifest['format'] == 'w1700k-npu-pair-v2' and manifest['original']['code_sha256'] == STOCK_CODE_SHA
         and manifest['original']['data_sha256'] == STOCK_DATA_SHA, 'selected manifest format/original pins')
    row = manifest['code']
    need((row['base'], row['bytes'], row['sha256']) == (CODE, len(selected.data), sha(selected.data)),
         'selected manifest CODE SHA/extent')
    cold = [h for h in manifest['hooks'] if h['site'] == SITE]
    need(len(cold) == 1 and all(cold[0].get(k) == v for k, v in dict(
         before=BEFORE, after=AFTER, rd=1, target=COLD, component='cold-rings', symbol=GATE).items()),
         'selected manifest cold-ring hook')
    stock = bytearray(selected.read(CODE, STOCK_CODE_BYTES))
    spans = []
    for edit in manifest['hooks'] + manifest['edits']:
        pc = edit['site']
        before, after = bytes.fromhex(edit['before']), bytes.fromhex(edit['after'])
        n = len(before)
        need(n == len(after) and n in (4, 6) and not pc & 1 and CODE <= pc <= CODE + len(stock) - n,
             'stock projection patch extent')
        need(not any(a < pc + n and pc < b for a, b in spans), 'stock projection patch overlap')
        need(selected.read(pc, n) == after, f'stock projection readback at {pc:#x}')
        spans.append((pc, pc + n))
        stock[pc - CODE:pc - CODE + n] = before
    need(len(stock) == STOCK_CODE_BYTES and sha(stock) == STOCK_CODE_SHA, 'stock projection SHA/extent')
    return Image(bytes(stock), CODE)


def section_bytes(selected, primary, row):
    start, end = row['start'], row['end']
    need(type(start) is int and type(end) is int and start == COLD and start < end <= COLD + 4096
         and not (start | end) & 1 and row['flags'] == 6 and row['zero_fill'] is False,
         '.cold_ring manifest extent/flags')
    a, b = (img.read(start, end - start) for img in (selected, primary))
    need(sha(a) == row['sha256'], '.cold_ring manifest section SHA-256')
    need(a == b, '.cold_ring selected/primary readback differs')
    return a


@dataclass(frozen=True)
class Gate:
    code: Image
    funcs: dict  # role -> (exact ELF name, start, end)
    externals: dict  # role -> linked address
    proof: dict


def bind_gate(selected, primary, manifest, elf_bytes):
    from elftools.elf.elffile import ELFFile

    rows = [r for r in manifest['sections'] if (r['component'], r['section']) == ('cold-rings', '.cold_ring')]
    need(len(rows) == 1, 'expected one selected .cold_ring manifest row')
    row, = rows
    body = section_bytes(selected, primary, row)
    elf_sha = sha(elf_bytes)
    need(elf_sha == manifest['components']['cold-rings']['sha256'], 'cold-ring ELF SHA-256 vs manifest')
    elf = ELFFile(io.BytesIO(elf_bytes))
    need(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_RISCV'
         and elf['e_type'] == 'ET_EXEC', 'expected linked little-endian RV32 ELF')
    for sec in elf.iter_sections():
        if sec['sh_type'] in ('SHT_REL', 'SHT_RELA'):
            need(not sec.num_relocations(), 'cold-ring unresolved relocations')
    secs = [(i, s) for i, s in enumerate(elf.iter_sections()) if s.name == '.cold_ring']
    need(len(secs) == 1, 'expected one ELF .cold_ring')
    idx, sec = secs[0]
    off = sec['sh_offset']
    need((sec['sh_type'], sec['sh_flags'], sec['sh_addr'], sec['sh_size']) == ('SHT_PROGBITS', 6, COLD, len(body))
         and 0 <= off <= len(elf_bytes) - len(body), 'ELF .cold_ring extent/flags')
    need(elf_bytes[off:off + len(body)] == body, 'ELF .cold_ring != checked CODE readback')

    symtab = elf.get_section_by_name('.symtab')
    need(symtab is not None and symtab['sh_type'] == 'SHT_SYMTAB', 'cold-ring ELF missing .symtab')
    roles = {GATE, 'sample', 'publish', 'bound', 'valid', 'same', 'irq_window'}
    funcs, externals = {}, {}
    for s in symtab.iter_symbols():
        n, sh, pc = s.name, s['st_shndx'], s['st_value']
        need(not n or sh != 'SHN_UNDEF', 'cold-ring undefined ELF symbol')
        if n in EXTERNAL:
            need(n not in externals and not pc & 1, f'bad linked helper {n}')
            for img in (selected, primary):
                img.read(pc, 2)
            externals[n] = pc
        if sh == idx and s['st_info']['type'] == 'STT_FUNC' and n.split('.', 1)[0] in roles:
            key = n.split('.', 1)[0]
            end = pc + s['st_size']
            need(key not in funcs and COLD <= pc < end <= COLD + len(body) and not (pc | end) & 1,
                 f'ambiguous/out-of-section ELF function {n}')
            funcs[key] = (n, pc, end)
    need({GATE, 'sample', 'publish'} <= funcs.keys() and funcs[GATE][:2] == (GATE, COLD),
         'missing gate/sample/publish or wrong gate entry')
    spans = sorted((pc, end) for _, pc, end in funcs.values())
    need(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), 'cold-ring symbol overlap')
    code = Image(body, COLD)
    return Gate(code, funcs, externals, {
        'elf': {'bytes': len(elf_bytes), 'sha256': elf_sha, 'section_file_offset': off},
        'section': extent(body, COLD),
        'functions': {k: dict(symbol=n, **extent(code.read(a, b - a), a)) for k, (n, a, b) in funcs.items()},
    })
