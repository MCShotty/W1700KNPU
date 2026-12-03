"""Resolve kernel exports between the four pinned driver objects before emulation."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / '2026-12-03-cold-probe'))
from probe_arm import cold, g, l, need

MODULES = (
    (l.RADIO, l.RADIO_PIN, l.TEXT[0], 'mt76_npu_init'),
    (cold.i.BUILD / 'corrected/airoha_npu.ko',
     'b25e74a7abd43348317c1356d74d49fc26919f8a718bbec226470bfc6da20e29',
     l.TEXT[1], 'airoha_npu_wlan_init_session'),
    (l.WIFI, l.WIFI_PIN, l.TEXT[2], 'mt7996_pci_probe'),
    (l.RADIO.parent / 'mt76-connac-lib.ko',
     'd31505522029992b45f9c553f6ad35bc2e61ef1a4f8e180b11ffb32bbb7e9118',
     0x16000000, 'mt76_connac_init_tx_queues'),
)


def symbols(path):
    with path.open('rb') as f:
        elf = l.ELFFile(f)
        return [(s.name, s['st_shndx'], s['st_value'])
                for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name]


def make(folder, modules=MODULES):
    deps, owners = {}, {}
    for path, pin, _, _ in modules:
        g.j.checked(path, pin)
        with path.open('rb') as f:
            elf = l.ELFFile(f)
            need((elf['e_machine'], elf['e_type']) == ('EM_AARCH64', 'ET_REL'), str(path))
        rows = symbols(path)
        deps[path] = {name for name, idx, _ in rows if idx == 'SHN_UNDEF'}
        for name, _, _ in rows:
            if name.startswith('__ksymtab_'):
                export = name[len('__ksymtab_'):]
                need(export not in owners, 'Duplicate kernel export: '+export)
                owners[export] = path

    hooks = {n: l.SERV+16*i for i, n in enumerate(sorted(set.union(*deps.values())))}
    need(len(hooks)*16 <= 0x10000, 'Too many external symbols')
    # The cache pointer array is data, not a callable kernel-service slot.
    hooks['kmalloc_caches'] = 0x18000000
    outputs = [folder/(p.stem+'.elf') for p, *_ in modules]
    resolved = dict(hooks)
    for phase in range(2):
        found = {}
        for (path, _, base, entry), out in zip(modules, outputs):
            # Pass one supplies only symbol addresses. Pass two binds the exports;
            # GNU ld performs all call, ADRP, data and table relocations itself.
            argv = ['aarch64-linux-gnu-ld', '--no-relax', '-Ttext-segment='+hex(base-65536),
                    '-Ttext='+hex(base), '-e', entry]
            argv.extend('--defsym='+n+'='+hex(resolved[n]) for n in sorted(deps[path]))
            subprocess.run([*argv, '-o', out, path], check=True, capture_output=True, timeout=60)
            for n, idx, value in symbols(out):
                if idx not in ('SHN_UNDEF', 'SHN_ABS') and owners.get(n) == path and n in hooks:
                    need(base-65536 <= value < base+0x800000, 'Misplaced export: '+n)
                    found[n] = value
        need(found.keys() == hooks.keys() & owners.keys(), 'Missing selected native export')
        if phase:
            need(all(resolved[n] == v for n, v in found.items()), 'Unstable second link')
        resolved.update(found)
    kernel = {n: v for n, v in hooks.items() if n not in found}
    for n in ('mt76_alloc_device', 'mt76_init_queue', 'mt76_connac_init_tx_queues',
              'mt76_npu_init', 'mt76_npu_rx_queue_init', 'airoha_npu_get',
              'airoha_npu_wlan_alloc_queue_mem'):
        need(n in found and n not in kernel, 'Expected a native cross-module binding for '+n)
    return outputs, kernel, found
