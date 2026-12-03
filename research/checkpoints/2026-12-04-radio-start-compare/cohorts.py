"""Load only the two previously measured MT7996 driver cohorts for offline comparison."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRE = HERE.parent / '2026-12-04-radio-ready-unwind'
sys.path.insert(0, str(PRE))
from historical import MT, member, need

OLD = ROOT / '.local/merge-nonoc-20260923/preflash-20260923/rootfs/lib/modules/6.18.52'
R4 = ROOT / '.local/maintenance-disk-20261204/fwdl-retirement/core-a/mt76.ko'
EVIDENCE = '75361d045132a7016674d1a20a4870f9c6852e9e6715796497a056fbae5ab846'
NAMES = ('mt76.ko', 'mt76-connac-lib.ko', 'mt7996e.ko')
BASES = (0x11000000, 0x12000000, 0x15000000)
SERV, END = 0x13000000, 0x14000000


def digest(b):
    return sha256(b).hexdigest()


def historical_topology():
    # Return only driver roles, link capabilities and firmware version, never the raw capture.
    b=(ROOT/'.local/flash-20260923/serial-boot.log').read_bytes()
    need(digest(b)=='dbf0ca19f61743b92c88d68fcf94639ebd097f0192258f19280d52be04f53ab5','Wrong old boot')
    b=b.replace(b'\0',b'')
    ids=re.findall(rb'pci (000[02]:01:00\.0): \[14c3:(799[01])\]',b)
    need(dict(ids)=={b'0000:01:00.0':b'7990',b'0002:01:00.0':b'7991'},'Different board topology')
    tags=[b'mt7996e_hif 0002:01:00.0: enabling device',b'mt7996e 0000:01:00.0: enabling device',
          b'mt7996e 0000:01:00.0: WM Firmware Version',b'mt7996e 0000:01:00.0: DSP Firmware Version',
          b'mt7996e 0000:01:00.0: WA Firmware Version',b'mt7996e 0000:01:00.0: NPU version: 0.1111']
    need(all(b.count(t)==1 for t in tags) and [b.index(t) for t in tags]==sorted(b.index(t) for t in tags),
         'Wrong old enable/version sequence')
    need(b'pci 0002:01:00.0: 4.000 Gb/s available PCIe bandwidth, limited by 5.0 GT/s PCIe x1 link' in b,
         'Missing negotiated secondary link')
    return dict(primary='14c3:7990',companion='14c3:7991',companion_enabled_before_primary=True,
                companion_link='5.0 GT/s x1',legacy_npu_version='0.1111',recognition_register_captured=False)

def inputs():
    previous = (PRE/'EVIDENCE.json').read_bytes()
    need(digest(previous) == EVIDENCE, 'Wrong native unwind predecessor')
    ref = json.loads(previous)
    boot = json.loads((HERE.parent/'2026-09-23-nonoc-flash/summary.json').read_bytes())
    need(ref['historical']['fit'] == boot['image_sha256'] and boot['fit_readback_matches']
         and digest((ROOT/'firmware/source-lock.json').read_bytes()) == ref['source_lock'], 'Wrong source lock or FIT')
    sets = {'old': tuple(OLD/n for n in NAMES), 'current': (R4, MT/NAMES[1], MT/'mt7996'/NAMES[2])}
    for name, old, new in zip(NAMES, sets['old'], sets['current'], strict=True):
        raw = member('lib/modules/6.18.52/'+name)
        need(old.read_bytes() == raw and digest(raw) == boot['installed_module_sha256'][name]
             and digest(new.read_bytes()) == ref['modules'][name], 'Unverified module: '+name)
    files = {}
    for n, item in ref['historical']['files'].items():
        raw = (MT/'firmware/mt7996'/n).read_bytes()
        need(raw == member('lib/firmware/mediatek/mt7996/'+n) and digest(raw) == item['sha256'], 'Wrong radio image')
        files['mediatek/mt7996/'+n] = raw
    return sets, files


def link(folder, modules):
    extern, owners = {}, {}
    for mod, base in zip(modules, BASES, strict=True):
        with mod.open('rb') as f:
            elf = ELFFile(f)
            need((elf['e_machine'], elf['e_type']) == ('EM_AARCH64','ET_REL'), 'Not a selected AArch64 module')
            syms = list(elf.get_section_by_name('.symtab').iter_symbols())
            extern[mod] = {s.name for s in syms if s.name and s['st_shndx'] == 'SHN_UNDEF'}
            strings = elf.get_section_by_name('__ksymtab_strings')
            need(strings or mod.name == 'mt7996e.ko', 'Missing provider export names')
            exports = set(strings.data().decode('ascii').split('\0')) if strings else set()
            for s in syms:
                if s.name in exports and s.name and s['st_shndx'] == elf.get_section_index('.text'):
                    need(s.name not in owners, 'Duplicate driver export '+s.name)
                    owners[s.name] = mod
    addrs = {n: SERV+16*i for i,n in enumerate(sorted(set.union(*extern.values())))}
    hooks = {n:a for n,a in addrs.items() if n not in owners}
    need(len(addrs)*16 < 65536, 'Unexpected external symbol count')
    result = [folder/(mod.stem+'.elf') for mod in modules]
    # Stripped modules may place local text subsections before their main body.
    # Resolve named exports from the actual first link, then check the final link.
    for phase in range(2):
        native = {}
        for mod, base, out in zip(modules, BASES, result, strict=True):
            subprocess.run(['aarch64-linux-gnu-ld', '--no-relax', '-Ttext-segment='+hex(base-65536),
                            '-Ttext='+hex(base), '-e', hex(base),
                            *['--defsym='+n+'='+hex(addrs[n]) for n in sorted(extern[mod])],
                            '-o', out, mod], check=True, capture_output=True, timeout=45)
            with out.open('rb') as f:
                e = ELFFile(f)
                need(e.get_section_by_name('.text')['sh_addr'] == base, 'Unexpected text segment')
                native.update({s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()
                               if owners.get(s.name) == mod and s['st_info']['type'] == 'STT_FUNC'
                               and isinstance(s['st_shndx'],int)})
        need(native.keys() == owners.keys() and (not phase or all(addrs[n] == a for n,a in native.items())),
             'Missing or unstable native exports')
        addrs.update(native)
    for n in ('mt76_alloc_device','mt76_npu_init','mt76_mmio_init','____mt76_poll_msec','__mt76_mcu_send_firmware',
              'mt76_connac_mcu_start_firmware','mt76_mcu_send_and_get_msg'):
        need(n in native, 'Missing native export '+n)
    return result, hooks
