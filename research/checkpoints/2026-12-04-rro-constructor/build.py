"""Rebuild the pinned kernel object and expose only its private RRO constructor."""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MT = ROOT / '.local/npu-build-scratch/native-c2/dec03-e5a5-tx3-audit/radio/mt76'
PINS = {'init.c':'996e02c46e162e3c0c17c5db586b4ddfb65edbb12e76bb4e39d31ecf49b74512',
        '.init.o.cmd':'b865bcdbfa6231a62bf34cacfdf599d83b407516db29ae7f4bf728c86fda3b14',
        'init.o':'b76eaa87aa35770b674a8fa2c194655ed4274156ebe9faaf534e5d281ccb01c3',
        'mt7996e.ko':'1499984eba34da20010c9e46c40b01dc92cf04a7bd7be2972a8ee279883add57'}
LAYOUT = {'ba':'offsetof(struct mt7996_dev, wed_rro.ba_bitmap[0].ptr)',
          'elem':'offsetof(struct mt7996_dev, wed_rro.addr_elem[0].ptr)',
          'msdu':'offsetof(struct mt7996_dev, wed_rro.msdu_pg[0].ptr)',
          'session':'offsetof(struct mt7996_dev, wed_rro.session.ptr)',
          'stride':'sizeof(((struct mt7996_dev *)0)->wed_rro.addr_elem[0])',
          'dma_offset':'offsetof(struct mt7996_dev, wed_rro.addr_elem[0].phy_addr) - offsetof(struct mt7996_dev, wed_rro.addr_elem[0].ptr)',
          'tx':'offsetof(struct mt7996_dev, npu_txd_addr)',
          'owner':'offsetof(struct mt7996_dev, npu_rro_owned)',
          'reset_owner':'offsetof(struct mt7996_dev, wed_rro.reset_owner)',
          'q':'offsetof(struct mt7996_dev, mt76.q_rx)',
          'qs':'sizeof(struct mt76_queue)',
          'mode':'offsetof(struct mt7996_dev, mt76.hwrro_mode)'}


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def image(path):
    with path.open('rb') as f:
        e = ELFFile(f)
        need((e['e_machine'], e['e_type']) == ('EM_AARCH64','ET_REL'), 'Not an ARM64 relocatable')
        sections, relocs = {}, {}
        for s in e.iter_sections():
            if s['sh_flags'] & 2:
                sections[s.name] = [s['sh_type'],s['sh_flags'],s['sh_addralign'],s['sh_size'],
                                    digest(s.data()) if s['sh_type'] != 'SHT_NOBITS' else None]
            if isinstance(s, RelocationSection) and e.get_section(s['sh_info'])['sh_flags'] & 2:
                sy = e.get_section(s['sh_link']); rows = []
                for rel in s.iter_relocations():
                    sym = sy.get_symbol(rel['r_info_sym'])
                    idx = sym['st_shndx']
                    name = e.get_section(idx).name if isinstance(idx,int) else idx
                    rows.append([rel['r_offset'],rel['r_info_type'],sym.name,name,sym['st_value'],rel['r_addend']])
                relocs[s.name] = rows
        return sections, relocs


def build(out):
    for name,pin in PINS.items():
        need(digest((MT/'mt7996'/name).read_bytes()) == pin, 'Selected input changed: '+name)
    args = shlex.split((MT/'mt7996/.init.o.cmd').read_text().splitlines()[0].split(' := ',1)[1])
    need(args[-4:] == ['-c','-o','mt7996/init.o','mt7996/init.c'], 'Unexpected kernel command')
    opts = [x for x in args[:-4] if not x.startswith('-Wp,-MMD,')]
    need(len(opts) == len(args)-5, 'Missing unique dependency-output option')
    src = (MT/'mt7996/init.c').read_text()
    def cut(a,b):
        need(src.count(a)==src.count(b)==1 and src.index(a)<src.index(b),'Ambiguous source boundaries')
        return src[src.index(a):src.index(b)]
    body = cut('static int mt7996_wed_rro_alloc(', 'static void mt7996_wed_rro_free(')
    wrapper = (cut('// SPDX-License-Identifier:', 'static const struct ieee80211_iface_limit if_limits_global') + body +
               'int w1700k_v3_constructor(struct mt7996_dev *dev);\n'
               'int w1700k_v3_constructor(struct mt7996_dev *dev) { return mt7996_wed_rro_init(dev); }\n'
               'const u32 w1700k_rro_layout[] = {\n' + ',\n'.join(LAYOUT.values())+'\n};\n')
    with tempfile.TemporaryDirectory() as temp:
        d = Path(temp); obj = d/'init.o'; c = d/'constructor.c'
        subprocess.run([*opts,'-c','-o',obj,'mt7996/init.c'],cwd=MT,check=True,timeout=120)
        expected=image(MT/'mt7996/init.o'); rebuilt=image(obj)
        need(expected==rebuilt, 'Original allocated sections or relocations did not reproduce')
        c.write_text(wrapper)
        cmd=[*opts,'-g0','-iquote',str(MT/'mt7996'),'-c','-o',obj,c]
        subprocess.run(cmd,cwd=MT,check=True,timeout=120); first=obj.read_bytes()
        subprocess.run(cmd,cwd=MT,check=True,timeout=120); need(obj.read_bytes()==first,'Unstable wrapper')
        with obj.open('rb') as f:
            e=ELFFile(f); sy=e.get_section_by_name('.symtab')
            sym,=sy.get_symbol_by_name('w1700k_rro_layout')
            raw=e.get_section(sym['st_shndx']).data()[sym['st_value']:sym['st_value']+sym['st_size']]
            need(len(raw)==4*len(LAYOUT),'Layout table truncated')
            layout=dict(zip(LAYOUT,[int.from_bytes(raw[i:i+4],'little') for i in range(0,len(raw),4)]))
            imports=sorted(s.name for s in sy.iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF')
        out.mkdir(exist_ok=True)
        (out/'constructor.o').write_bytes(first)
        report=dict(pins=PINS,source_slice=digest(body.encode()),object=digest(first),layout=layout,
                    imports=imports,reproduced_sections=len(expected[0]),
                    reproduced_relocations=sum(map(len,expected[1].values())),
                    original_text=expected[0]['.text'][-1])
        (out/'build.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        return report


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('out',type=Path)
    print(json.dumps(build(p.parse_args().out),indent=2))
