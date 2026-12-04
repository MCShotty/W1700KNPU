"""Find direct statically resolvable references in the selected RV32 image; never infer all indirect calls."""
import argparse
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
from elftools.elf.elffile import ELFFile
from cold_build import HERE,ROOT,image,parent,need,get,digest,sha
from cold_views import inputs

LIST=ROOT/'research/checkpoints/2026-09-05-npu-reset/ghidra-current-rv32-concurrent-final/en7581_MT7996_npu_rv32.bin.txt'
LIST_SHA='08b3cf7e1da9a7e2ce39a184bedb74e271397be4425707070764de5f86059a5e'
CONTROL=('npu_barrier_record_drain','npu_barrier_prepare','npu_barrier_release','npu_barrier_arm','npu_admission_open','npu_admission_retire_irq')
CHECK=('npu_barrier_poll','npu_admission_idle','npu_barrier_stop','npu_admission_control','npu_control_v2_dispatch','w1700k_cold_ring_gate')


def signed(v,n):return (v^(1<<(n-1)))-(1<<(n-1))


def transfer(pc,w,size,previous=None):
    if size==4 and w&127==0x6f:
        imm=(w>>31)<<20|(w&0xff000)|(w>>20&1)<<11|(w>>21&1023)<<1
        return (pc+signed(imm,21))&0xffffffff,'jal'
    if size==2 and w&0xe003 in (0xa001,0x2001):
        imm=((w>>12&1)<<11|(w>>11&1)<<4|(w>>9&3)<<8|(w>>8&1)<<10|(w>>7&1)<<6|
             (w>>6&1)<<7|(w>>3&7)<<1|(w>>2&1)<<5)
        return (pc+signed(imm,12))&0xffffffff,'c.j' if w&0xe000==0xa000 else 'c.jal'
    if size==4 and w&0x707f==0x67 and previous is not None:
        addr,bits=previous;reg=w>>15&31
        if addr==pc-4 and reg and (bits>>7&31)==reg and bits&127 in (0x17,0x37):
            base=(addr if bits&127==0x17 else 0)+(bits&0xfffff000)
            return (base+signed(w>>20,12))&0xfffffffe,'adjacent-auipc/jalr' if bits&127==0x17 else 'adjacent-lui/jalr'
    return None


def inputs_and_sites(code,m,raw):
    entries={};owners={};components={};inventory=[]
    def code_at(p,n):return code[p-image.CODE:p-image.CODE+n]
    def add(p,owner):
        need(image.CODE<=p and p+2<=image.CODE+len(code) and not p&1,'Instruction outside CODE')
        entries[p]=int.from_bytes(code_at(p,2),'little');owners[p]=owner
    need(sha(LIST)==LIST_SHA,'Not the anchored RV32 procedure listing')
    name=None
    for line in LIST.read_text().splitlines():
        if line.startswith('FUNCTION '):name=line.split(' @ ',1)[0].removeprefix('FUNCTION ')
        elif line.startswith('ram:'):
            match=re.match(r'ram:([0-9a-f]{8})\s+',line)
            if match:add(int(match[1],16),'native:'+str(name))
    def parcels(lo,hi,owner):
        p=lo
        while p<hi:
            add(p,owner);w=entries[p];need(w&31!=31,'Unsupported parcel length')
            p+=4 if w&3==3 else 2
        need(p==hi,'Truncated executable interval')
    for hook in m['hooks']:
        lo=hook['site'];blob=bytes.fromhex(hook['after']);hi=lo+len(blob)
        if lo<image.CODE or hi>image.CODE+len(code):continue
        need(code_at(lo,len(blob))==blob,'Different selected native hook')
        for p in range(lo,hi,2):entries.pop(p,None);owners.pop(p,None)
        parcels(lo,hi,'hook:'+(hook['symbol'] or hex(lo)))
    for sec in m['sections']:
        if not sec['flags']&4:continue
        lo,hi=sec['start'],sec['end'];need(image.CODE<=lo<hi<=image.CODE+len(code),'Executable section outside CODE')
        need(digest(code_at(lo,hi-lo))==sec['sha256'],'Different executable section '+sec['section'])
        parcels(lo,hi,sec['component']+':'+sec['section']);inventory.append((lo,hi))
        item=m['components'][sec['component']];path=raw/Path(item['path']).relative_to(parent.i['LOGICAL'])
        if path not in components:
            need(sha(path)==item['sha256'],'Component ELF mismatch')
            with path.open('rb') as fd:
                elf=ELFFile(fd);table=elf.get_section_by_name('.symtab')
                components[path]=[(s.name,s['st_value'],s['st_size'],elf.get_section(s['st_shndx']).name)
                                  for s in table.iter_symbols() if s.name and s['st_info']['type']=='STT_FUNC' and s['st_size']
                                  and isinstance(s['st_shndx'],int)]
        for func,addr,size,section in components[path]:
            if section==sec['section'] and lo<=addr<addr+size<=hi:
                for p in range(addr,addr+size,2):
                    if p in entries:owners[p]=sec['component']+':'+func
    return entries,owners,inventory


def run(cache):
    selected,_=inputs(cache);code=selected[0];raw=parent.i['RAW'];manifest=raw/'manifest.json';m=get(manifest)
    need(sha(manifest)=='52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54' and
         digest(code)==m['code']['sha256'],'Wrong selected image or map')
    entries,owners,regions=inputs_and_sites(code,m,raw)
    f=raw/'cold-ring-gate.elf'
    with f.open('rb') as fd:
        es=ELFFile(fd);t=es.get_section_by_name('.symtab')
        targets={s['st_value']:n for n in (*CONTROL,*CHECK) for s in t.get_symbol_by_name(n) or []}
    need(len(targets)==len(CONTROL)+len(CHECK),'Missing independent linked addresses')
    edges=defaultdict(list);routes=Counter()
    for p,h in entries.items():
        k=p-image.CODE;n=4 if h&3==3 else 2;w=int.from_bytes(code[k:k+n],'little');prev=None
        if entries.get(p-4,0)&3==3:prev=(p-4,int.from_bytes(code[k-4:k],'little'))
        target=transfer(p,w,n,prev)
        if target:
            addr,kind=target;routes[kind]+=1
            if addr in targets:edges[targets[addr]].append(dict(site=p,kind=kind,source=owners[p]))
    for v in edges.values():v.sort(key=lambda x:x['site'])
    need(any(r['site']==0x8400e37a for r in edges['w1700k_cold_ring_gate']) and len(edges['npu_barrier_poll'])>=8,
         'Positive controls for selected control-flow scan missing')
    return dict(selected_code=digest(code),selected_manifest=sha(manifest),listed_native_source=LIST_SHA,decoded_starts=len(entries),
                counted_transfers=dict(routes),overlay_exec_sections=len(regions),manifest_hooks=len(m['hooks']),
                results={n:dict(address=a,direct_sites=edges[n]) for a,n in targets.items()},
                limits='Listed native instruction starts plus selected executable sections and native patch intervals. Direct PC-relative jumps and adjacent AUIPC/LUI+JALR only. No proof excluding computed indirect calls, arbitrary memory writes, or a hardware actor.')


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--cache');a.add_argument('--write',action='store_true');o=a.parse_args()
    r=run(o.cache);s=json.dumps(r,indent=2,sort_keys=True)+'\n';p=HERE/'CONTROL_EDGES.json'
    if o.write:p.write_text(s)
    else:need(p.read_bytes()==s.encode(),'Different selected direct-edge inventory')
    print(r['decoded_starts'],{n:len(r['results'][n]['direct_sites']) for n in CONTROL})
