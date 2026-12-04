"""Join native read-only barrier predicates, mailbox status masks and the original 339 owner samples."""
import argparse
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_MEM_READ, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import riscv_const as rv

from capture_gate import HERE, ORDER, owner, get, need, sha
from cold_views import inputs
from status_evidence import CODE, SCR, STACK, STOP, REG

NAMES=('npu_barrier_workers_parked','npu_barrier_reclaimable')
DOMAINS=('INGRESS','COPY','PPE_TUNNEL','WIFI_DMA','IRQ_PUBLICATION')


def functions():
    raw=owner.I['RAW'];m=get(raw/'manifest.json');base=m['components']['base']
    path=raw/Path(base['path']).relative_to(owner.I['LOGICAL']);need(sha(path)==base['sha256'],'Changed base component')
    syms={}
    with path.open('rb') as fd:
        e=ELFFile(fd);tab=e.get_section_by_name('.symtab')
        for name in NAMES:
            f,=tab.get_symbol_by_name(name);sec=e.get_section(f['st_shndx'])
            addr=f['st_value'];n=f['st_size'];offset=addr-sec['sh_addr'];data=sec.data()[offset:offset+n]
            need(sec['sh_flags']&4 and n and len(data)==n,'Incomplete linked predicate')
            syms[name]=(addr,data)
    return base['sha256'],syms


def schema():
    h=HERE.parents[2]/'firmware/npu/barrier.h'
    enum,=re.findall(r'enum npu_barrier_domain\s*\{([^{}]+)\}',h.read_text())
    need(tuple(x.strip().removeprefix('NPU_DRAIN_') for x in enum.split(',') if x.strip())==DOMAINS,'Unrecognized drain order')
    return [*ORDER,*('parked.'+str(i) for i in range(8)),*('ready.'+str(i) for i in range(8)),*('drained.'+s for s in DOMAINS)]


def observe(code, fn, b, epoch):
    names=schema();words=[*(b[k] for k in ORDER),*b['parked'],*b['ready'],*b['drained']]
    blob=struct.pack('<26I',*words);pc,body=fn
    need(code[pc-CODE:pc-CODE+len(body)]==body,'Linked predicate and checked CODE differ')
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
    u.mem_map(CODE,(len(code)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(CODE,code)
    u.mem_map(SCR,4096,UC_PROT_READ);u.mem_write(SCR,blob)
    u.mem_map(STACK,4096,UC_PROT_READ|UC_PROT_WRITE);u.mem_map(STOP,4096,UC_PROT_READ|UC_PROT_EXEC)
    for r,value in ((1,STOP),(2,STACK+4096),(10,SCR),(11,epoch)):u.reg_write(REG[r],value)
    reads=[]
    def observe_word(vm,op,address,width,value,context):
        off=address-SCR;need(width==4 and off%4==0 and off<104,'Read outside original barrier')
        reads.append(dict(pc=vm.reg_read(rv.UC_RISCV_REG_PC),field=names[off//4],value=words[off//4]))
    u.hook_add(UC_HOOK_MEM_READ,observe_word,begin=SCR,end=SCR+4095)
    u.emu_start(pc,STOP,count=1400)
    need(u.reg_read(rv.UC_RISCV_REG_PC)==STOP and bytes(u.mem_read(SCR,104))==blob,'Predicate did not return read-only')
    return dict(addr=pc,result=u.reg_read(REG[10]),reads=reads)


def timeline(g):
    state=g['anchors']['1']['before'];changes={};last=0
    for z in g['changes']:
        n,phase=z['at'].split('.');index=2*(int(n)-1)+(phase=='after')+1
        need(phase in ('before','after') and last<index<=678,'Unordered owner sample')
        last=index;changes[index]=z['observed']
    rows={}
    for n in range(1,340):
        row={}
        for i,phase in enumerate(('before','after'),1):
            state=changes.get((n-1)*2+i,state);row[phase]=state
            if str(n) in g['anchors']:need(state==g['anchors'][str(n)][phase],'Sparse state disagrees with full anchor')
        rows[n]=row
    need(state==g['terminal'],'Post-callback state differs from last sample')
    return rows


def run(cache):
    g=get(HERE/'GATE_OWNER.json');w=get(HERE/'WIRE.json');wire=owner.BASE/'proof/trial-01/wire.json'
    need(sha(wire)==g['wire']==w['wire_sha256'] and g['matched']==339,'Owner or transcript differs')
    frames=get(wire);samples=timeline(g);checks=[]
    for entry in w['control_pairs']:
        n=entry['serial'];b=samples[n]['after']['barrier']
        serial,req,flags,reply=frames[n-1];q=struct.unpack('<20I',bytes.fromhex(req));a=struct.unpack('<20I',bytes.fromhex(reply))
        need(n==serial and q[2]==0x3243514e and a[2]==0x3252514e and a[5]==entry['opcode'] and flags==7,'Not the observed control frame')
        def mask(k):return sum(1<<i for i,v in enumerate(b[k]) if b['request'] and v==b['request'])
        expect=[b['request'],mask('parked'),mask('ready'),mask('drained'),b['released'],b['armed']]
        need([a[i] for i in (6,11,12,13,14,15)]==expect and a[9:11]==(0,0x27),'Wire status differs from sampled owner')
        checks.append(dict(serial=n,operation=entry['operation'],epoch=a[6],capabilities=a[10],parked=a[11],ready=a[12],
                           drain=a[13],released=a[14],armed=a[15]))
    pairs=inputs(cache);base,syms=functions();cases={}
    for tag,b,arg in [('first-discovery',samples[1]['after']['barrier'],1),('first-status',samples[10]['after']['barrier'],1),
                      ('terminal',g['terminal']['barrier'],1),('terminal-stale-argument',g['terminal']['barrier'],2)]:
        runs=[{n:observe(pair[0],f,b,arg) for n,f in syms.items()} for pair in pairs]
        need(runs[0]==runs[1],'Selected and cold predicate paths differ')
        o=runs[0];wp=o[NAMES[0]];rec=o[NAMES[1]];dr=[x for x in rec['reads'] if x['field'].startswith('drained.')]
        complete=tag in ('first-status','terminal')
        need(wp['result']==int(complete) and rec['result']==0 and [d['field'] for d in dr]==(['drained.INGRESS'] if complete else [])
             and all(d['value']==0 for d in dr),'Unexpected short-circuit boundary')
        cases[tag]=dict(epoch_argument=arg,observed=o)
    return dict(owner=sha(HERE/'GATE_OWNER.json'),wire_report=sha(HERE/'WIRE.json'),linked_base=base,domains=DOMAINS,
                control_snapshots=checks,cases=cases,shared_barrier_writable=False,mutator_called=False,hardware=False,
                scope='Isolated compiled predicates read copies of actual owner words. A zero first ingress word is not evidence about physical occupancy in any domain.')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--cache');p.add_argument('--write',action='store_true');a=p.parse_args()
    result=run(a.cache);text=json.dumps(result,indent=2,sort_keys=True)+'\n';target=HERE/'DRAIN_READS.json'
    if a.write:target.write_text(text)
    else:need(target.read_bytes()==text.encode(),'Different read-only barrier evidence')
    print('Wire status matched all eight owner snapshots; native predicates returned without barrier writes.')
