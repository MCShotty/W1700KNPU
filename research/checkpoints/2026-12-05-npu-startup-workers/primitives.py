"""Compare executable ID construction and bounded memory fills on selected CODE and isolated worker C."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import riscv_const as reg

from qualify import HERE,ROOT,sandbox
COLD=HERE.with_name('2026-12-04-npu-cold-admission');sys.path.insert(0,str(COLD))
from cold_views import inputs
from cold_build import digest,need,sha

BASE,ALT,DATA,SRAM,STACK,STOP=0x84000000,0x86000000,0x46000000,0x3e900000,0x47100000,0x47300000
ID,FILL,LOOKUP=0x8400a3bc,0x840103aa,0x84005200
X=[getattr(reg,'UC_RISCV_REG_X'+str(i)) for i in range(32)]
SAVED=(2,3,4,8,9,*range(18,28))
BUFF=0x20000;guard=bytes((i*57+37)&255 for i in range(256))


def linked(td):
    names=('w19_id_ring_init','w19_memfill')
    for fn in ('small','repeat'):
        sandbox(td,['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-ffreestanding','-fno-builtin',
                    '-fno-pic','-msmall-data-limit=0','-mno-relax','-nostdlib','--ld-path=/linker/ld.lld',
                    '-Wl,--no-relax,--build-id=none','-Wl,-T,/work/primitives.ld','-I/work',
                    '/work/workers/01-id-ring/routine.c','/work/workers/08-memory-fill/routine.c','-o','/out/'+fn])
    p=td/'small';need(p.read_bytes()==(td/'repeat').read_bytes(),'Different compiled objects')
    with p.open('rb') as fp:
        e=ELFFile(fp);t=e.get_section_by_name('.symtab');sec,=[z for z in e.iter_sections() if z['sh_flags']&2 and z['sh_size']]
        need(sec.name=='.primitives' and sec['sh_flags']==6 and sec['sh_addr']==ALT,'Unexpected standalone section')
        coords={n:t.get_symbol_by_name(n)[0]['st_value'] for n in names}
        return sec.data(),coords,sha(p)


class Guest:
    def __init__(self,code,body):
        self.u=u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
        for a,b in ((BASE,code),(ALT,body)):
            u.mem_map(a,(len(b)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(a,b)
        for a,n in ((DATA,BUFF),(SRAM,0x5000),(STACK,4096)):
            u.mem_map(a,n,UC_PROT_READ|UC_PROT_WRITE)
        u.mem_map(STOP,4096,UC_PROT_READ|UC_PROT_EXEC)
        self.log=[];self.target=None
        def store(vm,op,a,n,v,_):self.log.append(('w',a,n,v&((1<<(8*n))-1)))
        for a,n in ((DATA,BUFF),(SRAM,0x5000)):u.hook_add(UC_HOOK_MEM_WRITE,store,begin=a,end=a+n-1)
        def lookup(vm,pc,n,_):
            need(self.target is not None and u.reg_read(X[10])==0x106,'Unexpected ID-lookup call')
            self.log.append(('call',pc,0x106,self.target))
            rt=u.reg_read(X[1])
            for i in (5,6,7,*range(10,18),*range(28,32)):u.reg_write(X[i],0x6b040000+i)
            u.reg_write(X[10],self.target);u.reg_write(reg.UC_RISCV_REG_PC,rt)
        u.hook_add(UC_HOOK_CODE,lookup,begin=LOOKUP,end=LOOKUP)

    def run(self,pc,args,expected,base,n,lookup=None):
        u=self.u;self.log=[];self.target=lookup
        seed=bytes((j*73+19)&255 for j in range(256));data=(seed*((n+255)//256))[:n]
        u.mem_write(base,data);u.mem_write(SRAM,guard*80)
        for i in range(1,32):u.reg_write(X[i],0x53102200+13*i)
        u.reg_write(X[1],STOP);u.reg_write(X[2],STACK+0xfb0)
        for i,arg in enumerate(args):u.reg_write(X[10+i],arg)
        save=[u.reg_read(X[i]) for i in SAVED];u.emu_start(pc,STOP,count=600000)
        need(u.reg_read(reg.UC_RISCV_REG_PC)==STOP and u.reg_read(X[10])==expected and save==[u.reg_read(X[i]) for i in SAVED],
             'Wrong return or caller ABI at '+hex(pc))
        return self.log,bytes(u.mem_read(base,n)),bytes(u.mem_read(SRAM,0x5000)),data


def project(cache):
    with TemporaryDirectory(dir='/dev/shm') as t:body,s,elf=linked(Path(t))
    (selected,_),_=inputs(cache);vm=Guest(selected,body);ids=[]
    for addr in (DATA+0x1200,DATA+0x8122):
        results=[vm.run(fn,[],addr+0x4000,addr-32,0x4040,addr) for fn in (ID,s['w19_id_ring_init'])]
        need(results[0]==results[1],'Native and proposed ID constructor differ')
        events,data,globals_,seed=results[0]
        need(events==[('call',LOOKUP,0x106,addr),('w',SRAM+0x4634,4,addr),
             *[('w',addr+2*i,2,i) for i in range(8192)],('w',SRAM+0x3950,2,0),('w',SRAM+0x1f40,2,0)] and
             data==seed[:32]+struct.pack('<8192H',*range(8192))+seed[-32:],'ID ordering, width or bounds differ')
        ids.append(dict(lookup=addr,returned_end=addr+0x4000,events=len(events),ordered=digest(json.dumps(events).encode())))
    cases=[(a,n,(0x6c00f100,0xdeadbeef,0xffffff23)[(a+n)%3]) for a in range(16) for n in range(65)]
    cases.extend([(15,4097,0x993fbd5a),(2,8191,0xffffffff),(0,4096,0)])
    streams=[sha256(),sha256()];same=Counter();first=None
    for align,n,value in cases:
        p=DATA+0x1ff0+align;start=p-24;outputs=[]
        for j,fn in enumerate((FILL,s['w19_memfill'])):
            ops,data,glob,seed=vm.run(fn,[p,value,n],p,start,n+48)
            need(data==seed[:24]+bytes([value&255])*n+seed[-24:] and
                 all(k=='w' and p<=a<a+width<=p+n for k,a,width,v in ops),'Fill range or canary failed')
            streams[j].update(struct.pack('<III',align,n,value))
            for _,a,width,v in ops:streams[j].update(struct.pack('<III',a-p,width,v))
            outputs.append((ops,data,glob))
        (a,d,g),(b,e,h)=outputs;need((d,g)==(e,h),'Different final fill state')
        same['functional']+=1
        if a==b:same['exact_order_and_width']+=1
        else:
            same['different_events']+=1
            if first is None:
                first=dict(align=align,count=n,value=value,selected=[z[1:] for z in a[:12]],source=[z[1:] for z in b[:12]])
    need(same['exact_order_and_width']==len(cases) and first is None,'Functional byte equality without native store order is insufficient')
    return dict(selected_code=digest(selected),elf=elf,section_bytes=len(body),symbols=s,id_ring=ids,fill=dict(cases=len(cases),
                stats=dict(same),stream_sha256=[x.hexdigest() for x in streams],first_difference=first),
                linked_into_firmware=False,physical=False,lookup='isolated selected entry observed; controlled normal return, not allocator execution')


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--cache');ap.add_argument('--write',action='store_true');a=ap.parse_args()
    d=project(a.cache);s=json.dumps(d,sort_keys=True,indent=2)+'\n';f=HERE/'PRIMITIVES.json'
    if a.write:f.write_text(s)
    else:need(f.read_bytes()==s.encode(),'Different primitive evidence')
    print('Two native ID constructors;',d['fill']['stats'])
