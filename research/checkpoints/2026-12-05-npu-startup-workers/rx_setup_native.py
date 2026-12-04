"""Execute the original and reconstructed two-ring initializer; model allocator returns, never IRQs or physical DMA."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from primitives import HERE,BASE,ALT,SRAM,STACK,STOP,X,SAVED,inputs,sandbox,need,digest,sha,reg

RING=0xa5812000;POOL=0x93000000;OLD=0x84009fc8;GET=0x84005200;ALLOC=0x84004c16;DIAG=0x840048f4
CASES={'all-issued':(), 'first':(0,), 'end-of-first':(1023,), 'start-of-second':(1024,), 'last':(2047,),
       'three-refusals-and-wrap':(0,1028,2047)}


def build(td):
    for fn in ('rx','repeat'):
        sandbox(td,['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-ffreestanding','-fno-builtin','-fno-pic',
            '-msmall-data-limit=0','-mno-relax','-nostdlib','--ld-path=/linker/ld.lld','-Wl,--no-relax,--build-id=none',
            '-Wl,-Ttext=0x86000000,-e,w19_rx_setup_9fc8','-I/work','/work/workers/02-rx-setup/routine.c','-o','/out/'+fn])
    p=td/'rx';need(p.read_bytes()==(td/'repeat').read_bytes(),'Different RX object')
    with p.open('rb') as fp:
        e=ELFFile(fp);sec,=[s for s in e.iter_sections() if s['sh_flags']&2 and s['sh_size']]
        need(sec['sh_addr']==e['e_entry']==ALT and sec['sh_flags']==6,'Unexpected RX source layout')
        return sec.data(),sha(p)


def trial(code,body,fn,refusals,wrap):
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);events=[];asked=0;hits=[];ring_init=bytes(range(256))*256
    def w(a,v):u.mem_write(a,struct.pack('<I',v))
    def r(a):return int.from_bytes(u.mem_read(a,4),'little')
    for addr,blob in ((BASE,code),(ALT,body)):
        u.mem_map(addr,(len(blob)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(addr,blob)
    areas=((SRAM,0x6000),(RING-4096,0x12000),(0x1fb50000,0x6000))
    for a,n in (*areas,(STACK,4096)):u.mem_map(a,n,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_map(STOP,4096,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(RING,ring_init)
    w(SRAM+0x2ab8,POOL);seed=0xfffffffe if wrap else 0
    for off in (0x46d4,0x46dc):w(SRAM+off,seed)
    for addr,val in ((0x1fb50904,0xabc54ace),(0x1fb50914,0xcef226bb),(0x1fb54710,0x1234),(0x1fb50a04,0x210)):
        w(addr,val)
    def data(vm,op,a,n,v,_):
        if op==UC_MEM_READ:v=int.from_bytes(vm.mem_read(a,n),'little')
        events.append(['r' if op==UC_MEM_READ else 'w',a,n,v&((1<<(8*n))-1)])
    for a,n in areas:u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,data,begin=a,end=a+n-1)
    def call(vm,pc,n,_):
        nonlocal asked
        argc={GET:1,ALLOC:0,DIAG:3}[pc];args=[vm.reg_read(X[i+10]) for i in range(argc)]
        if pc==GET:
            need(args==[0x182],'Wrong ring request');value=RING
        elif pc==ALLOC:
            need(asked<2048,'Extra allocation');value=0xffffffff if asked in refusals else (0x3701+7*asked)&0xffff
            asked+=1
        else:
            need(args==[0x8401bc24,0xffffffff,(asked-1)%1024] and asked-1 in refusals,'Wrong refusal diagnostic')
            hits.append(asked-1);value=0x51500bad
        events.append(['call',pc,args,value]);link=vm.reg_read(X[1])
        for i in (5,6,7,*range(10,18),*range(28,32)):vm.reg_write(X[i],0xba760000+i)
        vm.reg_write(X[10],value);vm.reg_write(reg.UC_RISCV_REG_PC,link)
    for pc in (GET,ALLOC,DIAG):u.hook_add(UC_HOOK_CODE,call,begin=pc,end=pc)
    for i in range(1,32):u.reg_write(X[i],0x20cc1230+13*i)
    u.reg_write(X[1],STOP);u.reg_write(X[2],STACK+0xf80);saved=[u.reg_read(X[i]) for i in SAVED]
    u.emu_start(fn,STOP,count=350000)
    need(u.reg_read(reg.UC_RISCV_REG_PC)==STOP and not u.reg_read(X[10]) and [u.reg_read(X[i]) for i in SAVED]==saved,
         'RX initializer did not return')
    need(asked==2048 and hits==list(refusals) and r(SRAM+0x46d4)==(seed+len(refusals))&0xffffffff and
         r(SRAM+0x46dc)==(seed+2048-len(refusals))&0xffffffff,'Allocation/refusal counters differ')
    for i in range(2048):
        idx=i*32;desc=bytearray(ring_init[idx:idx+32])
        if i not in refusals:
            old=int.from_bytes(desc[4:8],'little');ticket=(0x3701+7*i)&0xffff
            struct.pack_into('<II',desc,4,(old&0x7fff0000)|0x800,((POOL+(ticket<<11))&0x3fffffff)|0x80000000)
        need(bytes(u.mem_read(RING+idx,32))==desc,'Unexpected descriptor bytes')
    need([r(0x1fb50908+i) for i in (0,4,16,20)]==[1023,0,1023,0],'Wrong publication indices')
    return events,dict(refused=hits,issued=2048-len(hits),allocation_calls=asked,failed_counter=r(SRAM+0x46d4),
                       filled_counter=r(SRAM+0x46dc),memory=[digest(bytes(u.mem_read(a,n))) for a,n in areas])


def run(cache):
    (code,_),_=inputs(cache)
    with TemporaryDirectory(dir='/dev/shm') as td:body,elf=build(Path(td))
    result={}
    for k,miss in CASES.items():
        a,b=[trial(code,body,pc,miss,'wrap' in k) for pc in (OLD,ALT)]
        need(a==b,'RX source diverges from selected caller in '+k+': '+str(next((i for i,(s,t) in enumerate(zip(a[0],b[0])) if s!=t),None)))
        events,z=a;result[k]=dict(**z,events=len(events),counts=dict(Counter(s[0] for s in events)),
                                  event_digest=digest(json.dumps(events,separators=(',',':')).encode()))
    return dict(selected=digest(code),routine_body=digest(code[0x9fc8:0xa15a]),elf=elf,source=sha(HERE/'workers/02-rx-setup/routine.c'),
                cases=result,linked_into_firmware=False,device_irq=False,physical=False,
                scope='Isolated two-ring caller, pre-existing pool. Normal controlled ID and descriptor allocator replies. Actual selected allocator, physical DMA consumption/retirement, reset and traffic not exercised.')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--cache');p.add_argument('--write',action='store_true');a=p.parse_args()
    r=run(a.cache);s=json.dumps(r,indent=2,sort_keys=True)+'\n';f=HERE/'RX_SETUP.json'
    if a.write:f.write_text(s)
    else:need(f.read_bytes()==s.encode(),'Different RX setup evidence')
    print('Six paired native executions each traversed both 1024-descriptor rings')
