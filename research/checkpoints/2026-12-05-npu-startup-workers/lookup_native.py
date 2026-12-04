"""Read actual selected lookup-table bytes and compare source candidates, without starting or releasing the firmware."""
import argparse
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from primitives import HERE,BASE,ALT,DATA,SRAM,STACK,STOP,X,SAVED,inputs,sandbox,need,digest,sha,reg

F={'ring':('w19_ring_lookup',0x8400fab2),'anchor':('w19_b928',0x8400b928),'slots':('w19_baae',0x8400baae)}
DIAG,GET=0x840048f4,0x84005200


def build(tmp):
    for output in ('one','repeat'):
        sandbox(tmp,['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-ffreestanding','-fno-builtin',
            '-fno-pic','-mno-relax','-msmall-data-limit=0','-nostdlib','--ld-path=/linker/ld.lld','-Wl,--no-relax,--build-id=none',
            '-Wl,-Ttext=0x86000000,-e,w19_ring_lookup','-I/work','/work/workers/03-ring-lookup/routine.c',
            '/work/workers/06-bootstrap-anchors/routine.c','-o','/out/'+output])
    p=tmp/'one';need(p.read_bytes()==(tmp/'repeat').read_bytes(),'Different linked lookup program')
    with p.open('rb') as fp:
        e=ELFFile(fp);s,=[x for x in e.iter_sections() if x['sh_flags']&2 and x['sh_size']];t=e.get_section_by_name('.symtab')
        need(s['sh_addr']==ALT and s['sh_flags']==6,'Unknown linked source placement')
        return s.data(),{n:t.get_symbol_by_name(sym)[0]['st_value'] for n,(sym,_) in F.items()},sha(p)


def trial(name,fn,code,body,args,base,tag):
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);events=[];ro=UC_PROT_READ|UC_PROT_EXEC;rw=UC_PROT_READ|UC_PROT_WRITE
    for pc,blob in ((BASE,code),(ALT,body)):
        u.mem_map(pc,(len(blob)+4095)&~4095,ro);u.mem_write(pc,blob)
    for pc,size in ((DATA,0x12000),(SRAM,0x5000),(STACK,4096)):
        u.mem_map(pc,size,rw);u.mem_write(pc,b'\x5a'*size)
    u.mem_map(STOP,4096,ro)
    def mem(vm,op,a,n,v,_):
        if op==UC_MEM_READ:v=int.from_bytes(vm.mem_read(a,n),'little')
        events.append(['r' if op==UC_MEM_READ else 'w',a,n,v&((1<<(8*n))-1)])
    for lo,hi in ((DATA,DATA+0x11fff),(SRAM,SRAM+0x4fff),(0x8401cf10,0x8401d05f)):
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem,begin=lo,end=hi)
    def call(vm,pc,n,_):
        argc=1 if pc==GET else 3 if name=='ring' else 2
        argv=[vm.reg_read(X[10+i]) for i in range(argc)];events.append(['call',pc,argv])
        ret=vm.reg_read(X[1])
        for i in (5,6,7,*range(10,18),*range(28,32)):vm.reg_write(X[i],0xa1870000+i+tag)
        vm.reg_write(X[10],base if pc==GET else 0x89427600+tag);vm.reg_write(reg.UC_RISCV_REG_PC,ret)
    for pc in (DIAG,GET):u.hook_add(UC_HOOK_CODE,call,begin=pc,end=pc)
    for i in range(1,32):u.reg_write(X[i],0x70800001+i*0x30+tag)
    u.reg_write(X[1],STOP);u.reg_write(X[2],STACK+0xf80)
    for i,v in enumerate(args):u.reg_write(X[10+i],v)
    saved=[u.reg_read(X[i]) for i in SAVED];u.emu_start(fn,STOP,count=80000)
    need(u.reg_read(reg.UC_RISCV_REG_PC)==STOP and saved==[u.reg_read(X[i]) for i in SAVED],'Wrong return/caller frame')
    return events,u.reg_read(X[10]),digest(bytes(u.mem_read(DATA,0x12000))+bytes(u.mem_read(SRAM,0x5000)))


def run(cache):
    (code,_),_=inputs(cache)
    with TemporaryDirectory(dir='/dev/shm') as t:body,syms,elf=build(Path(t))
    start=0x1cf1c;ids=[1,2];last=2;idx=1
    while last!=0xffff:
        need(idx<32,'unterminated selected table');last=struct.unpack_from('<H',code,start+8*idx+4)[0]
        if last!=0xffff:ids.append(last)
        idx+=1
    rows={};base=DATA+0x2000
    choices=[('ring',[v,k,s],base) for v in (0x10000000,0x82003000) for k,s in [(0,3),(2,4),*[(1,i) for i in [*ids,0,0xfffe,0xffff]]]]
    choices += [(n,[],v) for n in ('anchor','slots') for v in (base,DATA+0x6020)]
    for tag,(name,args,ptr) in enumerate(choices):
        (ev,a,mem),source=[trial(name,entry,code,body,args,ptr,tag) for entry in (F[name][1],syms[name])]
        need((ev,a,mem)==source,'Native and proposed lookup effects differ: '+str((name,args,tag)))
        calls=[x for x in ev if x[0]=='call']
        if name=='slots':
            need(ev==[['call',GET,[0x19]],['w',SRAM+0x1f3c,4,ptr],*[['w',ptr+16*i,4,254] for i in range(2048)]] and a==ptr+0x8000,'Slot clear changed')
        elif name=='anchor':
            need(ev==[['call',GET,[1]],['w',SRAM+0x30fc,4,ptr],['call',DIAG,[0x8401c688,ptr]]] and a==0x89427600+tag,'Anchor publication changed')
        else:
            need(bool(calls)==(args[1]==1 and args[2] not in ids),'Wrong diagnostic behavior')
        rows[str(tag)]=dict(routine=name,args=args,provider_base=ptr,returned=a,events=len(ev),calls=calls,
                            trace_sha256=digest(json.dumps(ev,separators=(',',':')).encode()))
    return dict(selected=digest(code),elf=elf,table_ids=ids,table_bytes=digest(code[start:start+8*idx]),cases=rows,
                selected_allocator_executed=False,physical=False,linked_into_firmware=False,
                scope='Real selected native caller/table or standalone C; allocator and diagnostic calls stopped at their actual entries and returned controlled test values.')


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--cache');ap.add_argument('--write',action='store_true');a=ap.parse_args()
    r=run(a.cache);s=json.dumps(r,sort_keys=True,indent=2)+'\n';p=HERE/'LOOKUPS.json'
    if a.write:p.write_text(s)
    else:need(p.read_bytes()==s.encode(),'Different lookup evidence')
    print(len(r['cases']),'native comparisons; selected IDs',r['table_ids'])
