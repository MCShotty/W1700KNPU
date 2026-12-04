"""Compare the actual RX ID pop and the worker C on synthetic ring states, with an explicit read-only hart-ID input."""
import argparse
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import riscv_const as rv
from startup_pair import HERE,BASE,views,get,sha,digest,need
from worker_qa import box

ROLE=HERE/'workers/01-rx-id-allocator';OLD=0x84004c16;ALT=0x85200000;RAM=0x3e900000;PORT=0x1ec03000
TAB=0x46200000;STACK=0x46400000;END=0x46510000;GP=RAM+0x13a8
R=[getattr(rv,'UC_RISCV_REG_X'+str(i)) for i in range(32)]
SCENES={'valid-low':(3,128,31,0x123),'valid-negative':(127,128,12,0x8001),'valid-ffff':(7,128,21,0xffff),
        'empty':(3,128,4,0x404),'empty-at-wrap':(127,128,0,0x108)}


def link(td):
    for name in ('one','two'):
        box(HERE,ROLE,td,['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-Wall','-Wextra','-Werror','-ffreestanding',
            '-fno-stack-protector','-fno-builtin','-fno-pic','-mno-relax','-msmall-data-limit=0','-nostdlib','--ld-path=/linker/ld.lld',
            '-Wl,--no-relax,--build-id=none,-Ttext=0x85200000,-e,w19_rx_id_pop_4c16','-I/role','-I/shared','/role/routine.c','-o','/out/'+name])
    f=td/'one';need(f.read_bytes()==(td/'two').read_bytes(),'Nonrepeatable ID-pop link')
    with f.open('rb') as fd:
        e=ELFFile(fd);s,=[x for x in e.iter_sections() if x['sh_flags']&2 and x['sh_size']]
        need(e['e_entry']==s['sh_addr']==ALT and s['sh_flags']==6,'Unexpected ID-pop object')
        return s.data(),sha(f)


def trial(fn,code,body,case,hart,stats,readback):
    current,limit,boundary,ticket=SCENES[case];u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
    for addr,b in ((BASE,code),(ALT,body)):
        u.mem_map(addr,(len(b)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(addr,b)
    for addr,n in ((RAM,0x5000),(PORT,4096),(TAB,4096),(STACK,4096)):
        u.mem_map(addr,n,UC_PROT_READ|UC_PROT_WRITE);u.mem_write(addr,b'\x37'*n)
    u.mem_map(END,4096,UC_PROT_READ|UC_PROT_EXEC)
    selector=0xa0|(3 if hart==0 else 31);slot=(selector&31)*4;stat=RAM+0x3000 if stats else 0
    for a,n,v in [(RAM+0x1bb4,2,current),(RAM+0x1bb8,4,selector),(GP-0x7e8,4,limit),(GP+0x7ec,2,boundary),
                  (GP+0x7dc,4,TAB),(TAB+2*current,2,ticket),(RAM+0x1f08,4,stat),(GP+0x7f0,4,0xffffffff),
                  (PORT+slot,4,readback)]:
        u.mem_write(a,v.to_bytes(n,'little'))
    events=[]
    def mem(vm,op,a,n,value,_):
        events.append(['r' if op==UC_MEM_READ else 'w',a,n,int.from_bytes(vm.mem_read(a,n),'little') if op==UC_MEM_READ else value&((1<<(n*8))-1)])
    for a,n in ((RAM,0x5000),(PORT,4096),(TAB,4096)):u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem,begin=a,end=a+n-1)
    def csr(vm,pc,n,_):
        if n==4:
            w=int.from_bytes(vm.mem_read(pc,4),'little')
            if w&0xfffff07f==0xf1402073:
                reg=(w>>7)&31;need(reg,'Unobserved hart-ID destination');events.append(['mhartid',hart])
                vm.reg_write(R[reg],hart);vm.reg_write(rv.UC_RISCV_REG_PC,pc+4)
    u.hook_add(UC_HOOK_CODE,csr)
    for i in range(1,32):u.reg_write(R[i],0x1beb0010+17*i)
    u.reg_write(R[1],END);u.reg_write(R[2],STACK+0xfc0);u.reg_write(R[3],GP)
    saved=[u.reg_read(R[i]) for i in (2,3,4,8,9,*range(18,28))]
    u.emu_start(fn,END,count=300)
    need(u.reg_read(rv.UC_RISCV_REG_PC)==END and [u.reg_read(R[i]) for i in (2,3,4,8,9,*range(18,28))]==saved,'ID pop caller ABI changed')
    nxt=(current+1)&0xffff;nxt=0 if nxt==limit else nxt;empty=nxt==boundary
    ret=u.reg_read(R[10]);cursor=int.from_bytes(u.mem_read(RAM+0x1bb4,2),'little')
    need(ret==(0xffffffff if empty else ((ticket^0x8000)-0x8000)&0xffffffff) and cursor==(current if empty else nxt),'ID semantics changed')
    need(events[0]==['mhartid',hart] and events[2:4]==[['w',PORT+0x180+slot,4,(hart<<8)|0x40],['r',PORT+slot,4,readback]] and
         events[-1]==['w',PORT+0x200+slot,4,hart<<8],'Selected lock/readback chronology changed')
    return events,dict(returned=ret,cursor_after=cursor,empty=empty,stats_present=stats,hart=hart,readback=readback,
                       memory=digest(bytes(u.mem_read(RAM,0x5000))+bytes(u.mem_read(PORT,4096))+bytes(u.mem_read(TAB,4096))))


def run():
    allviews=views();code=allviews['selected'][0]
    need(code[OLD-BASE:0x4ccc]==allviews['startup'][0][OLD-BASE:0x4ccc],'Changed original ID pop routine')
    with TemporaryDirectory(dir='/dev/shm') as t:body,elf=link(Path(t))
    rows={}
    for name in SCENES:
        for hart in (0,7):
            for stats in (False,True):
                for readback in (0,0xf0c33017):
                    a,b=[trial(p,code,body,name,hart,stats,readback) for p in (OLD,ALT)]
                    need(a==b,'Different native/C ID pop: '+name)
                    ev,z=a;key=f'{name}:{hart}:{int(stats)}:{readback:x}'
                    rows[key]=dict(**z,events=len(ev),ordered=digest(json.dumps(ev,separators=(',',':')).encode()))
    return dict(elf=elf,source=sha(ROLE/'routine.c'),selected=digest(code),original=digest(code[OLD-BASE:0x4ccc]),cases=rows,
                integrated=False,physical=False,scope='Isolated register storage and read-only mhartid model. Not simultaneous harts, device lock-grant timing, or TX token reclamation.')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();r=run();s=json.dumps(r,sort_keys=True,indent=2)+'\n'
    dest=HERE/'ID_POP.json'
    if a.write:dest.write_text(s)
    else:need(dest.read_bytes()==s.encode(),'Changed ID pop evidence')
    print(len(r['cases']),'matched native/C state and transaction traces')
