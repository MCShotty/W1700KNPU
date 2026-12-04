"""Independent RV32 differential for native and isolated C cold-initialization routines."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import riscv_const as rv

HERE=Path(__file__).resolve().parent
COLD=HERE.with_name('2026-12-04-npu-cold-admission');sys.path.insert(0,str(COLD))
from cold_build import ROOT,get,need,digest,sha,parent
from cold_views import inputs
from collect_leaves import ROLES

FW=ROOT/'firmware/npu/cold-init'

BASE,ALT,STOP,STACK=0x84000000,0x85000000,0x43001000,0x43010000
GLOBAL,CLEAR=0x3e900000,0x3e880000
HELPERS={0x840048f4:2,0x840103aa:3,0x8400b928:0,0x8400a364:1,0x8400baae:0,0x84005200:1,0x84003254:3}
ORIG={'l2':(0x8400d1a0,0x8400d1d4,'89cb3a1b929dd6b369c9fafdb331b435b3b839395dc814f085147b9d9ec0b89b'),
      'tables':(0x8400d1d4,0x8400d2d4,'2985c1d4b2942d0df642e0ed98d8610ca8129a1c51ee7816e786331a24bc9682'),
      'aux':(0x8400981c,0x8400990e,'9d94856f370d548b0bc9f194f914969817c5ab672f6649a3c5d0a41b09dfead7')}
X=[getattr(rv,'UC_RISCV_REG_X'+str(i)) for i in range(32)]
SAVED=(2,3,4,8,9,*range(18,28))
RW=UC_PROT_READ|UC_PROT_WRITE;RX=UC_PROT_READ|UC_PROT_EXEC


def sandbox(td,cmd):
    ro=('/usr','/bin','/lib','/lib64','/etc/ld.so.cache','/etc/alternatives')
    linker=ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin'
    args=['bwrap','--unshare-all','--die-with-parent','--new-session','--proc','/proc','--dev','/dev',
          *[x for path in ro for x in ('--ro-bind',path,path)],'--ro-bind',HERE,'/source','--ro-bind',linker,'/linker',
          '--ro-bind',ROOT/'firmware/npu/cold-prefix','/prefix','--ro-bind',FW,'/firmware','--bind',td,'/work','--tmpfs','/tmp','--chdir','/work',
          '/usr/bin/env','-i','LC_ALL=C','HOME=/tmp','PATH=/usr/bin:/bin',*cmd]
    subprocess.run(args,check=True,timeout=120)


def compiled(td):
    sources=[]
    for k,role in zip(ORIG,ROLES[:3],strict=True):
        name=k+'_init.c';folder='/source/workers/'+role
        files=sorted((HERE/'workers'/role).glob('test*.c'))
        need(len(files)==1,'Need one independent hosted C test for '+k)
        need(sha(FW/name)==sha(HERE/'workers'/role/name) and sha(FW/'leaf_io.h')==sha(HERE/'leaf_io.h'),'Firmware and qualified proposal differ')
        s='/firmware/'+name;sources.append(s)
        sandbox(td,['cc','-std=c11','-O2','-DW18_HOSTED','-Wall','-Wextra','-Werror','-I/firmware',s,folder+'/'+files[0].name,'-o','/work/check'])
        sandbox(td,['/work/check'])
    for filename in ('leaves','repeat'):
        sandbox(td,['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-Wall','-Wextra','-Werror',
                    '-ffreestanding','-fomit-frame-pointer','-fno-builtin','-fno-stack-protector','-fno-pic','-mno-relax',
                    '-msmall-data-limit=0','-nostdlib','--ld-path=/linker/ld.lld','-Wl,--no-relax,--build-id=none',
                    '-Wl,-T,/source/leaf.ld','-I/source',*sources,'-o','/work/'+filename])
    elf=td/'leaves';need(elf.read_bytes()==(td/'repeat').read_bytes(),'Isolated ELF is not reproducible')
    with elf.open('rb') as fd:
        e=ELFFile(fd);s,=[k for k in e.iter_sections() if k['sh_flags']&2 and k['sh_size']];t=e.get_section_by_name('.symtab')
        need(e['e_machine']=='EM_RISCV' and e['e_type']=='ET_EXEC' and e.little_endian and e.elfclass==32 and
             s.name=='.leaf_test' and s['sh_flags']==6 and s['sh_addr']==ALT,'Unexpected linked image')
        spans={}
        for name in ORIG:
            row,=t.get_symbol_by_name('w18_'+name+'_init');low,n=row['st_value'],row['st_size']
            need(row['st_info']['type']=='STT_FUNC' and ALT<=low<low+n<=ALT+s['sh_size'],'Leaf missing from test-only section')
            spans[name]=dict(pc=low,bytes=n)
        return s.data(),spans,sha(elf)


def machine(name,code,candidate,start,seed,real_clear=False):
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);ring=0xa4102000 if seed&1 else 0x94126000
    lookup=ring if name=='aux' else 0x5f81a120+seed*4
    clear_return=CLEAR if real_clear else 0x794f3210+seed
    seen=[];device_reads=Counter();clear_words=0;initial={};saved={}
    def map_code(addr,raw):
        u.mem_map(addr,(len(raw)+4095)&~4095,RX);u.mem_write(addr,raw)
    map_code(BASE,code)
    if candidate:map_code(ALT,candidate)
    u.mem_map(STOP,4096,RX);u.mem_map(STACK,8192,RW)
    ranges=((GLOBAL,0x6000),(ring-4096,0x12000),(CLEAR-4096,0x42000),(0x1ec0f000,0x1000),
            (0x1fb50000,0x3000))
    pattern=bytes((j*73+seed*91+11)&255 for j in range(256))
    for addr,n in ranges:
        u.mem_map(addr,n,RW);data=(pattern*((n+255)//256))[:n];u.mem_write(addr,data);initial[addr]=data
    for i in range(1,32):u.reg_write(X[i],(0x71000105+seed*0x10101+i*0x100f)&0xffffffff)
    u.reg_write(X[1],STOP);u.reg_write(X[2],STACK+0x1fc0)
    for i in SAVED:saved[i]=u.reg_read(X[i])
    def memory(vm,op,addr,n,value,ctx):
        nonlocal clear_words
        if CLEAR<=addr<CLEAR+0x40000:
            need(real_clear and op!=UC_MEM_READ and n==4 and addr==CLEAR+clear_words*4 and not value,
                 'Noncontiguous/nonzero clear subroutine effect')
            clear_words+=1;return
        if op==UC_MEM_READ:
            if addr in (0x1fb50a04,0x1fb50fe8):
                j=device_reads[addr];device_reads[addr]+=1
                v=(0x601a0200^(seed*0x040d5319)^(j*0x18884331))&0xffffffff
                vm.mem_write(addr,struct.pack('<I',v))
            value=int.from_bytes(vm.mem_read(addr,n),'little')
        seen.append(['r' if op==UC_MEM_READ else 'w',addr,n,value&((1<<(8*n))-1)])
    for addr,n in ranges:u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory,begin=addr,end=addr+n-1)
    def callee(vm,pc,n,ctx):
        args=[u.reg_read(X[10+i]) for i in range(HELPERS[pc])]
        seen.append(['call',pc,args])
        need(not u.reg_read(X[2])%16,'Unaligned guest stack at a helper boundary')
        if pc==0x840103aa and real_clear:return
        ret=vm.reg_read(X[1])
        for i in (5,6,7,*range(10,18),*range(28,32)):vm.reg_write(X[i],(0xa0420000+seed*16+i)&0xffffffff)
        vm.reg_write(X[10],lookup if pc==0x84005200 else clear_return if pc==0x840103aa else 0x88a70000+seed)
        vm.reg_write(rv.UC_RISCV_REG_PC,ret)
    for pc in HELPERS:u.hook_add(UC_HOOK_CODE,callee,begin=pc,end=pc)
    u.emu_start(start,STOP,count=600000)
    need(u.reg_read(rv.UC_RISCV_REG_PC)==STOP and {i:u.reg_read(X[i]) for i in SAVED}==saved,'Leaf did not return with intact caller ABI')
    got=u.reg_read(X[10]);need(got=={'l2':clear_return,'tables':lookup,'aux':0}[name],'Leaf return differs')
    final={hex(a):digest(bytes(u.mem_read(a,n))) for a,n in ranges}
    for addr,n in ((ring-4096,4096),(ring+0x10000,4096),(CLEAR-4096,4096),(CLEAR+0x40000,4096)):
        home=ring-4096 if addr in (ring-4096,ring+0x10000) else CLEAR-4096
        need(bytes(u.mem_read(addr,n))==initial[home][addr-home:addr-home+n],'Guard page changed')
    need(clear_words==(65536 if real_clear else 0),'Incomplete L2 native zeroing')
    if real_clear:need(bytes(u.mem_read(CLEAR,0x40000))==bytes(0x40000),'Native clear left data')
    return seen,dict(returned=got,lookup=lookup,clear_return=clear_return,clear_words=clear_words,final_memory=final,
                     device_reads={hex(k):v for k,v in device_reads.items()},abi_preserved=True)


def run(cache,td):
    body,spans,elf=compiled(td);selected,new=inputs(cache);stock=parent.cold.ORIG/'en7581_MT7996_npu_rv32.bin'
    raw=stock.read_bytes();table={}
    sys.path.insert(0,str(HERE/'workers'/ROLES[3]))
    from leaf_oracle import check
    for name,(lo,hi,want) in ORIG.items():
        need(all(digest(buf[lo-BASE:hi-BASE])==want for buf in (raw,selected[0],new[0])),'Changed original helper '+name)
        results=[]
        for seed in (1,2,7):
            actual_clear=name=='l2' and seed==7
            a,x=machine(name,selected[0],None,lo,seed,actual_clear)
            b,y=machine(name,new[0],body,spans[name]['pc'],seed,actual_clear)
            need((a,x)==(b,y),'Divergent guest effect stream for '+name+': '+str(next((i for i,(p,q) in enumerate(zip(a,b)) if p!=q),None)))
            check(name,a,x['returned'],lookup=x['lookup'],clear_return=x['clear_return'])
            check(name,b,y['returned'],lookup=y['lookup'],clear_return=y['clear_return'])
            results.append(dict(seed=seed,native_clear=actual_clear,**x,events=len(a),event_digest=digest(json.dumps(a,separators=(',',':')).encode()),
                                counts=dict(Counter(row[0] for row in a)),calls=[z[1:] for z in a if z[0]=='call']))
        table[name]=dict(stock_sha256=want,original=[lo,hi],isolated=spans[name],cases=results)
    return dict(stock_code=sha(stock),loader_report=sha(COLD/'COLD_PAIR.json'),elf=elf,section_bytes=len(body),section=digest(body),
                header=sha(HERE/'leaf_io.h'),linker=sha(HERE/'leaf.ld'),leaves=table,
                hosted_tests=3,oracle_checked_both=True,external_helpers='controlled except actual aligned RV32 clear in L2 seed 7',
                linked_into_firmware=False,hardware=False,interrupt_delivered=False,
                scope='Test-only executable at 0x85000000. Same non-stack effects, caller ABI, full mapped memory and functional arguments; not a new pair or evidence that the board ran.')


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--cache');ap.add_argument('--write',action='store_true');a=ap.parse_args()
    with TemporaryDirectory(dir='/dev/shm') as td:r=run(a.cache,Path(td))
    s=json.dumps(r,sort_keys=True,indent=2)+'\n';p=HERE/'LEAVES.json'
    if a.write:p.write_text(s)
    else:need(p.read_bytes()==s.encode(),'Different reconstructed leaf evidence')
    print(r['section_bytes'],'RV32 bytes, three leaf implementations, nine native comparisons')
