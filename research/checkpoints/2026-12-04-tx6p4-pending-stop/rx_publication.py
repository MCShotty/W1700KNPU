"""Execute the unmodified RX0/RX1 producer check on pinned firmware, with normal congestion or an available slot."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import riscv_const as rv

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE.parent/'2026-12-04-pcie-tail-credits'),str(HERE.parent/'2026-12-03-host-tx')]
from activation_edges import PAIR,ORIG,ROOT,MANIFEST
from wire import CODE,DATA,MMIO,STOP,R,RX,RW,put,rd,checked,require

ENTRY,END,WRITER=CODE+0xf8be,CODE+0xfab2,CODE+0xf528
RINGS=(0x41600000,0x41700000);STATS=0x42000000;STACK=0x42100000;PAYLOAD=0x47000000
GH=ROOT/'research/checkpoints/2026-09-05-npu-reset/ghidra-current-rv32-concurrent-final/en7581_MT7996_npu_rv32.bin.txt'


def trial(code,data,group,head,busy,reload,follow=None):
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
    for a,n,perm in [(CODE,(len(code)+4095)&~4095,RX),(DATA,0x10000,RW),(MMIO,4096,RW),(STOP,4096,RX),
                     (STACK,8192,RW),(STATS,12288,RW),*[(p,512*24,RW) for p in RINGS]]:
        u.mem_map(a,n,perm)
    u.mem_write(CODE,code);u.mem_write(DATA,data);u.emu_start(CODE+0x18,CODE+0x20,count=2)
    require(u.reg_read(R[3])==DATA+0x13a8,'Unexpected RV startup gp')
    for i in (0,1):
        put(u,DATA+(0x470c if i else 0x4710),0 if reload else RINGS[i])
        put(u,DATA+(0x1f18 if i else 0x1f04),STATS+i*4096)
        put(u,MMIO+0x180+i*16,RINGS[i]&0x3fffffff);put(u,MMIO+0x188+i*16,head if i==group else 199)
    put(u,DATA+0x46e1,int(reload),1)
    ring=RINGS[group];index=MMIO+0x188+16*group;stats=STATS+4096*group
    slot=(head+2)%512;put(u,ring+24*slot,int(busy))
    source=PAYLOAD
    if follow:
        require(not busy,'No descriptor handoff on congestion')
        source=(PAYLOAD&0x3fffffff)|0x80000000
        put(u,ring+24*head+12,0x87200000);put(u,DATA+0x1f08,STATS+8192)
        for reg,value in zip(R[13:18],(17,1,0,96,0)):u.reg_write(reg,value)
        put(u,STACK+4096,0x42)
        u.reg_write(rv.UC_RISCV_REG_MSTATUS,8)
    rings=[bytes(u.mem_read(p,512*24)) for p in RINGS];regs=[];reads=[]
    def trace(vm,op,a,n,v,_):
        pc=vm.reg_read(rv.UC_RISCV_REG_PC)
        if MMIO<=a<MMIO+4096:
            require(n==4,'Partial register access')
            regs.append([pc,'read' if op==UC_MEM_READ else 'write',a,rd(vm,a) if op==UC_MEM_READ else v&0xffffffff])
        else:
            require(op==UC_MEM_READ,'Producer changed a ring before data handoff');reads.append([a,n])
    hooks=[u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,trace,begin=a,end=a+n-1) for a,n in
           [(MMIO,4096),*[(p,512*24) for p in RINGS]]]
    for a,v in [(1,STOP),(2,STACK+4096),(10,source),(11,96),(12,group)]:u.reg_write(R[a],v)
    boundary=STOP if busy else WRITER;u.emu_start(ENTRY,boundary,count=1000)
    require(u.reg_read(rv.UC_RISCV_REG_PC)==boundary and [bytes(u.mem_read(p,512*24)) for p in RINGS]==rings and
            len(reads)==1 and reads[0][0]==ring+24*slot and rd(u,stats+0x8c)==1 and rd(u,stats+0xec)==int(busy)
            and not rd(u,STATS+(1-group)*4096+0x8c) and not rd(u,DATA+0x46e1,1),'Different descriptor or accounting path')
    require([rd(u,DATA+off) for off in (0x4710,0x470c)]==list(RINGS),'Wrong ring selection')
    want=([['read',MMIO+0x180,RINGS[0]&0x3fffffff],['read',MMIO+0x190,RINGS[1]&0x3fffffff]] if reload else [])
    want+=[['read',index,head]]
    if busy:
        want += [['write',index,(head-1)%512],['write',index,head]]
        require(u.reg_read(R[10])==0xffffffff and u.reg_read(R[2])==STACK+4096,'Busy caller did not return -1')
    else:require([u.reg_read(R[i]) for i in (10,11,12)]==[ring+24*head,source,96],'Not the original descriptor writer')
    require([x[1:] for x in regs]==want and rd(u,index)==head,'Unexpected register access or index')
    if follow:
        for hook in hooks:u.hook_del(hook)
        return follow(u,code,group,head)
    return dict(group=group,head=head,lookahead=slot,busy=busy,reloaded=reload,registers=regs,
                returned=-1 if busy else None,writer_entry=not busy,descriptor_changed=False,status_accessed=False)


def images():
    gpin='08b3cf7e1da9a7e2ce39a184bedb74e271397be4425707070764de5f86059a5e'
    gh=checked(GH,gpin);require(b'FUNCTION FUN_ram_8400f8be @ ram:8400f8be' in gh,'Missing original decompile')
    manifest=json.loads(checked(PAIR/'manifest.json',MANIFEST));code=checked(PAIR/'CODE.bin',manifest['code']['sha256'])
    data=checked(PAIR/'DATA.bin',manifest['data']['sha256']);stock=checked(ORIG,manifest['original']['code_sha256'])
    body=code[ENTRY-CODE:END-CODE];require(body==stock[ENTRY-CODE:END-CODE],'Not the stock producer function')
    return code,data,dict(ghidra=gpin,stock=manifest['original']['code_sha256'],selected=manifest['code']['sha256'],
                          body=sha256(body).hexdigest(),entry=ENTRY,bytes=len(body),writer=WRITER)


def run():
    code,data,pins=images()
    cases=[trial(code,data,g,h,b,r) for g in (0,1) for h in (0,37,510,511) for b in (False,True) for r in (False,True)]
    return dict(**pins,cases=cases,irq_causality_observed=False,drain_witness=False,ready_branch_stops_before_writer=True)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');a=ap.parse_args()
    s=json.dumps(run(),sort_keys=True,indent=2)+'\n'
    if a.write:(HERE/'RX_PUBLICATION.json').write_text(s)
    else:print(s,end='')
