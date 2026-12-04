"""Exhaust both RX rings against the selected native publisher, including its nine-word writer ABI."""
from hashlib import sha256
import json
import sys
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import riscv_const as rv
from candidate import CK,DIAG,ENTRY,FMT,PRE,SITE,WRITER,need

sys.path.insert(0,str(CK/'2026-12-04-tx6p4-pending-stop'))
import rx_publication as stock
from rx_publication import CODE,DATA,MMIO,STOP,R,RX,RW,RINGS,STACK,STATS,put,rd

TOP=STACK+4096;PC=rv.UC_RISCV_REG_PC;U32=0xffffffff
CACHE=(DATA+0x4710,DATA+0x470c);PTR=(DATA+0x1f04,DATA+0x1f18,DATA+0x1f08);FLAG=DATA+0x46e1
SAVED=(3,4,8,9,*range(18,28))


class Guest:
    def __init__(self,code,data,experimental):
        self.experimental=experimental;off=SITE-CODE;raw=code[off:off+4];word=int.from_bytes(raw,'little')
        rel=(word>>31<<20)|((word>>12&255)<<12)|((word>>20&1)<<11)|((word>>21&1023)<<1)
        if rel&(1<<20):rel-=1<<21
        need((word&0xfff==0x06f and SITE+rel==ENTRY) if experimental else raw==PRE,'Wrong actual scheduler role')
        u=self.u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
        for a,n,perm in ((CODE,(len(code)+4095)&~4095,RX),(DATA,0x10000,RW),(MMIO,4096,RW),(STOP,4096,RX),
                         (STACK,8192,RW),(STATS,3*4096,RW),*[(base,512*24,RW) for base in RINGS]):
            u.mem_map(a,n,perm)
        u.mem_write(CODE,code);u.mem_write(DATA,data);u.emu_start(CODE+0x18,CODE+0x20,count=2)
        need(u.reg_read(R[3])==DATA+0x13a8,'Different startup gp')
        for k in SAVED:
            if k!=3:u.reg_write(R[k],0x51234500+k)
        self.saved=[u.reg_read(R[k]) for k in SAVED];self.context=u.context_save()
        for k,cell in enumerate(PTR):put(u,cell,STATS+4096*k)
        def memory(vm,op,a,n,v,_):
            self.events.append(['r' if op==UC_MEM_READ else 'w',a,n,rd(vm,a,n) if op==UC_MEM_READ else v&((1<<(8*n))-1)])
        for a,n in ((MMIO,4096),(STATS,3*4096),(FLAG,1),*[(v,4) for v in (*CACHE,*PTR)],*[(v,512*24) for v in RINGS]):
            u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory,begin=a,end=a+n-1)
        def service(vm,pc,n,_):
            ret=vm.reg_read(R[1]);sp=vm.reg_read(R[2]);args=[vm.reg_read(R[k]) for k in range(10,18)]
            if pc==WRITER:self.events.append(['writer',sp,*args,rd(vm,sp)])
            else:
                need(bytes(vm.mem_read(args[0],19))==b'Ring Index error!\n\0','Wrong diagnostic')
                self.events.append(['diagnostic',args[0]])
            # An ABI caller must keep its cursor even if the callee destroys scratch registers.
            for reg in (5,6,7,*range(10,18),28,29,30,31):vm.reg_write(R[reg],0x73ffa000+reg)
            vm.reg_write(PC,ret)
        for a in (DIAG,WRITER):u.hook_add(UC_HOOK_CODE,service,begin=a,end=a)
        def enter(vm,pc,n,_):self.entries+=1
        u.hook_add(UC_HOOK_CODE,enter,begin=ENTRY,end=ENTRY)

    def case(self,g,head,busy,reload,distinct=False):
        u=self.u;u.context_restore(self.context);valid=g in (0,1);lane=g if valid else 2
        arg=[0x87000080+head*64,96,g,17+head,3,4,64 if distinct else 96,0 if distinct else 1]
        extra=0xcad00000+(head<<4)+(g&15)
        for k,x in enumerate(arg,10):u.reg_write(R[k],x)
        u.reg_write(R[1],STOP);u.reg_write(R[2],TOP);put(u,TOP,extra)
        seed=0xfffffffe+(head%2);stats=STATS+4096*lane;put(u,FLAG,reload,1)
        for k in (0,1,2):
            for off in (0x8c,0xec):put(u,STATS+4096*k+off,seed)
        for k,b in enumerate(RINGS):
            put(u,MMIO+0x180+16*k,(b&0x3fffffff)|0x80000000)
            put(u,MMIO+0x188+16*k,head if k==g else 193)
            put(u,CACHE[k],0 if reload else b)
        if valid:put(u,RINGS[g]+24*((head+2)%512),0xa4+int(busy),1)
        self.events=[];self.entries=0;u.emu_start(SITE,STOP,count=320)
        need(self.entries==int(self.experimental),'Wrong scheduler body executed')
        rc=u.reg_read(R[10]);need(u.reg_read(PC)==STOP and u.reg_read(R[2])==TOP and self.saved==[u.reg_read(R[k]) for k in SAVED]
            and rc==(0 if valid and not busy else U32),'Return, stack, or saved register mismatch')
        mmio=[e for e in self.events if e[0] in ('r','w') and MMIO<=e[1]<MMIO+4096]
        want=[['r',MMIO+0x180+16*k,4,(b&0x3fffffff)|0x80000000] for k,b in enumerate(RINGS)] if reload else []
        cache_writes=[e for e in self.events if e[0]=='w' and e[1] in (*CACHE,FLAG)]
        need(cache_writes==([['w',CACHE[0],4,RINGS[0]],['w',FLAG,1,0],['w',CACHE[1],4,RINGS[1]]] if reload else []),
             'Wrong reload or alias publication order')
        services=[e for e in self.events if e[0] in ('writer','diagnostic')]
        if valid:
            reg=MMIO+0x188+16*g;want.append(['r',reg,4,head]);writes=[(head-1)%512,head] if busy else [(head+1)%512]
            want.extend(['w',reg,4,x] for x in writes)
            need(services==([] if busy else [['writer',TOP-32,RINGS[g]+24*head,*arg[:2],*arg[3:],extra]])
                 and [e for e in self.events if e[0] in ('r','w') and any(b<=e[1]<b+12288 for b in RINGS)]
                 ==[['r',RINGS[g]+24*((head+2)%512),1,0xa4+int(busy)]],'Wrong lookahead, writer arguments or caller frame')
            if not busy:need(self.events.index(services[0])<self.events.index(want[-1]),'Index preceded writer')
        else:need(services==[['diagnostic',FMT]],'Did not reject unsupported group')
        need(mmio==want and all(rd(u,base)==b for base,b in zip(CACHE,RINGS)) and not rd(u,FLAG,1) and
             all(rd(u,STATS+4096*k+o)==(seed+int(k==lane and (o==0x8c or valid and busy)))&U32
                 for k in (0,1,2) for o in (0x8c,0xec)),'Register access or accounting mismatch')
        return [rc,self.events]


def run(reference,candidate):
    a,b=Guest(*reference,False),Guest(*candidate,True);d=sha256();n=0;example={};counts=dict(writer=0,congested=0,invalid=0)
    for g in (0,1,2,0xffffffff):
        for h in (range(512) if g<2 else (0,)):
            for busy in ((False,True) if g<2 else (False,)):
                for reload in (False,True):
                    key=[g,h,busy,reload];old=a.case(*key);new=b.case(*key)
                    need(old==new,'Native differential mismatch: '+str(key))
                    d.update(json.dumps([key,old],separators=(',',':')).encode()+b'\n');n+=1
                    counts['invalid' if g>=2 else 'congested' if busy else 'writer']+=1
                    if h==511 and reload and g<2:example[f'{g}:{int(busy)}']=old
    need(n==4100,'Incomplete native ring matrix')
    for g in (0,1):
        for head in (37,511):
            for busy in (False,True):need(a.case(g,head,busy,True,True)==b.case(g,head,busy,True,True),'Distinct writer ABI')
    try:Guest(*reference,True)
    except ValueError as exc:need(str(exc)=='Wrong actual scheduler role','Unexpected role validation error')
    else:raise ValueError('Parent compared to itself')
    return dict(cases=n,counts=counts,transaction_sha256=d.hexdigest(),samples=example,heads_per_ring=512,
                extra_distinct_abi_cases=8,self_comparison_rejected=True,actual_candidate_entries=n+8,
                stack_argument_checked=True,caller_saved_clobbered=True,writer_service_modeled=True,
                direct_irq_status_writes=0,physical_irq=False,drain=False)
