"""Exhaust valid primary/staging cursors using actual native semaphore routines and distinct ABI words."""
from hashlib import sha256
import json
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_READ
from unicorn import riscv_const as rv
from ingress_inputs import need
from dispatch import CODE,DATA,MMIO,STACK,STATS,STOP,TOP,R,PC,RW,RX,put,rd,SAVED
from pair import SITE,ENTRY

LOCK=0x1ec03000;SEM=DATA+0x21e0;TABLES=(0x3e902aa8,0x3e901f48,0x3e9045a0,0x3e904594)
HEADS=(0x3e901f4e,0x3e90390a,0x3e901f4c,0x3e902ac4)
RINGS=(0x44000000,0x44002000,0x44004000,0x44006000);CELLS=(0x3e901f04,0x3e901f18,0x3e901f08)

class Enqueue:
    def __init__(self,code,data,variant):
        self.u=u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);self.variant=variant
        raw=code[SITE-CODE:SITE-CODE+4];word=int.from_bytes(raw,'little')
        rel=(word>>31<<20)|((word>>12&255)<<12)|((word>>20&1)<<11)|((word>>21&1023)<<1)
        need((word&0xfff==0x6f and SITE+rel-(1<<21 if rel&(1<<20) else 0)==ENTRY) if variant else
             raw==bytes.fromhex('797122d4'),'Enqueue image role mismatch')
        for a,n,p in ((CODE,(len(code)+4095)&~4095,RX),(DATA,65536,RW),(STACK,8192,RW),(STATS,12288,RW),
                      (STOP,4096,RX),(LOCK,4096,RW),*[(r,8192,RW) for r in RINGS]):u.mem_map(a,n,p)
        u.mem_write(CODE,code);u.mem_write(DATA,data);u.emu_start(CODE+0x18,CODE+0x20,count=2)
        for k in SAVED:
            if k!=3:u.reg_write(R[k],0x51230000+k)
        self.saved=[u.reg_read(R[k]) for k in SAVED];self.context=u.context_save()
        for a,b in zip(TABLES,RINGS):put(u,a,b)
        for i,a in enumerate(CELLS):put(u,a,STATS+4096*i)
        put(u,SEM,8);self.trace=[];self.locks=[];self.entries=0
        def memory(vm,op,a,n,v,_):self.trace.append(['r' if op==UC_MEM_READ else 'w',a,n,rd(u,a,n) if op==UC_MEM_READ else v&((1<<(8*n))-1)])
        for a,n in ((STATS,12288),*[(a,2) for a in HEADS],*[(a,4) for a in (*CELLS,*TABLES)],*[(r,8192) for r in RINGS]):
            u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory,begin=a,end=a+n-1)
        def lock(vm,op,a,n,v,_):
            need(n==4,'Unexpected semaphore width')
            if op==UC_MEM_READ:
                need(a==LOCK+0xc20 and self.locks==['request'],'Incorrect lock observation')
                put(u,a,0x10300);self.locks.append('grant');self.trace.append(['grant',a,4,0x10300])
            else:
                need((a,v) in ((LOCK+0x1a0,0x340),(LOCK+0xe20,0x300)),'Wrong native lock operation')
                action='request' if v==0x340 else 'release';self.locks.append(action);self.trace.append([action,a,n,v])
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,lock,begin=LOCK,end=LOCK+4095)
        def step(vm,pc,n,_):
            if pc==CODE+0x4212:
                need(rd(u,pc)==0xf1402573,'Unexpected hart CSR')
                u.reg_write(R[10],3);u.reg_write(PC,pc+4)
            elif pc==ENTRY:self.entries+=1
        u.hook_add(UC_HOOK_CODE,step)

    def case(self,group,primary,head,busy):
        u=self.u;u.context_restore(self.context);g=1 if group==2 else group;k=(0 if primary else 2)+int(g!=0)
        size=512 if primary else 128;limit=0xffffffff;stat=STATS+4096*(0 if g==0 else 1 if g==1 else 2)
        base=RINGS[k]+12*head;owner=base+(10 if primary else 8);head_addr=HEADS[k];args=[
            0x12340000+head,1800,0xfedcba98,0x12345678,group,((head*17)&254),1800 if primary else 984]
        for j,p in enumerate(HEADS):put(u,p,head if j==k else 19,2)
        for s in range(3):
            for off in (0x18,0x1c,0x94):put(u,STATS+4096*s+off,limit)
        u.mem_write(base,b'\xa5'*12);put(u,owner,0x9a+int(busy),1);before=bytes(u.mem_read(base,12))
        for j,x in enumerate(args,10):u.reg_write(R[j],x)
        u.reg_write(R[1],STOP);u.reg_write(R[2],TOP);self.entries=0;self.locks=[];self.trace=[]
        u.emu_start(SITE,STOP,count=800)
        need(u.reg_read(PC)==STOP and u.reg_read(R[2])==TOP and [u.reg_read(R[k]) for k in SAVED]==self.saved and
             u.reg_read(R[10])==int(busy) and self.entries==int(self.variant),'Wrong return, entry, or callee-save ABI')
        want_lock=(['request','grant'] if primary else [])+(['release'] if primary or busy else [])
        need(self.locks==want_lock,'Changed semaphore asymmetry')
        next_head=(head+1)%size
        need(all(rd(u,p,2)==(head if busy else next_head) if p==head_addr else rd(u,p,2)==19 for p in HEADS),
             'Cursor moved incorrectly')
        writes=[x for x in self.trace if x[0]=='w']
        slot_writes=([[base+6,2,1800],[base+8,2,1800],[base,4,args[0]],[base+4,2,0xba98],[base+11,1,0x78]] if primary else
                     [[base+4,2,1800],[base+6,2,984],[base,4,args[0]]])+[[owner,1,args[5]|1]]
        offset=0x1c if busy else 0x18 if primary else 0x94;expected=([['w',stat+offset,4,0]] if primary else []) if busy else [
            *[['w',*s] for s in slot_writes],['w',stat+offset,4,0],['w',head_addr,2,next_head]]
        need(writes==expected,'Different exact store sequence')
        if busy:need(bytes(u.mem_read(base,12))==before,'Busy source record changed')
        for s in range(3):
            for off in (0x18,0x1c,0x94):
                want=0 if STATS+4096*s==stat and off==offset and (primary or not busy) else limit
                need(rd(u,STATS+4096*s+off)==want,'Unrelated counter changed')
        return dict(result=u.reg_read(R[10]),trace=self.trace,slot=bytes(u.mem_read(base,12)).hex())

def run(old,new):
    a,b=Enqueue(*old,False),Enqueue(*new,True);count=0;h=sha256();samples={}
    for g in (0,1,2,3,0xffffffff):
        for primary,size in ((False,128),(True,512)):
            for head in range(size):
                for busy in (False,True):
                    key=(g,primary,head,busy);left=a.case(*key);right=b.case(*key)
                    need(left==right,'Original/source differential mismatch: '+str(key))
                    h.update(json.dumps([key,left],separators=(',',':')).encode()+b'\n');count+=1
                    if head==size-1 and g in (0,2,0xffffffff):samples[str(key)]=left
    need(count==6400,'Incomplete valid-cursor matrix')
    try:Enqueue(*old,True)
    except ValueError as e:need(str(e)=='Enqueue image role mismatch','Different role control failure')
    else:raise ValueError('Self comparison accepted')
    return dict(cases=count,trace=h.hexdigest(),samples=samples,primary_heads=512,staged_heads=128,group2_alias=True,
                exact_widths=True,native_semaphore=True,self_comparison_rejected=True,physical=False)
