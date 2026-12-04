"""Exercise the secondary worker's FIFO iteration, including the native secondary RX0 retry call."""
import struct
from types import SimpleNamespace
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import riscv_const as rv
from candidate import SITE,WRITER,need,digest
from dispatch import CODE,DATA,MMIO,RINGS,STACK,STATS,R,RW,RX,PC,PTR,CACHE,FLAG,TOP,put,rd
from slow_rx import POOL,DEST,FREE_IDS,LOCKPAGE,FREE,FENCE,META,BUF_ID,frame
from test_gdma_copy_guard import CompletionDevice
from emulation_layout import STATE

STAGE=0x42500000;LOOP=CODE+0xe4cc;BLOCK=CODE+0xe51e
CALLS=(CODE+0xe6fa,CODE+0xe7da)


def run(code,data,head,scenario):
    need(scenario in ('first','retry','exhaust','no-budget','bad-shape','empty','wrong-hart'),'Unknown staging run')
    hart=1 if scenario=='wrong-hart' else 3
    allowed=scenario not in ('bad-shape','empty');busy=scenario in ('retry','exhaust','no-budget')
    success=scenario in ('first','retry');cap=int(scenario in ('retry','exhaust'))
    ix=127 if head==511 else 17;u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);idx=MMIO+0x188
    for a,n,p in ((CODE,(len(code)+4095)&~4095,RX),(DATA,65536,RW),(STACK,8192,RW),(MMIO,4096,RW),
                  (STAGE,4096,RW),(STATS,12288,RW),(POOL,32768,RW),(DEST,4096,RW),(LOCKPAGE,4096,RW),
                  (FREE_IDS,32768,RW),*[(a,12288,RW) for a in RINGS]):u.mem_map(a,n,p)
    u.mem_write(CODE,code);u.mem_write(DATA,data);u.emu_start(CODE+0x18,CODE+0x20,count=2);gp=u.reg_read(R[3])
    need(gp==DATA+0x13a8,'Wrong boot gp')
    # Only live-in registers of the independently decoded staging block. No READY or startup flag is changed.
    for k,v in {2:TOP,9:0x3fffffff,19:0x40000000,20:DATA+0x4594,23:0x2000,24:DATA+0x396c,26:PTR[1]}.items():
        u.reg_write(R[k],v)
    for j,addr in enumerate(PTR):put(u,addr,STATS+j*4096)
    for j,b in enumerate(RINGS):
        put(u,CACHE[j],b);put(u,MMIO+0x180+16*j,b&0x3fffffff);put(u,MMIO+0x188+16*j,head if not j else 43)
    slot=RINGS[0]+24*head;look=RINGS[0]+24*((head+2)%512);source=POOL+2048*BUF_ID
    put(u,FLAG,0,1);put(u,DATA+0x4594,STAGE);put(u,DATA+0x2a7a,ix,2);put(u,DATA+0x21f0,cap,2)
    put(u,DATA+0x396c,POOL&0x3fffffff);put(u,slot+12,0x87200000);put(u,look,int(busy),1)
    put(u,gp+0x7e0,FREE_IDS);put(u,gp+0x7d8,0x3fff,2);put(u,gp+0x7e4,7);put(u,DATA+0x1ba8,6)
    free=FREE_IDS+2*0x3fff;put(u,free,0xffff,2);ent=STAGE+12*ix;length,segment=96,71
    flags=0 if scenario=='empty' else 0x2b if scenario=='bad-shape' else 0x27
    item=struct.pack('<IHHB3s',BUF_ID,length,segment,flags,b'xyz');u.mem_write(ent,item)
    payload=frame('normal',1);put(u,source,META);u.mem_write(source+128,payload);u.mem_write(DEST,b'\xa5'*4096)
    u.reg_write(rv.UC_RISCV_REG_MSTATUS,8)
    model=CompletionDevice(SimpleNamespace(cpu=u,put32=lambda a,v:put(u,a,v),get32=lambda a:rd(u,a),
                           pause_on_launch=False,fault_on_launch=False),channel=3,early_done=True,idle_at=5)
    calls=[];args=[];effects=[];sem=[];index=[];reads=[];fences=[];seen=[]
    def step(vm,pc,n,_):
        if pc in CALLS:calls.append(pc)
        if pc==SITE:
            vs=[vm.reg_read(R[k]) for k in range(10,18)]+[rd(u,vm.reg_read(R[2]))]
            need(calls and vm.reg_read(R[1])==calls[-1]+4 and vs==[(source&0x3fffffff|0x80000000)+128,
                 length,0,0,0,9,segment,1,META] and bytes(vm.mem_read(ent,12))==item,'Wrong staged packet ABI')
            args.append(vs)
        elif pc==CALLS[0]+4 and busy:
            need(vm.reg_read(R[10])==0xffffffff and index==[(head-1)%512,head] and not model.copies and rd(u,free,2)==0xffff,
                 'First FIFO attempt did not fail without returning the source')
            if scenario=='retry':put(u,look,0,1)
        elif pc==CODE+0x4212:
            need(bytes(u.mem_read(pc,4))==bytes.fromhex('732540f1'),'Wrong hart CSR')
            u.reg_write(R[10],hart);u.reg_write(PC,pc+4)
        elif pc==CODE+0x44bd0 and hart==1:
            need(bytes(u.mem_read(pc,4))==bytes.fromhex('0100fdbf') and rd(u,STATE+16)==1,'Unexpected guarded park')
            u.emu_stop()
        elif pc==WRITER:effects.append('writer')
        elif pc in (FENCE+2,FENCE+8):
            need(bytes(u.mem_read(pc,4))==bytes.fromhex('0f00f00f'),'Missing real fence');fences.append(pc);effects.append('fence')
        elif pc==FREE:
            need(vm.reg_read(R[10])==BUF_ID and rd(u,ent)==BUF_ID,'Cleared or wrong source');effects.append('free')
    def mmio(vm,op,a,n,v,_):
        need(n==4 and a==idx,'Unexpected staging MMIO')
        if op==UC_MEM_READ:reads.append(rd(u,a))
        else:index.append(v);effects.append('index')
    def shared(vm,op,a,n,v,_):
        if a==free:need((n,v)==(2,BUF_ID),'Returned wrong source');effects.append('id')
        else:
            need(a-slot in (0,4,8) and n==4 and model.copies==1 and not model.control&2 and
                 bytes(u.mem_read(DEST,96))==payload,'Invalid slot store before completed DMA')
            effects.append({0:'owner',4:'info',8:'extra'}[a-slot])
    def semaphore(vm,op,a,n,v,_):
        if op==UC_MEM_READ:
            need(a==LOCKPAGE+0xc18 and sem==['request'],'Wrong modeled hart/lock');put(u,a,0x10300);sem.append('grant')
        else:
            need((a,v) in ((LOCKPAGE+0x198,0x340),(LOCKPAGE+0xe18,0x300)),'Wrong semaphore operation')
            sem.append('request' if v==0x340 else 'release')
    u.hook_add(UC_HOOK_CODE,step)
    for a,n in [*[(b,12288) for b in RINGS],(FREE_IDS,32768)]:
        u.hook_add(UC_HOOK_MEM_WRITE,shared,begin=a,end=a+n-1)
    for addr,fn in ((LOCKPAGE,semaphore),(MMIO,mmio)):u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,fn,begin=addr,end=addr+4095)
    def ready(vm,op,a,n,v,_):seen.append(a)
    for a in (DATA+0x4708,DATA+0x46f8,DATA+0x46f0):
        u.hook_add(UC_HOOK_MEM_WRITE,ready,begin=a,end=a)
    u.emu_start(BLOCK,LOOP,count=90000)
    if hart==1:
        need(u.reg_read(PC)==CODE+0x44bd0 and calls==[CALLS[0]] and effects==['writer'] and not model.launches and
             not index and not sem and not seen and rd(u,free,2)==0xffff and bytes(u.mem_read(ent,12))==item and
             bytes(u.mem_read(DEST,4096))==b'\xa5'*4096,'Wrong hart made unauthorized copy progress')
        return dict(head=head,stage_cursor=ix,scenario=scenario,hart=hart,calls=calls,args=args,effects=effects,
                    writes=[],copies=0,fifo_next=ix,source_returned=False,fault_park=True,physical=False)
    need(u.reg_read(PC)==LOOP and u.reg_read(R[2])==TOP and not seen,
         'Incomplete staging iteration: '+str((hex(u.reg_read(PC)),hex(u.reg_read(R[2])),seen,calls,effects)))
    expected=([CALLS[0]] if allowed else [])+([CALLS[1]] if cap else [])
    pulse=[(head-1)%512,head];next_idx=(head+1)%512
    target=(pulse if busy else [])+(pulse if scenario=='exhaust' else [])+([next_idx] if success else [])
    consumed=scenario!='empty';stats=STATS+4096
    need(calls==expected and len(args)==len(calls) and index==target and reads==[head]*len(calls) and
         model.copies==int(success) and rd(u,free,2)==(BUF_ID if consumed else 0xffff) and
         rd(u,DATA+0x2a7a,2)==((ix+1)%128 if consumed else ix) and rd(u,gp+0x7e4)==7+int(consumed) and
         rd(u,stats+0xbc)==int(success) and rd(u,stats+0x88)==int(busy) and rd(u,stats+0xc0)==int(consumed) and
         sem==(['request','grant','release'] if consumed else []) and bytes(u.mem_read(ent,12))==
         (b'\xff'*4+b'\0'*5+b'xyz' if consumed else item),'Staging call, source, stats or retry mismatch')
    need(bytes(u.mem_read(DEST,4096))==(payload+b'\xa5'*(4096-96) if success else b'\xa5'*4096) and
         rd(u,slot)&0x3fffffff==((1|(segment<<1)|(length<<15)|(1<<29)) if success else 0) and
         rd(u,slot+4)&0xfc1fffff==((9<<26) if success else 0) and rd(u,slot+8)==(META if success else 0) and
         effects==['index']*(len(target)-int(success))+(['writer','extra','info','fence','owner','fence','index'] if success else [])+
         (['free','id'] if consumed else []),'Wrong staging descriptor or publication order')
    return dict(head=head,stage_cursor=ix,scenario=scenario,hart=hart,calls=calls,args=args,effects=effects,writes=index,copies=model.copies,
                fifo_next=rd(u,DATA+0x2a7a,2),source_returned=consumed,stack_arg_checked=True,
                page=digest(bytes(u.mem_read(DEST,100))),slot=digest(bytes(u.mem_read(slot,24))),physical=False)
