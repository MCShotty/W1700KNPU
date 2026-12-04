"""Execute the original FIFO caller, guarded copy, ordered descriptor writer and source-ID return."""
from hashlib import sha256
import struct
from types import SimpleNamespace
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import riscv_const as rv
from candidate import SITE,WRITER,need
from dispatch import CODE,DATA,MMIO,RINGS,STACK,STATS,STOP,R,RW,RX,PC,PTR,CACHE,FLAG,TOP,put,rd
from test_gdma_copy_guard import CompletionDevice

WORK=CODE+0xa3f6;FREE=CODE+0x4d0e;FENCE=CODE+0x5402c
FIFO=(0x42300000,0x42400000);FIFO_BASE=(DATA+0x2aa8,DATA+0x1f48);FIFO_CURSOR=(DATA+0x2cec,DATA+0x2aac)
FREE_IDS=0x42600000;LOCKPAGE=0x1ec03000;POOL=0x47000000;DEST=0x47200000;BUF_ID=7
META=0x12340542;FLOW=17;REASON=1;LEN=96


def frame(kind,marker=0):
    ethernet=bytes.fromhex('02000000000202000000000188b5')
    if kind=='naked':return ethernet+bytes(range(82))
    need(kind=='normal' and marker in (0,1),'Unknown RX frame')
    rxd=struct.pack('<8I',(2<<27)|LEN,0,1<<7,0,0,0,0,0)
    return rxd+ethernet+bytes(i^(0x5a if marker else 0) for i in range(50))


def sample(image,data,g,head,scenario,kind,pattern,marker=0):
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);payload=frame(kind,marker);need(len(payload)==LEN,'Unexpected input size')
    for a,n,perm in ((CODE,(len(image)+4095)&~4095,RX),(DATA,65536,RW),(STOP,4096,RX),(STACK,8192,RW),
                     (STATS,12288,RW),(MMIO,4096,RW),(LOCKPAGE,4096,RW),(FREE_IDS,32768,RW),
                     (POOL,32768,RW),(DEST-4096,8192,RW),*[(b,12288,RW) for b in RINGS],*[(b,8192,RW) for b in FIFO]):
        u.mem_map(a,n,perm)
    u.mem_write(CODE,image);u.mem_write(DATA,data);u.emu_start(CODE+0x18,CODE+0x20,count=2);gp=u.reg_read(R[3])
    need(gp==DATA+0x13a8,'Wrong startup gp')
    for j,b in enumerate(RINGS):
        put(u,PTR[j],STATS+j*4096);put(u,CACHE[j],0);put(u,FIFO_BASE[j],FIFO[j]);put(u,FIFO_CURSOR[j],head if j==g else 0,2)
        put(u,MMIO+0x180+16*j,b&0x3fffffff);put(u,MMIO+0x188+16*j,head if j==g else 43)
    put(u,PTR[2],STATS+8192);put(u,FLAG,1,1);put(u,DATA+0x396c,POOL&0x3fffffff)
    put(u,DATA+0x1ba8,6);put(u,gp+0x7e0,FREE_IDS);put(u,gp+0x7d8,0x3fff,2);put(u,gp+0x7e4,7)
    free=FREE_IDS+2*0x3fff;put(u,free,0xffff,2);idx=MMIO+0x188+16*g;slot=RINGS[g]+24*head
    look=RINGS[g]+24*((head+2)%512);put(u,look,int(scenario=='busy'),1);put(u,slot+12,0x87200000)
    queue=FIFO[g]+12*head;item=struct.pack('<IHHHBB',BUF_ID,FLOW,LEN,LEN,1|2|(8<<2),REASON);u.mem_write(queue,item)
    buf=POOL+0x800*BUF_ID;put(u,buf,META);u.mem_write(buf+0x80,payload);u.mem_write(DEST,b'\xa5'*4096)
    u.mem_write(DEST-4096,b'\x3c'*4096)
    u.mem_write(TOP-0x400,bytes([pattern])*0x400);u.reg_write(rv.UC_RISCV_REG_MSTATUS,8)
    dev=CompletionDevice(SimpleNamespace(cpu=u,put32=lambda a,v:put(u,a,v),get32=lambda a:rd(u,a),
                         pause_on_launch=False,fault_on_launch=False),channel=3,early_done=scenario in ('early','held'),
                         idle_at=None if scenario=='held' else 5)
    events=[];io=[];scalls=[];semaphore=[];stores=[];early=None;pass_no=0
    def code(vm,pc,n,_):
        nonlocal early
        if pc==CODE+0x4212:
            need(bytes(u.mem_read(pc,4))==bytes.fromhex('732540f1'),'Wrong hart-ID CSR')
            u.reg_write(R[10],3);u.reg_write(PC,pc+4)
        elif pc==SITE:
            args=[u.reg_read(R[k]) for k in range(10,18)]+[rd(u,u.reg_read(R[2]))]
            need(args==[(buf&0x3fffffff|0x80000000)+0x80,LEN,g,FLOW,REASON,8,LEN,1,META] and
                 u.reg_read(R[1])==CODE+0xa574,'Wrong FIFO caller, source-head offset, or metadata')
            scalls.append(args);events.append('ring')
        elif pc==WRITER:
            need(u.reg_read(R[10])==slot and u.reg_read(R[2])==TOP-80-32,'Different original writer stack or slot')
            events.append('writer')
        elif pc in (FENCE+2,FENCE+8):
            need(bytes(u.mem_read(pc,4))==bytes.fromhex('0f00f00f'),'Wrong publication fence');events.append('fence')
        elif pc==FREE:
            need(u.reg_read(R[10])==BUF_ID,'Non-source identifier returned');events.append('free-call')
        elif pc==CODE+0xa574:events.append('ring-ok' if u.reg_read(R[10])==0 else 'ring-busy')
        if scenario=='early' and early is None and dev.post_reads==1 and dev.control&2:
            need(dev.done&8 and not dev.finished and not dev.copies and not stores and rd(u,free,2)==0xffff and
                 bytes(u.mem_read(queue,12))==item and bytes(u.mem_read(DEST,LEN))==b'\xa5'*LEN and rd(u,idx)==head,
                 'Early DONE released a source or published a destination')
            early=dict(owner=rd(u,slot),producer=rd(u,idx),source_pending=True,copies=0);u.emu_stop()
    u.hook_add(UC_HOOK_CODE,code)
    def mmio(vm,op,a,n,v,_):
        need(n==4,'Partial host-adapter register');action='r' if op==UC_MEM_READ else 'w'
        io.append([pass_no,action,a-MMIO,rd(u,a) if action=='r' else v&0xffffffff])
        if action=='w':events.append('index')
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mmio,begin=MMIO,end=MMIO+4095)
    def shared(vm,op,a,n,v,_):
        if a==free:
            need(n==2 and v==BUF_ID,'Wrong free-list publication');events.append('source-id')
        elif slot<=a<slot+24:
            need(n==4 and a-slot in (0,4,8) and dev.finished and dev.copies==1 and not dev.control&2 and
                 bytes(u.mem_read(DEST,LEN+4))==payload+b'\xa5'*4,'Descriptor preceded completed copy')
            events.append({0:'owner',4:'info',8:'extra'}[a-slot]);stores.append([a-slot,v&0xffffffff])
        else:raise ValueError('Wrong destination or free slot')
    for b,n in [*[(r,12288) for r in RINGS],(FREE_IDS,32768)]:u.hook_add(UC_HOOK_MEM_WRITE,shared,begin=b,end=b+n-1)
    def sem(vm,op,a,n,val,_):
        if op==UC_MEM_READ:
            need(a==LOCKPAGE+0xc18 and semaphore==[['request',0x340]],'Wrong semaphore owner-read')
            put(u,a,0x10300);semaphore.append(['observed-modeled-grant',0x10300])
        else:
            need((a,val) in ((LOCKPAGE+0x198,0x340),(LOCKPAGE+0xe18,0x300)),'Wrong hardware lock access')
            semaphore.append(['request' if a==LOCKPAGE+0x198 else 'release',val])
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,sem,begin=LOCKPAGE,end=LOCKPAGE+4095)
    history=[]
    for pass_no in range(2 if scenario=='busy' else 1):
        if pass_no:put(u,look,0,1)
        u.reg_write(R[1],STOP);u.reg_write(R[2],TOP);u.reg_write(R[10],g)
        u.emu_start(WORK,STOP,count=1800 if scenario=='held' else 60000)
        if scenario=='held':
            need(u.reg_read(PC)!=STOP and dev.post_reads>15 and dev.launches==1 and dev.control&2 and dev.done&8 and
                 not dev.copies and not stores and not semaphore and rd(u,free,2)==0xffff and rd(u,idx)==head and
                 rd(u,FIFO_CURSOR[g],2)==head and bytes(u.mem_read(queue,12))==item and
                 bytes(u.mem_read(DEST,4096))==b'\xa5'*4096 and events==['ring','writer'] and not any(x[1]=='w' for x in io),
                 'Persistent ACTIVE/DONE permitted progress')
            record=bytes(u.mem_read(slot,24));page=bytes(u.mem_read(DEST,LEN+4))
            return dict(group=g,head=head,scenario=scenario,kind=kind,stack_byte=pattern,history=[],early=None,io=io,
                        source_id=None,writer_args=scalls,stores=stores,events=events,copy=dict(launches=1,copies=0,enable=True),
                        descriptor=sha256(record).hexdigest(),page=sha256(page).hexdigest(),instruction_budget=1800,
                        semaphore=[],host_tx_token_reclaimed=False,physical_irq=False),record,page
        if scenario=='early' and u.reg_read(PC)!=STOP:
            need(early is not None,'Unexpected stop before completion');u.emu_start(u.reg_read(PC),STOP,count=60000)
        need(u.reg_read(PC)==STOP and u.reg_read(R[2])==TOP and not any(x[2] in (0x30,0x34,0x38) for x in io),
             'Unbalanced caller or direct IRQ access')
        history.append(dict(pass_number=pass_no,producer=rd(u,idx),fifo_cursor=rd(u,FIFO_CURSOR[g],2),source_id=rd(u,free,2),
                            consumed=bytes(u.mem_read(queue,12))==b'\xff'*4+bytes(8),copies=dev.copies,events=events.copy()))
    success=scenario!='busy' or g==0;target=(head+1)%512;retained=scenario=='busy' and g==0
    need((early is not None)==(scenario=='early') and history[-1]['consumed'] and history[-1]['source_id']==BUF_ID and
         rd(u,gp+0x7d8,2)==0 and rd(u,gp+0x7e4)==8 and events.count('source-id')==1 and dev.copies==int(success) and
         history[-1]['producer']==(target if success else head) and history[-1]['fifo_cursor']==target and
         semaphore==[['request',0x340],['observed-modeled-grant',0x10300],['release',0x300]] and
         bytes(u.mem_read(buf+0x80,LEN))==payload and rd(u,buf)==META,'Different source lifetime or cursor')
    if scenario=='busy':
        first=history[0];need(first['producer']==head and first['copies']==0 and
            first['consumed']==(not retained) and first['source_id']==(0xffff if retained else BUF_ID) and
            first['fifo_cursor']==(head if retained else target) and
            [x[3] for x in io if x[:2]==[0,'w']]==[(head-1)%512,head],'Wrong congestion pulse/queue disposition')
    if success:
        start=events.index('writer');need(events[start:]==['writer','extra','info','fence','owner','fence','index','ring-ok','free-call','source-id']
            and len(stores)==3 and rd(u,slot)&0x3fffffff==1|(LEN<<1)|(LEN<<15)|(1<<29)
            and rd(u,slot+4)&0xfc1fffff==FLOW|(REASON<<16)|(8<<26) and rd(u,slot+8)==META and
            rd(u,slot+12)==0x87200000 and bytes(u.mem_read(DEST,LEN+4))==payload+b'\xa5'*4 and
            dev.source==(buf&0x3fffffff|0x80000000)+0x80 and dev.destination==0x87200000 and dev.length==LEN,'Incomplete real writer')
    else:need(not stores and events.count('ring')==1 and bytes(u.mem_read(DEST,LEN))==b'\xa5'*LEN,'Dropped RX1 delivered data')
    need(bytes(u.mem_read(DEST-4096,4096))==b'\x3c'*4096 and bytes(u.mem_read(DEST+LEN,4096-LEN))==b'\xa5'*(4096-LEN),
         'DMA overwrote the destination guard')
    record=bytes(u.mem_read(slot,24));page=bytes(u.mem_read(DEST,LEN+4))
    return dict(group=g,head=head,scenario=scenario,kind=kind,stack_byte=pattern,history=history,early=early,io=io,
                writer_args=scalls,descriptor=sha256(record).hexdigest(),page=sha256(page).hexdigest(),stores=stores,
                copy=dev.summary(),semaphore=semaphore,source_id=BUF_ID,host_tx_token_reclaimed=False,
                physical_irq=False),record,page
