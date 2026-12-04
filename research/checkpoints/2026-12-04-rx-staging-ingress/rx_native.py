"""Execute the original indication decoder, both FIFO stages and actual ordered host-slot publisher."""
import ctypes
from hashlib import sha256
import struct
from types import SimpleNamespace
from unicorn import Uc, UcError, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn import riscv_const as rv
from ingress_inputs import digest,need
from dispatch import CODE,DATA,MMIO,RINGS,STACK,TOP,STATS,STOP,R,RX,RW,PC,PTR,CACHE,FLAG,rd,put
from slow_rx import FREE_IDS,LOCKPAGE,POOL,DEST,FREE,FENCE
from staged_fifo import BLOCK,LOOP
from candidate import SITE,WRITER
from test_gdma_copy_guard import CompletionDevice

PRODUCE=CODE+0xc284;ENQUEUE=CODE+0xac30;INIT=CODE+0xd2d4;LOOKUP=CODE+0x5200
STATIC=0x3e800000;STAGE=0x3e8a9670;PRIMARY=0x3e8a7858
IND=0x45000000;ADDRESS=0x45100000;BANK=0x47400000;BANK_NC=0x87400000
RECYCLE=0x47500000;PORT=0x47600000;DEST2=DEST+0x9000
IND_PTR=DATA+0x2aa0;IND_IDX=DATA+0x1fd4;IND_GEN=DATA+0x4590
STAGE_IN=DATA+0x2ac4;STAGE_OUT=DATA+0x2a7a;IDS=(7,13)
ETH_HEADER=bytes.fromhex('02000000000202000000000188b5')
TOTAL=1800;SPLIT=(984,816);RING_BYTES=512*24


def stimulus(marker,split=SPLIT):
    need(marker in (0,1) and sum(split)==TOTAL,'Unknown packet stimulus')
    payload=b''.join(sha256(struct.pack('<II',marker,k)).digest() for k in range((TOTAL+31)//32))
    ethernet=ETH_HEADER+payload[:TOTAL-32-14]
    packet=struct.pack('<8I',2<<27|TOTAL,0,1<<7,0,0,0,0,0)+ethernet
    return packet,[packet[:split[0]],packet[split[0]:]]


class Copies(CompletionDevice):
    def __init__(self,u):
        self.completed=[]
        super().__init__(SimpleNamespace(cpu=u,put32=lambda a,v:put(u,a,v),get32=lambda a:rd(u,a),
                         pause_on_launch=False,fault_on_launch=False),channel=3,early_done=True,idle_at=5)

    def write(self,cpu,op,a,n,v,data):
        from test_gdma_copy_guard import GDMA
        if a==GDMA+3*16+8:
            need(not self.control&2 and not self.done&self.bit,'Overlapping or uncleared GDMA submission')
            self.finished=False;self.post_reads=0
        return super().write(cpu,op,a,n,v,data)

    def complete(self):
        if not self.finished:
            self.completed.append([self.source,self.destination,self.length])
        return super().complete()


class Guest:
    def __init__(self,code,data):
        self.u=u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
        for a,n,p in ((CODE,(len(code)+4095)&~4095,RX),(DATA,65536,RW),(STATIC,0xc0000,RW),
                      (MMIO,4096,RW),(STACK,0x8000,RW),(STATS,0x3000,RW),(STOP,4096,RX),
                      (LOCKPAGE,4096,RW),(FREE_IDS,32768,RW),(POOL,65536,RW),(DEST,4096,RW),(DEST2,4096,RW),
                      (IND,0x3000,RW),(ADDRESS,0x2000,RW),(RECYCLE,0x4000,RW),(PORT,4096,RW),
                      *[(b,RING_BYTES,RW) for b in RINGS]):u.mem_map(a,n,p)
        self.backing=ctypes.create_string_buffer(4096)
        for b in (BANK,BANK_NC):u.mem_map_ptr(b,4096,RW,ctypes.addressof(self.backing))
        u.mem_write(CODE,code);u.mem_write(DATA,data);u.emu_start(CODE+0x18,CODE+0x20,count=2)
        self.gp=u.reg_read(R[3]);need(self.gp==DATA+0x13a8,'Wrong bootstrap gp')
        self.hart=0;self.code=code;self.phase='init';self.pc=0;self.events=[];self.slots=[];self.lookups=[]
        self.sem=[];self.in_calls=[];self.publications=[];self.copies=Copies(u);self.shots=[];self.writes=[]
        self.returned=[];self.io=[];self.chip=[];self.cache_ops=[];self.inflight=False
        self.held=None;self.cut=None;self.init_stores=0;self.entered=[]
        u.hook_add(UC_HOOK_CODE,self.step)
        for a,n in ((STAGE,128*12),(PRIMARY,512*12),*[(b,RING_BYTES) for b in RINGS],(FREE_IDS,32768)):
            u.hook_add(UC_HOOK_MEM_WRITE,self.shared,begin=a,end=a+n-1)
        for a,fn in ((MMIO,self.host_io),(LOCKPAGE,self.lock_io),(PORT,self.port_io)):
            u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,fn,begin=a,end=a+4095)

    def step(self,u,pc,n,_):
        self.pc=pc
        if pc==CODE+0x4212:
            need(bytes(u.mem_read(pc,4))==bytes.fromhex('732540f1'),'Wrong hart ID read')
            u.reg_write(R[10],self.hart);u.reg_write(PC,pc+4)
        elif pc==CODE+0x48f4:
            need(self.phase=='init','Unexpected diagnostic after initialization')
            u.reg_write(PC,u.reg_read(R[1]))
        elif pc==LOOKUP:self.lookups.append(u.reg_read(R[10]))
        elif pc in (CODE+0xc56a,CODE+0xc720):
            need(self.phase=='indication' and bytes(u.mem_read(pc,4))==self.code[pc-CODE:pc-CODE+4] and
                 rd(u,pc) in (0xfc270073,0xfc278073),'Unexpected cache service')
            addr=u.reg_read(R[14 if pc==CODE+0xc56a else 15]);self.cache_ops.append(addr);u.reg_write(PC,pc+4)
        elif pc==ENQUEUE:
            self.in_calls.append((u.reg_read(R[1])-4,[u.reg_read(r) for r in R[10:17]]));self.events.append('enqueue')
        elif pc==SITE:
            vs=[u.reg_read(r) for r in R[10:18]]+[rd(u,u.reg_read(R[2]))]
            self.publications.append([u.reg_read(R[1])-4,vs]);self.events.append('publish-call')
        elif pc==WRITER:self.events.append('writer')
        elif pc in (FENCE+2,FENCE+8):
            need(rd(u,pc)==0x0ff0000f,'Wrong production fence');self.events.append('fence')
        elif pc==FREE:
            self.events.append('free');self.returned.append(u.reg_read(R[10]))
            if self.phase=='staging' and len(self.shots)<len(self.copies.completed):
                self.shots.append(self.snapshot())
        if self.phase=='staging' and self.cut=='early' and self.held is None and self.copies.control&2 and self.copies.post_reads==1:
            self.held=self.snapshot()
        if pc in getattr(self,'watched',()):self.entered.append(pc)

    def shared(self,u,op,a,n,v,_):
        if self.phase=='init':self.init_stores+=1;return
        val=v&((1<<(8*n))-1)
        if STAGE<=a<STAGE+1536 or PRIMARY<=a<PRIMARY+6144:
            self.writes.append([self.phase,self.pc,a,n,val])
            if STAGE<=a<STAGE+1536 and (a-STAGE)%12==8:self.events.append('stage-owner' if val&1 else 'stage-clear')
        elif FREE_IDS<=a<FREE_IDS+32768:self.events.append('id');self.writes.append([self.phase,self.pc,a,n,val])
        else:
            slot=(a-RINGS[0])//24;off=(a-RINGS[0])%24
            need(self.phase=='staging' and a<RINGS[0]+RING_BYTES and off in (0,4,8) and n==4 and
                 self.copies.finished and not self.copies.control&2,'Host descriptor written before copy finished')
            self.slots.append([slot,off,val]);self.events.append({0:'owner',4:'info',8:'extra'}[off])

    def host_io(self,u,op,a,n,v,_):
        self.io.append([self.phase,'r' if op==UC_MEM_READ else 'w',a-MMIO,rd(u,a) if op==UC_MEM_READ else v&0xffffffff])
        if op!=UC_MEM_READ:self.events.append('index')

    def port_io(self,u,op,a,n,v,_):
        need(self.phase=='indication' and op!=UC_MEM_READ and n==4 and a in (PORT,PORT+0x108),'Unexpected indication writeback')
        self.chip.append([self.pc,a-PORT,v&0xffffffff])

    def lock_io(self,u,op,a,n,v,_):
        off=a-LOCKPAGE;hart=self.hart
        if op==UC_MEM_READ:
            need(off==((hart&3)<<10)|self.lock and self.sem[-1]==['request',hart,self.lock],'Wrong semaphore read')
            put(u,a,0x10000|(hart<<8));self.sem.append(['grant',hart,self.lock])
        elif v==(hart<<8)|0x40:
            need(0x180<=off<0x200 and n==4,'Wrong semaphore acquire');self.lock=off-0x180
            self.sem.append(['request',hart,self.lock])
        else:
            bit=off&0x7f
            need(v==hart<<8 and off==(0x200|((hart&3)<<10)|bit) and n==4,'Wrong semaphore release')
            self.sem.append(['release',hart,bit])

    def call(self,pc,args=(),*,end=STOP,regs=None,count=150000):
        u=self.u
        for k in range(1,32):u.reg_write(R[k],0x51000000+k)
        for k,v in {1:STOP,2:TOP+0x4000,3:self.gp,**(regs or {})}.items():u.reg_write(R[k],v)
        for k,v in enumerate(args,10):u.reg_write(R[k],v)
        u.reg_write(rv.UC_RISCV_REG_MSTATUS,8);sp=u.reg_read(R[2]);u.mem_write(sp-0x400,b'\xa5'*0x500)
        try:u.emu_start(pc,end,count=count)
        except UcError as ex:raise ValueError(f'{self.phase} guest PC {u.reg_read(PC):#x}, last {self.pc:#x}: {self.events[-10:]}') from ex
        need(u.reg_read(PC)==end and u.reg_read(R[2])==sp,'Incomplete '+self.phase+' at '+hex(u.reg_read(PC)))
        return u.reg_read(R[10])

    def init(self):
        u=self.u;u.mem_write(0x3e8a6000,b'\xa5'*0x4000)
        # The native FIFO initializer ends in a tail call to the separate checked statistics allocator.
        # Stop at that boundary; the isolated packet fixture is not an admitted allocation session.
        for group in (0,1):self.call(INIT,[group],end=CODE+0xa364)
        expected=[0x102,0x104,0x103,0x105]
        need(self.lookups==expected and rd(u,DATA+0x4594)==STAGE and rd(u,DATA+0x1f48)==PRIMARY and
             rd(u,STAGE_IN,2)==rd(u,STAGE_OUT,2)==0 and bytes(u.mem_read(STAGE,1536))==
             (b'\xff'*4+b'\0'*5+b'\xa5'*3)*128 and bytes(u.mem_read(PRIMARY,6144))==(b'\xff'*4+b'\0'*8)*512,
             'Wrong original static resource selection or initialized FIFO contents: '+str(self.lookups))
        self.tables=[STATS+4096*k for k in range(3)]
        for addr,v in zip(PTR,self.tables):put(u,addr,v)
        self.sem.clear()

    def fixture(self,head,marker,mode,split=SPLIT):
        need(mode in ('normal','stale','address-stale'),'Unknown indication mode')
        u=self.u;self.head=head;self.stage_head=127 if head==511 else 17;self.cut='early';self.split=split
        self.packet,self.parts=stimulus(marker,split);self.marker=marker
        self.in_head=1535 if head==511 else 31;self.gen=7 if head==511 else 3;self.serial=0x415
        self.rxd=IND+8*self.in_head;self.adt=ADDRESS+8*(self.serial&1023);self.block=BANK+3*128
        self.sidx=[(self.stage_head+k)%128 for k in range(2)]
        self.slidx=[(head+k)%512 for k in range(2)]
        self.bufs=[POOL+2048*k for k in IDS];self.hosts=(DEST,DEST2)
        for j,ring in enumerate(RINGS):
            put(u,CACHE[j],ring);put(u,MMIO+0x180+16*j,ring&0x3fffffff);put(u,MMIO+0x188+16*j,head if not j else 19)
        put(u,FLAG,0,1);put(u,STAGE_IN,self.stage_head,2);put(u,STAGE_OUT,self.stage_head,2)
        put(u,IND_PTR,IND);put(u,IND_IDX,self.in_head);put(u,IND_GEN,self.gen,1);put(u,DATA+0x458c,ADDRESS)
        put(u,DATA+0x396c,POOL&0x3fffffff);put(u,DATA+0x4610,PORT);put(u,DATA+0x2a9c,PORT+0x100)
        put(u,DATA+0x3908,127,1);put(u,DATA+0x2ce4,BANK);put(u,DATA+0x4634,RECYCLE);put(u,DATA+0x1f40,8191,2)
        put(u,RECYCLE+2*8191,0xffff,2);put(u,DATA+0x21f0,1,2);put(u,DATA+0x1ba8,6)
        put(u,self.gp+0x7e0,FREE_IDS);put(u,self.gp+0x7d8,0x3fff,2);put(u,self.gp+0x7e4,7)
        u.mem_write(FREE_IDS,b'\xff'*32768)
        for i in range(1536):put(u,IND+i*8+4,((self.gen+3)&7)<<29)
        put(u,self.rxd,(self.serial<<16)|0x400);put(u,self.rxd+4,((self.gen+(mode=='stale'))%8<<29)|1)
        put(u,self.adt,self.block);put(u,self.adt+4,(((self.serial>>10)+int(mode=='address-stale'))<<24)|(2<<4))
        for j in range(2):
            put(u,self.block+24*j+4,(split[j]<<16)|(int(j==1)<<30));put(u,self.block+24*j+16,IDS[j],2)
            put(u,self.bufs[j],0x00140006+j);u.mem_write(self.bufs[j]+128,self.parts[j])
            put(u,RINGS[0]+24*self.slidx[j]+12,(self.hosts[j]&0x3fffffff)|0x80000000)
            u.mem_write(self.hosts[j],b'\xa5'*4096)

    def snapshot(self):
        return tuple((bytes(self.u.mem_read(RINGS[0]+24*k,24)),bytes(self.u.mem_read(d,2048)))
                     for k,d in zip(self.slidx,self.hosts))

    def indication(self,mode):
        self.phase='indication';self.hart=0;u=self.u;self.events=[]
        ret=self.call(PRODUCE)
        if mode=='stale':
            need(ret==1 and not self.in_calls and not self.writes and not self.chip and not self.cache_ops and
                 rd(u,IND_IDX)==self.in_head and rd(u,STAGE_IN,2)==self.stage_head and not self.io,'Stale indication accepted')
            return
        if mode=='address-stale':
            need(ret==0 and not self.in_calls and not self.writes and not self.cache_ops and not self.io and
                 rd(u,IND_IDX)==(self.in_head+1)%1536 and rd(u,STAGE_IN,2)==self.stage_head and
                 rd(u,self.adt+7,1)==255 and rd(u,RECYCLE+2*8191,2)==65535 and rd(u,DATA+0x1f40,2)==8191 and
                 [v for _,_,v in self.chip]==[(self.serial<<16)|0x400,self.in_head],
                 'Stale address generation submitted payload or returned a source')
            return
        need(ret==0 and self.cache_ops==[self.block&0x3fffffff|0x80000000] and rd(u,IND_IDX)==(self.in_head+1)%1536 and
             rd(u,IND_GEN,1)==(self.gen+int(self.in_head==1535))%8 and rd(u,self.adt+7,1)==255 and
             rd(u,RECYCLE+2*8191,2)==3 and rd(u,DATA+0x1f40,2)==0 and rd(u,STAGE_IN,2)==(self.stage_head+2)%128 and
             rd(u,STAGE_OUT,2)==self.stage_head and not self.io,'Wrong indication accounting or FIFO advancement')
        need([v for _,_,v in self.chip]==[(self.serial<<16)|0x400,self.in_head] and
             [a for _,a,_ in self.chip]==[0,0x108],'Different producer acknowledgement')
        expected=[];stores=[]
        for j,k in enumerate(self.sidx):
            flags=0x44 if j==0 else 0x4a
            expected.append((CODE+0xc900,[IDS[j],TOTAL,0,0,1,flags,self.split[j]]))
            base=STAGE+12*k
            stores.extend([[base+4,2,TOTAL],[base+6,2,self.split[j]],[base,4,IDS[j]],[base+8,1,flags|1]])
            need(bytes(u.mem_read(base,12))==struct.pack('<IHHB3s',IDS[j],TOTAL,self.split[j],flags|1,b'\xa5'*3),
                 'Different native staging record')
        need(self.in_calls==expected and [e[2:] for e in self.writes if e[0]=='indication']==stores and
             not self.sem and not self.copies.launches and rd(u,self.bufs[0])==((TOTAL<<3)|1) and
             rd(u,self.bufs[1])==0x00140007,
             'No genuine two-part enqueue from upstream producer')

    def consume(self):
        self.phase='staging';self.hart=3;u=self.u
        regs={9:0x3fffffff,19:0x40000000,20:DATA+0x4594,23:0x2000,24:DATA+0x396c,26:PTR[1]}
        self.call(BLOCK,end=LOOP,regs=regs)
        need(self.returned==list(IDS) and rd(u,FREE_IDS+0x7ffe,2)==IDS[0] and rd(u,FREE_IDS,2)==IDS[1] and
             rd(u,self.gp+0x7e4)==9 and rd(u,STAGE_OUT,2)==rd(u,STAGE_IN,2)==(self.stage_head+2)%128 and
             len(self.shots)==2 and len(self.publications)==2 and len(self.slots)==6,'Missing two distinct publications or source returns')
        for j,k in enumerate(self.sidx):
            arg=self.publications[j];source=(self.bufs[j]&0x3fffffff|0x80000000)+128
            need(arg==[CODE+0xe6fa,[source,TOTAL,0,0,0,17+j,self.split[j],j,rd(u,self.bufs[j])]] and
                 self.copies.completed[j]==[source,(self.hosts[j]&0x3fffffff)|0x80000000,self.split[j]] and
                 bytes(u.mem_read(self.hosts[j],4096))==self.parts[j]+b'\xa5'*(4096-self.split[j]) and
                 bytes(u.mem_read(STAGE+12*k,12))==b'\xff'*4+bytes(5)+b'\xa5'*3,'Wrong per-fragment identity or bytes')
            slot=self.shots[-1][j][0];ctrl,info,meta=struct.unpack_from('<3I',slot)
            need(ctrl&0x3fffffff==(1|(self.split[j]<<1)|(TOTAL<<15)|(j<<29)) and info>>29==2 and
                 meta==rd(u,self.bufs[j]),'Wrong host fragment descriptor')
        need(self.held and not any(r[0][0]&1 for r in self.held) and not self.held[0][1].strip(b'\xa5') and
             self.shots[0][0][0][0]&1 and not self.shots[0][1][0][0]&1 and not self.shots[0][1][1].strip(b'\xa5') and
             [v for _,rw,off,v in self.io if rw=='w']==[(self.head+1)%512,(self.head+2)%512] and
             all(off==0x188 for _,_,off,_ in self.io) and self.sem==[['request',3,24],['grant',3,24],['release',3,24]]*2,
             'Wrong checkpoint in the middle of a fragmented transfer')
        need(self.events==['enqueue','stage-owner','enqueue','stage-owner']+
             ['publish-call','writer','extra','info','fence','owner','fence','index','free','id','stage-clear']*2,
             'Different cross-actor order: '+str(self.events))
        return self.shots[0],self.shots[1]
