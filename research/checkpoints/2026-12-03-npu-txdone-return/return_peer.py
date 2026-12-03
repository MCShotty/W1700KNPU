"""Execute the checked NPU TXDONE worker and the slow host-RX producer on a normal device-shaped v5 notification."""
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import sys

from unicorn import (Uc, UcError, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ)
from unicorn import riscv_const as rv

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE.parent/'2026-12-03-npu-tx-submit'),str(HERE.parent/'2026-12-03-host-tx')]
from wire import CODE,DATA,MMIO,STOP,R,put,rd,require,checked,CHECKED,RW,RX
from peer import MANIFEST,bus,uncached,GDMA

LOCKS=0x1ec03000
TXDONE,IDMAP,PACKET_IDS,HW_IDS,PRIVATE,DEVREG,HOST_RING=(
    0x41000000,0x41100000,0x41200000,0x41300000,0x41400000,0x41500000,0x41600000)
STATS,STACK,PACKET,HOSTBUF=0x42000000,0x42100000,0x47000000,0x47200000
INVOKE=CODE+0xb0a6
FORWARD=CODE+0xa3f6
POOL_ID,REPLACEMENT=5,9
HARDWARE_COUNT,HOST_COUNT=8192,16384
PENDING=CODE+0x53000
HOT_FIXTURES=(TXDONE,IDMAP,PACKET_IDS,HW_IDS,PRIVATE,DEVREG,HOST_RING,STATS,STACK,STOP)


def notification(tokens, version=5):
    require(1<=len(tokens)<=8 and all(0<=v<HARDWARE_COUNT+HOST_COUNT for v in tokens),'Unexpected test token')
    ids=list(tokens)+([0x7fff] if len(tokens)%2 else [])
    words=[0,version<<16,1<<31,1<<30]+[a|(b<<15) for a,b in zip(ids[::2],ids[1::2])]
    words[0]=(6<<27)|(len(tokens)<<16)|len(words)*4
    return struct.pack('<'+'I'*len(words),*words)


class ReturnPeer:
    def __init__(self,pair,*,pins=CHECKED,manifest_pin=MANIFEST,retry=False):
        self.code,self.data=[checked(pair/n,p) for n,p in zip(('CODE.bin','DATA.bin'),pins)]
        manifest=json.loads(checked(pair/'manifest.json',manifest_pin))
        self.hooks={r['site']:r for r in manifest['hooks']}
        self.retry=retry
        if retry:
            state,=[r for r in manifest['sections'] if r['start']<PENDING+4096 and PENDING<r['end']]
            require((state['start'],state['end'],state['flags'],state['zero_fill'])==(PENDING,PENDING+12,3,True),
                    'Pending ownership must have its own nonexecuting page')
            for off,name in ((0xb0a8,'w1700k_txdone_retry'),(0xb1e8,'w1700k_txdone_publish'),(0xa5b6,'w1700k_rx0_defer')):
                require(self.hooks[CODE+off]['symbol']==name,'Missing return worker')
        for addr,sym in ((CODE+0x4d80,'npu_emulation_packet_entry'),(CODE+0x4d92,'npu_emulation_desc10_packet_guard'),
                         (CODE+0x53a6,'npu_emulation_gdma_copy')):
            row=self.hooks[addr]
            after=bytes.fromhex(row['after'])
            require(row['symbol']==sym and self.code[addr-CODE:addr-CODE+len(after)]==after,'Wrong installed hook')

    def receive(self, tokens, *,limit=HARDWARE_COUNT,mode='ready',version=5,host_slot=511,posted=None,on_wait=None,
                followup=False,other_queue=False,joint=None):
        TXDONE,IDMAP,PACKET_IDS,HW_IDS,PRIVATE,DEVREG,HOST_RING,STATS,STACK,STOP=(
            joint.fixtures(HOT_FIXTURES) if joint is not None else HOT_FIXTURES)
        require(mode in ('ready','empty','no-replacement','host-busy','private-busy','both-busy','stay-busy')
                and (self.retry or mode not in ('both-busy','stay-busy')),'Unknown normal ring state')
        require(0 <= host_slot < 512,'Invalid host ring slot')
        require(not followup or (self.retry and mode=='both-busy' and len(tokens)==4),'Wrong follow-up schedule')
        packet=notification(tokens,version)
        if posted is None:posted=struct.pack('<6I',0,0,0,bus(HOSTBUF),0,0)
        require(len(posted)==24,'Invalid preposted RX descriptor')
        ctrl,info,reserved,host_dma,w4,w5=struct.unpack('<6I',posted)
        require(not (ctrl or info or reserved or w4 or w5) and host_dma%4096==0 and
                bus(HOSTBUF)<=host_dma<bus(HOSTBUF)+514*4096,'Invalid host-provided receive page')
        hostbuf=uncached(host_dma)
        n=len(packet);u=joint.cpu if joint is not None else Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
        reg=lambda a:u.reg_read(a)
        rd32=lambda a:rd(u,a)
        areas=[(CODE,(len(self.code)+4095)&~4095,RX),(DATA,0x10000,RW),(STOP,4096,RX),(MMIO,4096,RW),
               (LOCKS,4096,RW),(GDMA,4096,RW),(TXDONE,8192,RW),(IDMAP,4096,RW),(PACKET_IDS,0x8000,RW),
               (HW_IDS,0x4000,RW),(PRIVATE,8192,RW),(DEVREG,4096,RW),(HOST_RING,512*24,RW),
               (STATS,0x4000,RW),(STACK,0x4000,RW)]
        for addr,size,perm in areas:
            if joint is None:u.mem_map(addr,size,perm)
            else:joint.attach(addr,size,perm)
        if self.retry:u.mem_protect(PENDING,4096,RW)
        backing=[]
        for addr,size in ((PACKET,0x8000),(hostbuf,8192 if followup else 4096)):
            mem=ctypes.create_string_buffer(size);backing.append(mem)
            for alias in (addr,bus(addr)):u.mem_map_ptr(alias,size,RW,ctypes.addressof(mem))
        if joint is not None:joint.packet_backing=backing
        if joint is None:
            u.mem_write(CODE,self.code);u.mem_write(DATA,self.data)
            u.emu_start(CODE+0x18,CODE+0x20,count=2)
        else:
            require(self.retry and bytes(u.mem_read(INVOKE,8))==self.code[INVOKE-CODE:INVOKE-CODE+8],
                    'Joint machine must already contain the selected TX worker')
            joint.begin_hot()
        gp=reg(R[3]);require(gp==DATA+0x13a8,'Unknown firmware gp')
        hart=0;attempts=[];held=None;copies=[];cache=[];events=[];calls=[];ctl=done=0;gd={}
        polls=0;pending=None;missed=False
        s=lambda offset:DATA+offset
        txd=TXDONE+511*16; private=PRIVATE+511*12; hdesc=HOST_RING+host_slot*24
        src=PACKET+POOL_ID*2048+128
        # Pre-initialized ring and pool owners. The code below runs the real hot allocation, return and forwarding paths.
        for a,v,width in [(s(0x3964),TXDONE,4),(s(0x3974),511,4),(s(0x2a7c),512,2),
                (s(0x397a),15,1),(s(0x2a90),DEVREG,4),(s(0x2cf4),IDMAP,4),(s(0x396c),bus(PACKET),4),
                (IDMAP+511*2,POOL_ID,2),(gp+0x7e0,PACKET_IDS,4),(gp+0x7d8,1 if mode=='no-replacement' else 31,2),
                (s(0x1ba4),0,2),(PACKET_IDS,REPLACEMENT,2),(gp+0x7dc,HW_IDS,4),(gp+0x7ec,11,2),
                (s(0x2aa8),PRIVATE,4),(s(0x1f4e),511,2),(s(0x2cec),511,2),
                (s(0x1f04),STATS,4),(s(0x1f08),STATS+0x1000,4),(s(0x1f18),STATS+0x2000,4),
                (s(0x1b9c),28,4),(s(0x1ba8),29,4),(s(0x1bc4),20,4),(s(0x21e0),17,4),
                (s(0x4710),HOST_RING,4),(s(0x46e1),0,1),(MMIO+0x188,host_slot,4),
                (txd,bus(src),4),(txd+4,0 if mode=='empty' else (1<<31)|(n<<16),4)]:
            put(u,a,v,width)
        host_blocked=mode in ('host-busy','both-busy','stay-busy')
        private_blocked=mode in ('private-busy','both-busy')
        if host_blocked:put(u,HOST_RING+((host_slot+2)%512)*24,1)
        if private_blocked:
            occupied=struct.pack('<IHHHBB',23,0,20,20,3,0)
            u.mem_write(private,occupied)
        u.mem_write(hdesc,posted);u.mem_write(src,packet);u.mem_write(hostbuf,bytes([0xa5])*128)
        def lock_io(vm,kind,addr,width,val,unused):
            nonlocal held
            require(width==4,'Partial lock register')
            off=addr-LOCKS
            if kind==UC_MEM_READ:
                require(held is not None and off==((hart<<10)&0xc00)+held*4,'Wrong lock status read')
                put(vm,addr,0x10000|(hart<<8))
            elif 0x180<=off<0x200:
                require(held is None and val==(hart<<8)|64,'Unexpected lock request')
                held=(off-0x180)//4;attempts.append((hart,held))
            else:
                require(held is not None and off==(0x200|((hart<<10)&0xc00)|held*4) and val==hart<<8,
                        f'Unexpected lock release {off:#x}')
                held=None
        def gdma(vm,kind,addr,width,val,unused):
            nonlocal ctl,done,pending,polls
            off=addr-GDMA
            require(hart==3 and width==4 and reg(rv.UC_RISCV_REG_MSTATUS)&8==0,'Unexpected GDMA owner')
            if kind==UC_MEM_READ:
                if off==0x204:
                    if pending:
                        polls+=1
                        if polls==2:
                            srca,dsta,count=pending
                            vm.mem_write(uncached(dsta),bytes(vm.mem_read(uncached(srca),count)))
                            copies.append(pending);pending=None;ctl=0;done=8
                    put(vm,addr,done)
                else:
                    require(off==56,'Unexpected channel status');put(vm,addr,ctl)
            elif off==0x204:done&=~val
            elif off in (48,52):gd[off]=val
            else:
                require(off==56 and val==(n<<16|0x23) and not pending,'Unexpected payload copy')
                polls=0;ctl=val;pending=(gd[48],gd[52],val>>16)
        def signal(vm,kind,addr,width,val,unused):
            events.append((hart,addr,val))
        def hook(vm,pc,width,unused):
            nonlocal missed
            if pc==CODE+0x4212:
                require(self.code[0x4212:0x4216]==bytes.fromhex('732540f1'),'Hart CSR changed')
                vm.reg_write(R[10],hart);vm.reg_write(rv.UC_RISCV_REG_PC,pc+4)
            elif pc==CODE+0x48f4:
                # Formatting/output is not part of the allocator or RX data path.
                missed |= hart==4
                vm.reg_write(R[10],0);vm.reg_write(rv.UC_RISCV_REG_PC,reg(R[1]))
            elif pc==CODE+0xb3ba:
                require(self.code[0xb3ba:0xb3be]==bytes.fromhex('738029fc'),'Cache instruction changed')
                cache.append(reg(R[19]));vm.reg_write(rv.UC_RISCV_REG_PC,pc+4)
            else:calls.append((hart,pc))
        def route(fn):
            if joint is None:return fn
            def active(*args):
                if joint.hot:return fn(*args)
            return active
        for addr in (CODE+0x4212,CODE+0x48f4,CODE+0xb3ba,CODE+0x4d80,CODE+0x4b96,CODE+0x4d0e,
                     CODE+0xac30,CODE+0xf8be,CODE+0xf528,CODE+0x53a6,
                     self.hooks[CODE+0x4d80]['target'],self.hooks[CODE+0x53a6]['target']):
            u.hook_add(UC_HOOK_CODE,route(hook),begin=addr,end=addr)
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,route(lock_io),begin=LOCKS,end=LOCKS+4095)
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,route(gdma),begin=GDMA,end=GDMA+4095)
        for addr in (DEVREG+8,MMIO+0x188):
            u.hook_add(UC_HOOK_MEM_WRITE,route(signal),begin=addr,end=addr+3)
        state_writes=[]
        if self.retry:
            def pending_store(vm,_,addr,width,value,opaque):
                require(hart==4 and width==4 and addr in (PENDING,PENDING+4,PENDING+8),'Outside single pending owner')
                state_writes.append((addr-PENDING,value))
            u.hook_add(UC_HOOK_MEM_WRITE,route(pending_store),begin=PENDING,end=PENDING+4095)
        def call(pc,arg=0):
            finish=STOP
            if self.retry and pc==INVOKE:
                pc=CODE+0xd172;finish=pc+4
            u.reg_write(R[1],STOP);u.reg_write(R[2],STACK+0x3e00);u.reg_write(R[10],arg)
            u.reg_write(rv.UC_RISCV_REG_MSTATUS,8)
            try:
                if joint is not None and joint.stop_stage=='inflight' and pc==FORWARD:
                    def observed():
                        return (bytes(u.mem_read(hdesc,24)),bytes(u.mem_read(hostbuf,n+4)))
                    def engine():
                        return dict(pending=pending,polls=polls,done=done,control=ctl,semaphore=held,copies=list(copies),
                                    returned=calls.count((3,CODE+0x4d0e)),cursor=rd32(MMIO+0x188))
                    joint.during_copy(pc,finish,owner_fields('host'),engine,observed,on_wait,
                                      (bus(src),host_dma,n),packet,posted,host_slot)
                else:u.emu_start(pc,finish,count=30000)
            except (ValueError,UcError) as exc:raise RuntimeError(f'hart {hart}, pc {reg(rv.UC_RISCV_REG_PC):#x}, {exc}') from exc
            require(reg(rv.UC_RISCV_REG_PC)==finish and held is None and reg(R[2])==STACK+0x3e00,
                    f'Worker did not return balanced: hart {hart}, pc {reg(rv.UC_RISCV_REG_PC):#x}')
            return reg(R[10])
        def owner_fields(stage):
            fields={'pending':(PENDING,12),'source_packet':(src,n),'host_descriptor':(hdesc,24),
                    'host_page':(hostbuf,n+4),'source_bus':(bus(src),n),'host_bus':(host_dma,n+4),
                    'radio_descriptor':(txd,16),'replacement':(IDMAP+511*2,2),
                    'private_producer':(s(0x1f4e),2),'private_consumer':(s(0x2cec),2),
                    'pool_count':(gp+0x7d8,2),'returned_ids':(gp+0x7ec,2),'host_cursor':(MMIO+0x188,4),
                    'radio_credit':(DEVREG+8,4)}
            if stage=='host':fields['private_record']=(private,12)
            if followup:fields['next_radio_descriptor']=(TXDONE,16)
            return fields
        def close(stage):
            if joint is None or joint.stop_stage!=stage:return None
            # Only an unrelated slot becomes available. Never clear the target's packet or FIFO entry.
            def capacity():
                if stage=='private':u.mem_write(private,bytes(12))
                else:put(u,HOST_RING+((host_slot+2)%512)*24,0)
            require(held is None and not pending and not copies,'Close did not start at a balanced worker boundary')
            result=joint.close(stage,owner_fields(stage),capacity)
            return dict(result,stage=stage,firmware_ids_returned=local,delivered=False,host_must_retain=True)
        # This is a post-initialization replay. The partition writer is checked separately.
        require(rd32(gp-0x7e8)==28672 and limit==HARDWARE_COUNT,'Unexpected token partition preimage')
        put(u,gp-0x7e8,limit)
        hart=4
        status=call(INVOKE)
        if mode in ('empty','no-replacement'):
            require(status==0 and rd32(s(0x3974))==511 and rd(u,IDMAP+511*2,2)==POOL_ID and
                    rd(u,private+10,1)==0 and not copies and not cache and not events and
                    missed==(mode=='no-replacement'),'Unconsumed TXDONE state changed')
            return None,dict(mode=mode,consumed=False)
        local=[v for v in tokens if v<limit]
        if private_blocked and self.retry:
            require(status==1 and rd32(s(0x3974))==0 and rd32(txd+4)==0x07000100 and
                    bytes(u.mem_read(private,12))==occupied and state_writes==[(4,POOL_ID),(8,n),(0,1)] and
                    rd(u,IDMAP+511*2,2)==REPLACEMENT,'Full private FIFO lost or overwrote old owner')
            if followup:
                next_packet=notification([7,8193,5,24575]);next_src=PACKET+6*2048+128
                require(len(next_packet)==n,'Unexpected second RX notification size')
                u.mem_write(next_src,next_packet);put(u,IDMAP,6,2);put(u,PACKET_IDS+2,10,2)
                put(u,TXDONE,bus(next_src));put(u,TXDONE+4,(1<<31)|(n<<16))
            for _ in range(3):
                require(call(INVOKE)==0 and rd32(PENDING)==1 and bytes(u.mem_read(private,12))==occupied and
                        calls.count((4,CODE+0x4d80))==1 and not copies and rd(u,gp+0x7d8,2)==31 and
                        calls.count((4,CODE+0x4b96))==len(local),'Blocked retry double parsed/recycled')
                if followup:require(rd32(TXDONE+4)==(1<<31)|(n<<16) and rd(u,IDMAP,2)==6,
                                    'Later radio completion consumed before pending one')
            if on_wait:on_wait('private')
            stopped=close('private')
            if stopped is not None:return None,stopped
            # Other queue owners have drained. Do not manufacture or re-inject the target packet.
            u.mem_write(private,bytes(12))
            require(call(INVOKE)==1 and rd32(PENDING)==0 and state_writes[-1]==(0,0) and
                    calls.count((4,CODE+0xac30))==5 and calls.count((4,CODE+0x4d0e))==0,
                    'Pending record did not transfer exactly once')
        elif private_blocked:
            require(status==1 and rd32(s(0x3974))==0 and rd32(txd+4)==0x07000100 and
                    rd(u,IDMAP+511*2,2)==REPLACEMENT and bytes(u.mem_read(private,12))==occupied and
                    rd(u,s(0x1f4e),2)==511 and rd(u,s(0x2cec),2)==511 and
                    calls.count((4,CODE+0x4b96))==len(local) and calls.count((4,CODE+0x4d0e))==1 and
                    rd(u,PACKET_IDS+31*2,2)==POOL_ID and rd(u,gp+0x7d8,2)==32 and
                    rd32(STATS+0x1c)==rd32(STATS+0x20)==1 and not copies and events==[(4,DEVREG+8,511)],
                    'Private ring busy did not preserve the occupied record')
            return None,dict(mode=mode,consumed=True,delivered=False,original_bufid_returned=True,
                             firmware_ids_returned=local,private_producer_unchanged=True)
        require(status==1 and rd32(s(0x3974))==0 and rd32(txd+4)==0x07000100 and
                rd32(txd)==bus(PACKET+REPLACEMENT*2048+128) and rd(u,IDMAP+511*2,2)==REPLACEMENT and
                rd32(private)==POOL_ID and rd(u,private+6,2)==n and rd(u,private+8,2)==n and
                rd(u,private+10,1)==3 and rd(u,s(0x1f4e),2)==0 and events==[(4,DEVREG+8,511)] and
                cache==[bus(src)&~63] and calls.count((4,CODE+0x4b96))==len(local) and
                [rd(u,HW_IDS+(11+i)*2,2) for i in range(len(local))]==local and
                rd(u,gp+0x7ec,2)==11+len(local) and
                rd32(STATS+0x1000+0x68)==len(tokens)-len(local) and rd32(STATS+0x1000+0x6c)==len(local),
                f'Incorrect TXDONE classification/forward: status {status}, ids {tokens}, calls {calls}, events {events}')
        hart=3;call(FORWARD,0)
        expected_events=[(4,DEVREG+8,511)]
        if self.retry and host_blocked:
            for i in range(3):
                if i:call(FORWARD,0)
                expected_events.extend([(3,MMIO+0x188,(host_slot-1)%512),(3,MMIO+0x188,host_slot)])
                require(events==expected_events and rd32(private)==POOL_ID and rd(u,private+10,1)==3 and
                        rd(u,s(0x2cec),2)==511 and rd(u,gp+0x7d8,2)==31 and
                        calls.count((3,CODE+0x4d0e))==0 and not copies and bytes(u.mem_read(hdesc,24))==posted and
                        bytes(u.mem_read(src,n))==packet,'Full host ring retired an unforwarded packet')
            if on_wait:on_wait('host')
            stopped=close('host')
            if stopped is not None:return None,stopped
            if mode=='stay-busy':
                return None,dict(mode=mode,consumed=True,delivered=False,private_owner_retained=True,host_must_retain=True)
            put(u,HOST_RING+((host_slot+2)%512)*24,0)
            call(FORWARD,0)
        require(rd32(private)==0xffffffff and rd(u,private+10,1)==0 and rd(u,s(0x2cec),2)==0 and
                rd(u,PACKET_IDS+31*2,2)==POOL_ID and rd(u,gp+0x7d8,2)==32 and
                calls.count((3,CODE+0x4d0e))==1,'Original packet buffer not returned once')
        if host_blocked and not self.retry:
            require(not copies and bytes(u.mem_read(hdesc,24))==posted and u.mem_read(hostbuf,n)==bytes([0xa5])*n and
                    events==[(4,DEVREG+8,511),(3,MMIO+0x188,(host_slot-1)%512),(3,MMIO+0x188,host_slot)],'Busy host ring published data')
            return None,dict(mode=mode,consumed=True,delivered=False,host_must_retain=True,firmware_ids_returned=local)
        ctrl=rd32(hdesc);info=rd32(hdesc+4)
        returned=bytes(u.mem_read(hostbuf,n)); descriptor=bytes(u.mem_read(hdesc,24))
        copy_stop=joint is not None and joint.stop_stage=='inflight'
        if self.retry and not followup and not copy_stop:
            hart=4;require(call(INVOKE)==0 and rd32(PENDING)==0,'Spurious pending republish')
            hart=3;call(FORWARD,0)
            require(calls.count((3,CODE+0x4d0e))==1 and calls.count((4,CODE+0x4b96))==len(local)
                    and len(state_writes)==(4 if private_blocked else 0),'Firmware reclaimed twice')
        require(copies==[(bus(src),host_dma,n)] and events==expected_events+[(3,MMIO+0x188,(host_slot+1)%512)]
                and not pending and not done and ctrl&1 and (ctrl>>1)&0x3fff==n and (ctrl>>15)&0x3fff==n
                and returned==packet and rd32(hdesc+12)==host_dma and bytes(u.mem_read(hostbuf+n,4))==bytes([0xa5])*4,
                f'Host ring mismatch: {ctrl:#x} {info:#x} copies {copies} events {events}')
        result=dict(mode=mode,host_ring=0,bytes=n,txdone_slot=511,host_slot=host_slot,
                 firmware_ids_returned=local,host_ids_forwarded=[v for v in tokens if v>=limit],
                 gdma_channel=3,host_dma=host_dma,locks=attempts,cache_blocks=len(cache),payload_sha256=hashlib.sha256(returned).hexdigest(),
                 hardware=False)
        if self.retry:result.update(pending_writes=state_writes,private_retry_polls=3 if private_blocked else 0,
                                    host_retry_polls=3 if host_blocked else 0,packet_returns=1)
        if copy_stop:result['inflight_stop']=joint.inflight_receipt
        if followup:
            next_slot=(host_slot+1)%512;put(u,HOST_RING+24*next_slot+12,host_dma+4096)
            hart=4;require(call(INVOKE)==1 and rd32(s(0x3974))==1 and rd32(PRIVATE)==6 and
                           rd(u,IDMAP,2)==10 and rd32(PENDING)==0,'Newer WFDMA event not admitted after retry')
            hart=3;call(FORWARD,0)
            require(copies==[(bus(src),host_dma,n),(bus(next_src),host_dma+4096,n)] and
                    bytes(u.mem_read(hostbuf+4096,n))==next_packet and rd32(PRIVATE)==0xffffffff and
                    rd(u,PACKET_IDS+32*2,2)==6 and rd(u,gp+0x7ec,2)==11+len(local)+2 and
                    calls.count((3,CODE+0x4d0e))==2 and rd32(MMIO+0x188)==(next_slot+1)%512 and
                    len(state_writes)==4,'Two completions lost, reordered or credited twice')
            result.update(followup=dict(queued_while_pending=True,host_slots=[host_slot,next_slot],packet_returns=2))
        if other_queue:
            # RX1 has a separate FIFO and its own previous drop policy; the RX0 fix must not capture it.
            q1=PRIVATE+0x10000;ring1=HOST_RING+0x10000;u.mem_map(q1,8192,RW);u.mem_map(ring1,512*24,RW)
            for a,v,width in ((s(0x1f48),q1,4),(s(0x2aac),0,2),(s(0x470c),ring1,4),(MMIO+0x198,0,4),
                              (q1,6,4),(q1+6,n,2),(q1+8,n,2),(q1+10,3,1),(ring1+2*24,1,4)):
                put(u,a,v,width)
            old_copies=list(copies);old_returns=calls.count((3,CODE+0x4d0e));hart=3;call(FORWARD,1)
            require(copies==old_copies and rd32(q1)==0xffffffff and rd(u,s(0x2aac),2)==1 and
                    calls.count((3,CODE+0x4d0e))==old_returns+1,'RX1 behavior was changed by RX0 retry')
            result.update(rx1_control='original full-ring drop')
        return (returned,descriptor),result
