"""Exercise the checked barrier and mailbox in the same RV32 machine as retained TX ownership."""
from functools import partial
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
RET=HERE.parent/'2026-12-03-npu-txdone-return'
sys.path[:0]=[str(RET),str(ROOT/'tools'),str(ROOT/'tests/npu')]
import test_npu_raw_pair as raw
from test_provider_plan_native import ProviderRequest
from test_bootstrap_native import BOOT,PLAN,ADM
from test_firmware_memory_layout import END,STACK_TOPS
from emulation_layout import STATE
from unicorn import riscv_const as rv
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
import return_peer as rx
from wire import CODE,DATA,R,rd,require
from fixture_layout import choose

S=ROOT/'.local/npu-build-scratch/native-c2'
LOGICAL=S/'openwrt-upgrade-20261202'
PAIR=LOGICAL/'checked-pair'
PUB=S/'dec03-tx3-return-a/linux-reset-a/fixtures/tx4-loader'
LOCK='b29287ee0a47d1eda74f60d920bf223fdc90768e3194945db0b327b1ae581c8b'
RESET='b744fd4eaff149f52eba474f3391828eb53c2d79ac265f9ea7edae65e44ed236'
SESSION=raw.composition.boot.SESSION
C=raw.composition.control
OUTERS={1:0x8400cf10,2:0x8400ecc2,3:0x8400e4d4,4:0x8400d144,5:0x8400cbbe,6:0x8400cd8a,7:0x84000b36}


def checked(path,pin):
    data=path.read_bytes()
    require(hashlib.sha256(data).hexdigest()==pin,'Unexpected source: '+path.name)
    return data


class Joint(ProviderRequest):
    # The existing hot peer supplies its own narrow cache, DMA and lock models.
    # Leave the stricter cold/mailbox observers enabled for all control operations.
    hot=False

    def register_model(self,address,write):
        if not write and address in getattr(self,'fast_indices',()):
            return 'Caller-selected WFDMA queue index; modeled register value'
        return super().register_model(address,write)

    def prepare_fast_queues(self,bar):
        calls=bar['calls'];self.fast_indices=[]
        require([v[:2] for v in calls]==[[0,19],[2,19],[0,33]] and calls[2][2]==8192,
                'Unexpected host queue and token configuration')
        require(words(self.cpu,STATE+20,8)==[1]*8 and self.get32(rx.PENDING)==0,'Warm state not empty')
        for (selector,api,addr),slot,index in zip(calls[:2],(DATA+0x4700,DATA+0x46fc),(33,11)):
            require(bar['bar_base']<=addr and addr+16<=bar['bar_base']+bar['bar_bytes'] and
                    self.get32(slot)==0 and addr+12 not in self.fast_indices,'Invalid warm WFDMA slot')
            if not any(lo<=addr and addr+16<=hi+1 for lo,hi,_ in self.cpu.mem_regions()):
                self.cpu.mem_map(addr&~4095,4096)
            self.put32(slot,addr);self.put32(addr+12,index);self.fast_indices.append(addr+12)
        reads=[]
        def read(cpu,kind,addr,size,val,data):
            require(self.hart==2 and size==4,'Unexpected warm queue-index reader')
            reads.append([addr,self.get32(addr)])
        for addr in self.fast_indices:self.cpu.hook_add(UC_HOOK_MEM_READ,read,begin=addr,end=addr+3)
        return reads

    def code_hook(self,cpu,pc,width,data):
        if not self.hot:
            return super().code_hook(cpu,pc,width,data)

    def read_hook(self,cpu,access,address,size,value,data):
        if not self.hot:
            return super().read_hook(cpu,access,address,size,value,data)

    def write_hook(self,cpu,access,address,size,value,data):
        if not self.hot:
            return super().write_hook(cpu,access,address,size,value,data)

    def skip(self,cpu,address,size,data):
        if not self.hot:
            return super().skip(cpu,address,size,data)

    def abi(self,name,*args):
        self.on_core0()
        context=self.cpu.context_save()
        try:
            sp=STACK_TOPS[0]-0x1800
            self.cpu.reg_write(R[2],sp);self.cpu.reg_write(R[1],END)
            self.cpu.reg_write(rv.UC_RISCV_REG_MSTATUS,self.cpu.reg_read(rv.UC_RISCV_REG_MSTATUS)&~8)
            for reg,value in zip(R[10:],args):
                self.cpu.reg_write(reg,value)
            require(self.run(self.rv.symbols[name],[])==END and self.cpu.reg_read(R[2])==sp,
                    'Unbalanced control call: '+name)
            return self.cpu.reg_read(R[10])
        finally:
            self.cpu.context_restore(context)

    def fixtures(self,defaults):
        # In the isolated hot fixture 0x43000000 is a return sentinel; in the
        # actual published machine it is the request buffer. Only move modeled
        # RAM, never the published mailbox, ELF, physical registers or Linux DMA.
        self.fixture_offset,addresses=choose(self.cpu.mem_regions(),defaults)
        return addresses

    def attach(self,addr,size,perm):
        spans=[(lo,hi+1) for lo,hi,_ in self.cpu.mem_regions()]
        if addr in (CODE,DATA,rx.MMIO,rx.LOCKS,rx.GDMA) and any(lo<=addr<hi for lo,hi in spans):
            # The raw machine has the real 32 KiB SRAM, not the hot fixture's larger mapping.
            end=addr+(0x8000 if addr==DATA else size)
            for p in range(addr,end,4096):
                require(any(lo<=p and p+4096<=hi for lo,hi in spans),'Partial shared mapping')
            return
        require(not any(lo<addr+size and addr<hi for lo,hi in spans),'Warm fixture overlaps raw mapping: '+hex(addr))
        self.cpu.mem_map(addr,size,perm)

    def outer(self,hart,park):
        self.hart=hart;self.cpu.context_restore(self.contexts[hart])
        sp=STACK_TOPS[hart]-0x800
        self.cpu.reg_write(R[2],sp);self.cpu.reg_write(rv.UC_RISCV_REG_MSTATUS,8)
        # A post-initialization outer-loop scheduling boundary, not a second reset.
        if hart in (3,4):self.cpu.reg_write(R[15 if hart==3 else 8],DATA+0x4710)
        pc=OUTERS[hart];poll=self.rv.symbols['npu_barrier_poll']
        require(self.get32(pc)&0x7f==0x6f and self.run(pc,[poll])==poll,'Missing installed outer gate')
        if not park:
            require(hart in (3,4) and self.run(poll,[pc+4])==pc+4 and self.cpu.reg_read(R[2])==sp and
                    self.cpu.reg_read(rv.UC_RISCV_REG_MSTATUS)&8,'Running worker failed to leave its outer gate')
        else:
            for i in range(3):
                require(self.run(poll,[poll,pc+4])==poll and self.get32(STATE+20+4*hart)==2 and
                        not self.cpu.reg_read(rv.UC_RISCV_REG_MSTATUS)&8,'Closed worker escaped its gate')
        self.on_core0()

    def begin_hot(self):
        require(not self.hot and self.host.state[0]==C.BOUND and words(self.cpu,STATE,5)==[1,1,1,1,0] and
                self.get32(ADM)==0 and self.get32(rx.PENDING)==0,'Hot fixture needs an authenticated empty running epoch')
        for hart in (3,4):self.outer(hart,False)
        self.hot=True

    def during_copy(self,start,finish,fields,engine,observed,linux_poll,transfer,packet,posted,slot):
        """Switch at an instruction boundary after the first non-complete GDMA status read."""
        u=self.cpu;count=0
        def edge(cpu,pc,size,data):
            nonlocal count
            count+=1
            if engine()['polls']==1:cpu.emu_stop()
        watch=u.hook_add(UC_HOOK_CODE,edge)
        try:u.emu_start(start,finish,count=30000)
        finally:u.hook_del(watch)
        pc=u.reg_read(rv.UC_RISCV_REG_PC);context=u.context_save();before=engine()
        require(start!=pc!=finish and 0<count<30000 and before['pending']==transfer and before['polls']==1 and
                before['control']==len(packet)<<16|0x23 and not before['done'] and not before['copies'] and
                before['returned']==0 and before['cursor']==slot and not u.reg_read(rv.UC_RISCV_REG_MSTATUS)&8,
                'Did not stop in the outstanding channel-3 copy')
        opcode=bytes(u.mem_read(pc,4))
        require(opcode==self.selected_code[pc-CODE:pc-CODE+4],'Suspended code differs from selected firmware')
        before_rx=observed()
        require(before_rx[0][12:16]==posted[12:16] and before_rx[1]==bytes([0xa5])*len(before_rx[1]),
                'Wrong DMA page before modeled completion')
        linux_poll('dma-before-stop',before_rx)
        done_context=None
        if before['semaphore'] is not None:
            lock=before['semaphore']*4
            fields['held_lock_request']=(rx.LOCKS+0x180+lock,4)
            fields['held_lock_release']=(rx.LOCKS+(0x200|0xc00|lock),4)
        def resume():
            nonlocal done_context
            require(engine()==before and observed()==before_rx,'Another actor completed the suspended copy')
            linux_poll('dma-stopped',observed())
            self.hart=3;self.hot=True;u.context_restore(context)
            require(u.reg_read(rv.UC_RISCV_REG_PC)==pc and not u.reg_read(rv.UC_RISCV_REG_MSTATUS)&8,
                    'Hart 3 did not resume the suspended instruction')
            try:u.emu_start(pc,finish,count=30000-count+1)
            finally:self.hot=False
            done_context=u.context_save()
            after=engine();desc,page=observed()
            require(u.reg_read(rv.UC_RISCV_REG_PC)==finish and after['polls']==2 and after['pending'] is None and
                    after['control']==after['done']==0 and after['copies']==[transfer] and after['returned']==1 and
                    after['semaphore'] is None and after['cursor']==(slot+1)%512 and
                    int.from_bytes(desc[:4],'little')&1 and desc[12:16]==posted[12:16] and
                    page==packet+bytes([0xa5])*4,'Already-issued transfer did not complete and publish exactly once')
            self.on_core0()
        detail=self.close('inflight',fields,lambda:None,resume=resume)
        require(done_context is not None,'In-flight owner was skipped')
        u.context_restore(done_context)
        self.inflight_receipt=dict(detail,suspended_pc=hex(pc),instruction=opcode.hex(),transfer=list(transfer),
                first_poll_done=before['done'],owner_semaphore=before['semaphore'],completed_copies=engine()['copies'],
                resumed_identical_context=True,modeled_device_completion=True)

    def close(self,stage,fields,capacity,*,resume=None):
        require(self.hot and stage==self.stop_stage,'Unexpected STOP boundary')
        snapshot=lambda:{name:bytes(self.cpu.mem_read(addr,n)) for name,(addr,n) in fields.items()}
        before=snapshot();expected=before;owner_active=False
        self.hot=False;self.on_core0()
        def protected(cpu,kind,addr,size,value,data):
            if owner_active:return
            raise AssertionError(f'Closed worker changed protected storage {addr:#x} at {cpu.reg_read(rv.UC_RISCV_REG_PC):#x}')
        def dispatch(cpu,pc,size,data):
            if owner_active:return
            raise AssertionError(f'Closed worker attempted data-path operation at {pc:#x}')
        def ownership():
            require(snapshot()==expected,
                    'STOP changed a live packet, descriptor, membership or credit')
        for addr,n in [*fields.values(),(rx.GDMA,4096)]:
            self.cpu.hook_add(UC_HOOK_MEM_WRITE,protected,begin=addr,end=addr+n-1)
        for pc in (rx.INVOKE,rx.FORWARD,CODE+0x4d0e,CODE+0x53a6):
            self.cpu.hook_add(UC_HOOK_CODE,dispatch,begin=pc,end=pc)
        ticket,request=self.host.request()
        require(ticket and request[5]==2 and request[6]==1,'Host did not issue epoch-one STOP')
        old=bytes(self.cpu.mem_read(SESSION,20))
        denied=self.message(request,address=self.request_address+4)
        require(denied['flags']==3 and not denied['reads'] and bytes(self.cpu.mem_read(SESSION,20))==old and
                self.get32(STATE)==1 and self.get32(ADM)==0,'Unpublished mailbox address closed admission')
        response=self.message(request);reply=response['words']
        require(response['flags']==7 and self.host.complete(ticket,reply)==C.ACCEPTED and
                self.host.state[0]==C.STOPPING and reply[6]==2 and reply[9]==reply[13]==0 and
                self.get32(ADM)==1,'Valid STOP failed to close epoch two')
        ownership();capacity()
        lag=4 if stage=='private' else 3
        require(self.abi('npu_admission_idle',ADM,STATE)==0,'Coordinator did not acknowledge STOP')
        for hart in range(1,8):
            if hart!=lag:self.outer(hart,True)
        def status(mask):
            ok,req,res=C.exchange(self.host,self)
            require(ok==C.ACCEPTED and req[5]==3 and res[6]==2 and res[11:16]==[mask,0,0,1,1],
                    'Incorrect firmware STATUS')
            return res[11:16]
        partial=status(255 ^ (1<<lag))
        require(self.abi('npu_barrier_workers_parked',STATE,2)==0 and
                self.abi('npu_barrier_record_drain',STATE,3,2)==0,'Missing worker credited a drain')
        if resume:
            ownership();owner_active=True
            try:resume()
            finally:owner_active=False
            expected=snapshot()
        self.outer(lag,True);full=status(255)
        require(self.host.state[0]==C.PARKED and self.abi('npu_barrier_workers_parked',STATE,2)==1,'Not parked')
        for op,args in [('npu_barrier_record_drain',(STATE,3,1)),('npu_barrier_reclaimable',(STATE,2)),
                        ('npu_barrier_prepare',(STATE,2)),('npu_barrier_release',(STATE,2)),
                        ('npu_barrier_arm',(STATE,2)),('npu_admission_open',(ADM,STATE))]:
            require(self.abi(op,*args)==0,'Unwitnessed reclaim or rearm: '+op)
        ownership()
        require(words(self.cpu,STATE+84,5)==[1]*5 and words(self.cpu,STATE,5)==[2,1,1,1,0] and
                self.get32(ADM)==1,'Old reports were reused for the new epoch')
        return dict(epoch=2,lagging_hart=lag,partial_status=partial,parked_status=full,
                    pending=list(struct.unpack('<3I',before['pending'])),retained_sha256={
                    k:hashlib.sha256(v).hexdigest() for k,v in before.items()},
                    changed_by_finishing_owner=sorted(k for k in expected if expected[k]!=before[k]),
                    fixture_offset=self.fixture_offset,capacity_available_while_closed=resume is None,parked_polls_per_worker=3,
                    tested_epoch_drain_reports=0,physical_dma_retirement=False)


def words(cpu,addr,n):
    return list(struct.unpack('<'+'I'*n,cpu.mem_read(addr,n*4)))


def initial(bar):
    require(__debug__,'Guest checks require assertions')
    lock=json.loads(checked(ROOT/'firmware/source-lock.json',LOCK))
    rec=json.loads(checked(RET/'RESET.json',RESET))
    loader=json.loads(checked(PUB/'result.json',rec['loader_receipt_sha256']))
    code,data=[checked(PUB/'nominal'/n,rec['published'][n]) for n in ('CODE-copied.bin','DATA-published.bin')]
    require(rec['published']==loader['publication_output'],'Unbound Linux publication')
    checked(PAIR/'manifest.json',rec['selected_manifest'])
    pins=lock['checked_npu_pair']
    require(code==checked(PAIR/'CODE.bin',pins['code']),'Wrong selected CODE')
    checked(PAIR/'DATA.bin',pins['data'])
    req=struct.unpack_from('<I',data,0x6328)[0]
    h,paths,files,manifest=raw.load(PAIR,factory=partial(Joint,request=req),published=(code,data))
    require(bytes(h.cpu.mem_read(PLAN,48))==data[0x6300:0x6330],'Synthetic guest plan')
    h.hart=0;h.cpu.context_restore(h.fresh)
    require(h.reset()==0x8400420a and bytes(h.cpu.mem_read(BOOT+32,48))==data[0x6300:0x6330] and
            bytes(h.cpu.mem_read(SESSION,8))==data[0x63a0:0x63a8],'Incorrect checked reset')
    require(h.message([0x30,10,0])['words'][2]==0x457,'Unexpected firmware version')
    host=C.Host(paths)
    require(C.exchange(host,h)[0]==C.ACCEPTED and host.state[0]==C.DISCOVERED,'DISCOVER rejected')
    setup=raw.composition.boot.setup(h,run_clear=True)
    require(len(setup)==6,'Incomplete bootstrap')
    print('Linux-published raw reset and six accepted callbacks',flush=True)
    h.finish_coordinator()
    workers=[h.worker(i) for i in range(1,8)]
    h.on_core0()
    require(h.abi('npu_admission_idle',ADM,STATE)==0 and words(h.cpu,STATE+20,8)==[1]*8,'Incomplete initial park')
    print('All eight raw harts parked at the initial epoch',flush=True)
    require(rd(h.cpu,rx.PENDING)==0,'Unexpected pending owner before traffic')
    # Only the initial, empty epoch is given modeled independent platform reports.
    for domain in range(5):
        require(h.abi('npu_barrier_record_drain',STATE,domain,1)==1,'Initial empty report rejected')
    reads=h.prepare_fast_queues(bar)
    for name in ('prepare','release'):
        require(h.abi('npu_barrier_'+name,STATE,1)==1,'Initial '+name+' rejected')
    poll=h.rv.symbols['npu_barrier_poll']
    for hart in range(1,8):
        h.hart=hart;h.cpu.context_restore(h.contexts[hart])
        require(h.run(poll,[poll])==poll and rd(h.cpu,STATE+52+4*hart)==1,'Startup refresh failed')
        h.contexts[hart]=h.cpu.context_save()
    require(reads==[[h.fast_indices[0],33],[h.fast_indices[1],11]],'Missing real hart-2 queue refresh')
    require(h.abi('npu_admission_idle',ADM,STATE)==0 and words(h.cpu,STATE+52,8)==[1]*8,'Incomplete refresh')
    require(h.abi('npu_barrier_arm',STATE,1)==1 and h.abi('npu_admission_open',ADM,STATE)==1,'Not running')
    ok,request,reply=C.exchange(host,h)
    require(ok==C.ACCEPTED and host.state[0]==C.BOUND and reply[6]==reply[14]==reply[15]==1 and
            words(h.cpu,SESSION+8,2)==request[7:9],'Authenticated warm BIND rejected')
    h.host=host;h.selected_code=code
    return h,host,dict(initial_parked=[r['hart'] for r in workers],initial_refresh=words(h.cpu,STATE+52,8),
          bootstrap_steps=len(setup),request_base=req,initial_bind=reply,empty_epoch_reports=[0,1,2,3,4],
          warm_queue_publication_modeled=True,fast_register_reads=reads)
