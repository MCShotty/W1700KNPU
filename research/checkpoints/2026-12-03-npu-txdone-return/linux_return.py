"""Execute the selected Linux token allocator, NPU NAPI poller and MT7996 TXFREE callback."""
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm64_const as arm

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE.parent/'2026-12-03-npu-tx-submit'), str(ROOT/'tests/npu')]
import host
import test_tx_token_kernel_native as k
from return_peer import HARDWARE_COUNT, HOST_COUNT, HOSTBUF, bus
from wire import A, put, rd, require

POLL, RX, FILL, FINISH_POLL = 'mt76_npu_rx_poll', 'mt7996_queue_rx_skb', 'mt76_npu_fill_rx_queue', 'mt76_rx_poll_complete'
IDR = host.DEV + 0x4118
NAPI, QID = host.DEV + 0x960 + 19*496, 19
RXQ = host.DEV + 13416 + QID*128
RING, ENTRIES, PAGE, SKB = 0x48000000, 0x48100000, 0x50000000, 0x48300000
NETDEV, PROVIDER, POOL, REGMAP, RESERVED = 0x48400000, 0x48500000, 0x48600000, 0x48700000, 0x48800000
PAGE_META = ((PAGE+0x8000000000)>>12<<6)-0x140000000
RX_REG = 0x30d180
WORK, RESET, MASK = 'mt7996_mac_work','mt7996_dma_reset','mt76_npu_disable_irqs'
HOLD = host.DEV+0x6000+2668
IRQ_CALLS = {0:('read',752),4:('ack',760),8:('arm',768),12:('mask',776)}
IRQ_STUB = 0x48900000
RX_BYTES = 2120
R, RW, RX_PERM = UC_PROT_READ, UC_PROT_READ|UC_PROT_WRITE, UC_PROT_READ|UC_PROT_EXEC
PC, SP = arm.UC_ARM64_REG_PC, arm.UC_ARM64_REG_SP


def raw_ops(path):
    with path.open('rb') as stream:
        elf=ELFFile(stream); table=elf.get_section_by_name('.symtab')
        obj,=[s for s in table.iter_symbols() if s.name.startswith('drv_ops.') and s['st_size']>=80]
        section=elf.get_section(obj['st_shndx']); pos=obj['st_value']
        data=section.data()[pos:pos+obj['st_size']]
        targets={r['r_offset']-pos:table.get_symbol(r['r_info_sym']).name
                 for sec in elf.iter_sections() if sec['sh_type']=='SHT_RELA' and sec['sh_info']==obj['st_shndx']
                 for r in sec.iter_relocations() if pos<=r['r_offset']<pos+len(data)}
    require(struct.unpack_from('<HH',data,8)==(76,HOST_COUNT) and targets[32]==host.PREP and targets[64]==RX,
            'Wrong MT7996 driver operations')
    return data


def partition_sites(images):
    core,radio=images
    def find(obj,symbol,pattern):
        base,size=obj.partition_symbols[symbol];pat=bytes.fromhex(pattern)
        hits=[pc for pc in range(base,base+size-len(pat)+1,4)
              if obj.code[pc-obj.base:pc-obj.base+len(pat)]==pat]
        require(len(hits)==1,'Missing or ambiguous partition instruction sequence in '+symbol)
        return hits[0]
    def word(obj,pc):
        return struct.unpack_from('<I',obj.code,pc-obj.base)[0]
    def target(pc,value,bits):
        imm=(value>>5)&((1<<bits)-1)
        return pc+4*(imm-(1<<bits) if imm&(1<<(bits-1)) else imm)
    size=find(core,'mt76_alloc_device','00144079c06e0279')
    cmd=find(radio,'__mt7996_npu_hw_init','17008452f76b00b9e3a30191e00315aaa65e41f905988152840080522204805201008052c0003fd6f303002a')
    write=find(radio,'__mt7996_npu_hw_init','c05e67b9e1318f12d76a0279')
    branch=word(radio,cmd+44)
    require(branch&0xff00001f==0x34000000 and target(cmd+44,branch,19)==write,'Wrong command-33 success branch')
    latch=find(core,'mt76_npu_init','2000805220b32939')
    pc,n=core.partition_symbols['mt76_npu_init']
    hold,=[a for a in range(pc,pc+n,4) if word(core,a)&0xfff8001f==0x37000000 and target(a,word(core,a),14)==latch]
    back=word(core,latch+8);disp=back&0x3ffffff
    require(back>>26==5 and latch+8+4*(disp-(1<<26) if disp&(1<<25) else disp)==hold+4,'Wrong binding continuation')
    return size,cmd,write,hold


def partition(images,ops):
    """Execute the real scalar load/store and command-33 call site, including the failure branch."""
    vm=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for image in images:image.install(vm)
    for addr,size in ((host.DEV,0x10000),(host.DRIVER,4096),(PROVIDER,4096),(host.STACK,0x4000)):
        vm.mem_map(addr,size,RW)
    vm.mem_map(host.CLEAN,4096,RX_PERM);vm.mem_write(host.CLEAN,bytes.fromhex('c0035fd6'))
    vm.mem_write(host.DRIVER,ops);put(vm,PROVIDER+696,host.CLEAN,8)
    base=host.DEV+0x4000
    vm.reg_write(A[0],host.DRIVER);vm.reg_write(A[22],base)
    site,cmd,write,hold=partition_sites(images)
    vm.emu_start(site,site+8,count=2)
    size=rd(vm,base+310,2);require(size==HOST_COUNT,'Linked driver size copy')
    results=[]
    for error,end in ((-5,cmd+48),(0,write+12)):
        vm.reg_write(SP,host.STACK+0x3000);vm.reg_write(A[21],PROVIDER);vm.reg_write(A[22],base)
        vm.emu_start(cmd,host.CLEAN,count=30)
        args=[vm.reg_read(r) for r in A[:6]]
        require(vm.reg_read(PC)==host.CLEAN and args[:3]==[PROVIDER,0,33] and args[4:]==[4,0xcc0],
                'Wrong function, core, operation or payload width')
        value=rd(vm,args[3]);require(value==HARDWARE_COUNT,'Wrong hardware partition')
        require(vm.reg_read(A[30])==cmd+40,'Wrong transport return address')
        vm.reg_write(A[0],error&0xffffffff);vm.emu_start(vm.reg_read(A[30]),end,count=16)
        require(vm.reg_read(PC)==end and rd(vm,base+308,2)==(0 if error else value),
                f'Partition result {error}: PC {vm.reg_read(PC):#x}, start {rd(vm,base+308,2)}, x22 {vm.reg_read(A[22]):#x}')
        results.append(dict(transport_result=error,opcode=33,value=value,host_start=rd(vm,base+308,2)))
    flags=[]
    for classified in (0,1):
        put(vm,HOLD,0,1);vm.reg_write(A[25],host.DEV+0x6000);vm.reg_write(A[0],classified)
        vm.emu_start(hold,hold+4,count=8)
        flags.append(rd(vm,HOLD,1))
    require(flags==[0,1],'Provider classification did not latch before endpoint binding')
    return dict(size=size,start=results[-1]['host_start'],command=results,checked_hold=flags[-1])


class Kernel:
    def __init__(self,build):
        roots={'idr_alloc','idr_find','idr_remove','radix_tree_node_ctor','radix_tree_node_rcu_free'}
        self.objects=k.KernelObjects(build,roots=roots)
        self.parts={n:k.KernelModule(self.objects,n) for n in self.objects.paths}
        self.functions={n:addr for obj in self.parts.values() for n,(addr,_) in obj.functions.items()}
        k.link(self.parts)
        self.linked=k.verify_linked_bodies(self.objects,build/'vmlinux')
        self.calls={pc:n for obj in self.parts.values() for pc,n in obj.calls.items()}
        self.tails=set.union(*(obj.tails for obj in self.parts.values()))
        self.ranges=[(start,start+size) for obj in self.parts.values() for start,size in obj.functions.values()]
        self.page_ranges=[(o.base,o.base+len(o.text)) for o in self.parts.values()]

    def install(self,vm):
        for obj in self.parts.values():
            vm.mem_map(obj.base,(len(obj.text)+4095)&~4095,RX_PERM);vm.mem_write(obj.base,bytes(obj.text))
            for addr,data in obj.data.values():
                vm.mem_map(addr,max(4096,(len(data)+4095)&~4095),RW if addr in obj.data_writable else R)
                vm.mem_write(addr,data)
        for addr,size in ((k.NODES,0x10000),(k.SLAB,4096),(k.GUARD,4096)):
            vm.mem_map(addr,size,RW)


class ReturnPath:
    def __init__(self,kernel,geometry,firmware,*,busy=False,stop_at_reset=False,observe_copy=False):
        require(not stop_at_reset or busy,'Reset control requires an outstanding mapping')
        require(not observe_copy or (firmware.retry and not busy),'Unexpected in-flight DMA schedule')
        self.kernel,self.geometry,self.firmware,self.busy=kernel,geometry,firmware,busy
        self.stop_at_reset=stop_at_reset
        self.observe_copy=observe_copy
        self.pool=[];self.owned=set();self.deferred=[];self.freed=set()
        self.allocs=[];self.removes=[];self.refills=[];self.acks=[];self.rx_consumed=[];self.rx_sync=[]
        self.grace=False;self.phase='setup';self.rx_page=None;self.driver_calls=[];self.irqs=[];self.cpu_masks=[]

    def call(self,addr,*args):
        v=self.vm
        for i,r in enumerate(A[:8]):v.reg_write(r,args[i] if i<len(args) else 0)
        v.reg_write(SP,host.STACK+0x3f00);v.reg_write(A[30],host.END)
        try:v.emu_start(addr,host.END,count=80000)
        except Exception as exc:
            raise RuntimeError(f'{self.phase}: PC {v.reg_read(PC):#x} LR {v.reg_read(A[30]):#x}: {exc}') from exc
        require(v.reg_read(PC)==host.END,'Native call did not return')
        return v.reg_read(A[0])

    def owner(self,token):
        return self.call(self.kernel.functions['idr_find'],IDR,token)

    def prepare(self,vm,funcs,token):
        self.vm,self.funcs=vm,funcs;self.kernel.install(vm)
        for addr,size in ((RING,512*24),(ENTRIES,0x5000),(PAGE,514*4096),(SKB,8192),(NETDEV,4096),
                          (PROVIDER,4096),(POOL,4096),(REGMAP,4096),(RESERVED,4096),(PAGE_META,0x9000)):
            vm.mem_map(addr,size,RW)
        vm.mem_map(IRQ_STUB,4096,RX_PERM);vm.mem_write(IRQ_STUB,bytes.fromhex('c0035fd6')*4)
        for offset,(_,field) in IRQ_CALLS.items():put(vm,PROVIDER+field,IRQ_STUB+offset,8)
        start,size=self.geometry['start'],self.geometry['size']
        require(start<=token<=start+2,'Priming more than two real allocations is outside this fixture')
        # The high virtual linear map is calculated by the real page-pool refill from struct page.
        self.pool=[k.NODES+4096*i for i in range(8)]
        for node in self.pool:self.call(self.kernel.functions['radix_tree_node_ctor'],node)
        put(vm,IDR+4,4|k.ROOT_IDR_FREE)
        pairs=[(host.DEV+0x4134,start,2),(host.DEV+0x4136,size,2),(HOLD,self.geometry['checked_hold'],1),
               (host.DEV+26824,PROVIDER,8),(PROVIDER+8,REGMAP,8),
               (host.PHY+16,RESERVED,8),(RESERVED+8,host.DEV,8),(host.DEV+26832+8,3,8),
               (host.DEV+26832,70,4),(host.DEV+26836,71,4),
               (NAPI+48,NETDEV,8),(NETDEV+2496,host.DEV,8),(host.DRIVER+64,funcs[RX][0],8),
               (RXQ+16,ENTRIES,8),(RXQ+32,RING,8),(RXQ+42,511,2),(RXQ+44,511,2),
               (RXQ+48,512,4),(RXQ+56,RX_BYTES,4),(RXQ+64,0x208,2),
               (RXQ+88,host.DEV,8),(RXQ+96,RX_REG,4),(RXQ+120,POOL,8),(POOL+32,2,4),
               (host.DEV+12816+QID*24,host.DEV+12816+QID*24,8)]
        for addr,value,width in pairs:put(vm,addr,value,width)
        require(self.call(funcs[FILL][0],host.DEV,RXQ)==511 and rd(vm,RXQ+42,2)==510 and
                rd(vm,RXQ+52)==511 and len(set(self.refills))==511,'Linux did not prime its actual RX ring')
        self.primed=[]
        for value in range(start,token):
            actual=self.call(self.kernel.functions['idr_alloc'],IDR,RESERVED+8*(value-start),start,start+size,0x820)
            require(actual==value,'Kernel IDR priming failed');self.primed.append(value)
        self.phase='submit'

    def instruction(self,u,pc):
        if pc-IRQ_STUB in IRQ_CALLS:
            op=IRQ_CALLS[pc-IRQ_STUB][0];a=[u.reg_read(r) for r in A[:3]]
            require(self.phase=='reset' and a[0]==PROVIDER and a[1] in (0,1) and op!='arm','Unexpected IRQ callback')
            if op=='read':put(u,a[2],0)
            if op=='ack':require(a[2]==0,'Unexpected pending status')
            self.irqs.append([a[1],op]);u.reg_write(A[0],0)
            return True
        kimg=self.kernel
        if not any(a<=pc<b for a,b in kimg.page_ranges):return False
        require(any(a<=pc<b for a,b in kimg.ranges),'Execution outside selected vmlinux bodies')
        name=kimg.calls.get(pc)
        if name is None or name in kimg.functions:return True
        a=[u.reg_read(r) for r in A[:3]];value=0
        if name=='kmem_cache_alloc_noprof':
            require(a[0]==k.SLAB and self.pool,'Unexpected radix allocation')
            value=self.pool.pop(0);self.owned.add(value)
        elif name=='memset':
            require(any(n<=a[0] and a[0]+a[2]<=n+k.NODE_SIZE for n in self.pool+list(self.owned))
                    and a[1]==0 and a[2] in (24,512,576),'Unexpected radix clear')
            u.mem_write(a[0],bytes(a[2]));value=a[0]
        elif name=='call_rcu':
            node=a[0]-k.NODE_RCU
            require(node in self.owned and a[1]==kimg.functions['radix_tree_node_rcu_free']
                    and tuple(a[:2]) not in self.deferred,'Unexpected RCU callback')
            self.deferred.append(tuple(a[:2]))
        elif name=='kmem_cache_free':
            require(self.grace and a[0]==k.SLAB and a[1] in self.owned-self.freed,'Early or double slab return')
            self.freed.add(a[1])
        else:raise ValueError('Unmodeled kernel dependency '+name)
        u.reg_write(A[0],value);u.reg_write(PC,u.reg_read(A[30]) if pc in kimg.tails else pc+4)
        return True

    def external(self,u,pc,kind,name):
        a=[u.reg_read(r) for r in A[:6]]
        if name in self.kernel.functions:
            require(name in ('idr_alloc','idr_remove') and a[0]==IDR,'Unexpected radio IDR operation')
            if name=='idr_alloc':
                require(a[1:4]==[host.CACHE,HARDWARE_COUNT,HARDWARE_COUNT+HOST_COUNT],'Wrong selected Linux IDR bounds')
                self.allocs.append(a[1:4])
            else:self.removes.append(a[1])
            if kind==283:u.reg_write(A[30],pc+4)
            u.reg_write(PC,self.kernel.functions[name]);return True
        out=0
        if self.phase=='watchdog' and name in ('mutex_lock','mutex_unlock','mt76_update_survey','mt76_beacon_mon_check',
                                               'mt76_tx_status_check','ieee80211_queue_delayed_work'):
            if name.startswith('mutex_'):require(a[0]==host.DEV+0x898,'Wrong watchdog mutex')
            elif name=='mt76_tx_status_check':require(a[:2]==[host.DEV,0],'Wrong watchdog TX status pass')
            elif name=='ieee80211_queue_delayed_work':require(a[:3]==[host.HW,host.PHY+0x3c8,10],'Wrong watchdog rearm')
            else:require(a[0]==host.PHY,'Wrong watchdog PHY')
            self.driver_calls.append(name)
        elif name=='disable_irq_nosync' and self.phase=='reset':
            require(a[0] in (70,71),'Wrong CPU IRQ');self.cpu_masks.append(a[0])
        elif name=='napi_build_skb':
            require(a[:2]==[self.rx_page,RX_BYTES],'RX page or capacity mismatch')
            self.rx_skb=SKB+len(self.rx_consumed)*512
            u.mem_write(self.rx_skb,bytes(256))
            for off in (192,200):put(u,self.rx_skb+off,self.rx_page,8)
            put(u,self.rx_skb+188,1800);out=self.rx_skb
        elif name=='napi_consume_skb' and a[0]!=host.SKB:
            require(a[:2]==[self.rx_skb,1] and rd(u,self.rx_skb+112)==self.event_length,'Wrong RX event SKB')
            self.rx_consumed.append(self.rx_skb)
        elif name=='regmap_write':
            require(a[:2]==[REGMAP,RX_REG+12],'Wrong host RX consumer doorbell');self.acks.append(a[2])
        elif name=='page_pool_alloc_frag':
            require(a[0]==POOL and a[2]==RX_BYTES,'Wrong RX refill')
            n=len(self.refills);require(n<514,'Unexpected RX page count')
            out=PAGE_META+64*n;dma=bus(HOSTBUF)+n*4096
            put(u,a[1],0);put(u,out+32,dma,8);self.refills.append(dma)
        elif name=='__dma_sync_single_for_cpu' and self.phase in ('ready','repeat') and a[1]==self.rx_dma:
            require(a[:4]==[host.DMA,self.rx_dma,1800,2],'Wrong checked RX DMA sync geometry')
            self.rx_sync.append(a[1])
        elif name=='napi_complete_done':
            require(a[0]==NAPI,'Wrong NAPI instance')
            # No upper-layer IRQ re-enable during this explicitly scheduled poll.
            out=0
        else:return False
        u.reg_write(A[0],out);u.reg_write(PC,pc+4 if kind==283 else u.reg_read(A[30]))
        return True

    def deliver(self,row,visited,unmaps,reports,consumed,cleanups):
        vm=self.vm;token=row['token'];trace=[];start=HARDWARE_COUNT
        require(len(self.allocs)==1 and not unmaps,'TX mapping already retired')
        waits=[]
        def watchdog():
            put(vm,host.JIFFIES,1200,8);self.phase='watchdog'
            self.call(self.funcs[WORK][0],host.PHY+0x3c8)
            require(self.driver_calls==['mutex_lock','mt76_update_survey','mutex_unlock','mt76_beacon_mon_check',
                                        'mt76_tx_status_check','ieee80211_queue_delayed_work']
                    and self.owner(token)==host.CACHE and not unmaps,'Checked watchdog reaped a live TX')
        def no_event(stage,observed=None):
            self.phase='waiting';mark=len(visited)
            if observed is not None:
                wire,page=observed
                require(self.observe_copy and len(wire)==24 and 4<len(page)<=1800 and
                        int.from_bytes(wire[12:16],'little')==self.rx_dma,'Not the currently posted Linux page')
                vm.mem_write(desc,wire);vm.mem_write(self.rx_page,page)
            require(self.call(self.funcs[POLL][0],NAPI,1)==0 and self.owner(token)==host.CACHE and
                    not (unmaps or reports or consumed or self.rx_consumed or self.acks or self.removes),
                    'Linux released a notification still owned by firmware')
            waits.append(dict(stage=stage,work=0,host_chain=visited[mark:],token_still_owned=True))
            if observed is not None:
                waits[-1].update(observed_descriptor=wire.hex(),observed_page=page.hex())
            if stage=='host' or (self.stop_at_reset and stage=='private'):watchdog()
        modes=(['private-busy','host-busy'] if self.busy else [])+['ready','repeat']
        if self.firmware.retry:
            modes=['stay-busy'] if self.stop_at_reset else (['both-busy','repeat'] if self.busy else ['ready','repeat'])
        if self.observe_copy:modes=['ready']
        for mode in modes:
            slot=rd(vm,RXQ+44,2);entry=ENTRIES+40*slot;desc=RING+24*slot
            tokens=[token] if mode=='repeat' else [start-1,token,3,start+HOST_COUNT-1]
            posted=bytes(vm.mem_read(desc,24));self.rx_page=rd(vm,entry,8);self.rx_dma=rd(vm,entry+16,8)
            require(rd(vm,entry+32,2)==1800 and self.rx_dma==rd(vm,desc+12)
                    and self.rx_page == PAGE+self.rx_dma-bus(HOSTBUF),'NPU page not posted by Linux')
            result, fw=self.firmware.receive(tokens,mode=mode if mode.endswith('busy') else 'ready',
                                             host_slot=slot,posted=posted,on_wait=no_event if self.firmware.retry else None)
            self.phase='ready' if mode=='both-busy' else mode
            mark=len(visited);m=len(self.removes);a=len(self.acks);refill=len(self.refills)
            if result is not None:
                payload,descriptor=result
                self.event_length=len(payload)
                require(int.from_bytes(descriptor[12:16],'little')==self.rx_dma,'DMA descriptor/page disagree')
                vm.mem_write(desc,descriptor);vm.mem_write(self.rx_page,payload)
            n=self.call(self.funcs[POLL][0],NAPI,1)
            chain=visited[mark:]
            require(chain[:2]==[POLL,host.ADMIT],'Wrong NAPI admission')
            if result is None:
                require(n==0 and self.owner(token)==host.CACHE and not unmaps and not self.removes
                        and not self.acks and len(self.refills)==511 and not self.rx_consumed,'Missing return retired a TX')
                if mode=='host-busy':watchdog()
            else:
                require(n==1 and self.acks[a:]==[(slot+1)%512] and rd(vm,RXQ+44,2)==(slot+1)%512
                        and rd(vm,entry,8)==0 and self.owner(token)==0,'Host did not consume actual return')
                require(len(self.refills)==refill+1 and rd(vm,RXQ+52)==511 and
                        rd(vm,RING+((slot-1)%512)*24+12)==self.refills[-1],'Actual NAPI refill missing')
                require(self.removes[m:]==tokens and chain.count(RX)==chain.count(host.FREE)==chain.count(FILL)==1
                        and chain.count(host.RELEASE)==len(tokens) and chain.count(FINISH_POLL)==1,'Wrong TXFREE recipients')
                require(unmaps==[(row['dma_addr'],row['length'])] and reports==consumed==[host.SKB] and
                        rd(vm,host.CACHE+24,8)==rd(vm,host.CACHE+34,2)==rd(vm,host.CACHE+36)==0
                        and rd(vm,host.DEV+0x4132,2)==0 and rd(vm,host.TASK+16)==0,
                        'Original DMA mapping/SKB not released exactly once')
            trace.append(dict(mode=mode,firmware=fw,host_chain=chain,work=n,lookup_ids=self.removes[m:],
                              dma_unmaps=len(unmaps),rx_acks=self.acks[a:]))
            if mode in ('host-busy','stay-busy') and self.stop_at_reset:
                self.phase='reset';before=len(visited)
                err=self.call(self.funcs[RESET][0],host.DEV,1)&0xffffffff
                require(err==(-95&0xffffffff) and visited[before:]==[RESET,MASK] and
                        self.irqs==[[lane,op] for lane in (0,1) for op in ('mask','read','ack')] and
                        self.cpu_masks==[70,71] and rd(vm,host.DEV+26848,8)==3 and
                        not rd(vm,host.DEV+26832+28,1) and rd(vm,HOLD,1)==1 and self.owner(token)==host.CACHE and
                        not (unmaps or reports or consumed or self.deferred) and rd(vm,host.CACHE+24,8)==host.SKB and
                        rd(vm,host.CACHE+34,2)==row['length'],'Masking interrupts retired live DMA')
                result=dict(events=trace,reset_errno=-95,irq_calls=self.irqs,held_across_watchdog=bool(self.driver_calls),
                            tx_mapping_still_owned=True,unmapped_length=0,posted_pages=511,replenished_pages=0)
                if self.firmware.retry:result.update(blocked_polls=waits)
                return result
        for value in self.primed:
            require(self.owner(value)==RESERVED+8*(value-start),'Unrelated token lost')
            require(self.call(self.kernel.functions['idr_remove'],IDR,value)==RESERVED+8*(value-start),'Wrong primed owner')
        self.grace=True
        for head,callback in self.deferred:self.call(callback,head)
        receive_count=1 if self.observe_copy else 2
        require(self.freed==self.owned and len(self.rx_consumed)==receive_count and len(cleanups)==2*receive_count and
                rd(vm,host.DEV+13360,8)==rd(vm,host.DEV+13368,8)==host.CACHE,'Unbalanced return')
        require(len(self.rx_sync)==(0 if row['coherent'] else receive_count),'RX page DMA sync count')
        result=dict(events=trace,rcu_nodes=len(self.freed),idr_range=[start,start+HOST_COUNT],posted_pages=511,
                    replenished_pages=len(self.refills)-511,rx_sync=self.rx_sync,
                    held_across_watchdog=bool(self.driver_calls),
                    unmapped_length=unmaps[0][1],tx_status_reports=len(reports),rx_event_skbs=len(self.rx_consumed))
        if self.firmware.retry:
            expected=['dma-before-stop','dma-stopped'] if self.observe_copy else (['private','host'] if self.busy else [])
            require([r['stage'] for r in waits]==expected,'Missing Linux backpressure polls')
            result.update(blocked_polls=waits)
        return result
