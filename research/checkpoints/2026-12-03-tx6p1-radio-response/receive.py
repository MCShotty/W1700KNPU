"""Continue the same live PCI owner through a modeled WM RX completion and native radio parsing."""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent
DMA=HERE.parent/'2026-12-03-tx6-pci-dma'
sys.path.insert(0,str(DMA))
_spec=importlib.util.spec_from_file_location('tx6p1_dma_run',DMA/'run.py')
_dma=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(_dma)
from bus import BAR, DMA_DEV, EP, MT, PAGE, cold, g, hc, l, meta, need, put, rd
from radio_mcu import Mcu
from unicorn import UC_HOOK_CODE

from linear_skb import TxSkbs
from response_witness import validate
from rom_asset import NAME, mode_for, selected_asset
from skb_queue import GuestSkbQueue
from wm_rx_ring import complete_event

QHEAD=MT+0x918
WAIT=MT+0x930
MUTEX=MT+2288
STOP_SERVICE=object()
PROFILES={
    'accepted':[(44,1,2)],
    'stale-then-accepted':[(44,2,2),(44,1,2)],
    'short-then-accepted':[(40,1,2),(41,1,2),(43,1,2),(44,1,2)],
    'already-loaded':[(44,1,1)],
    'denied':[(44,1,0)],
}


class Transport(Mcu):
    def __init__(self,w):
        super().__init__(w)
        self.tx=TxSkbs(self.host.alloc,lambda:w.mem.stream(1),self.read,self.write)
        self.tx_ids=[];self.mappings=[];self.receive=None

    def read(self,a,n):return rd(self.u,a,n)
    def write(self,a,v,n):put(self.u,a,v,n)

    def answer(self,v):
        self.u.reg_write(l.A[0],v & ((1<<64)-1))
        self.u.reg_write(l.PC,self.u.reg_read(l.A[30]))
        return True

    def external(self,name,args):
        if self.receive is not None:
            res=self.receive.service(name,args)
            if res is STOP_SERVICE:return True
            if res is not None:return self.answer(res)
        a,b,c,d,e,f,k=args
        if name=='__alloc_skb':
            res=self.tx.allocate(a);self.tx_ids.append(res)
            if len(self.tx_ids)==1:self.skb=res;self.head=self.read(res+192,8)
        elif name=='skb_put' and a in self.tx_ids:res=self.tx.put_tail(a,b)
        elif name=='skb_push' and a in self.tx_ids:res=self.tx.push_header(a,b)
        elif name=='is_vmalloc_addr' and self.tx.by_data(a) is not None:res=0
        elif name=='dma_map_page_attrs':
            choices=[p for p in self.tx_ids if meta(self.read(p+192,8))==b]
            need((a,c,e,f)==(DMA_DEV,0,1,0) and len(choices)==1,'Incorrect WM transmit mapping')
            va,res,size=self.tx.mapping(choices[0])
            need(size==d,'Transmit byte count differs from skb')
            self.mappings.append((va,res,size))
            if len(self.mappings)==1:self.dma,self.size=res,size
        else:return False
        self.ops.append(name)
        return self.answer(res)


class Reply:
    def __init__(self,w,raw,asset):
        self.w,self.host,self.u=w,w.host,w.u
        self.transport=w.mcu;self.transport.receive=self
        self.raw,self.asset=raw,asset
        self.row=next(r for r in w.rows if r['name']=='wm-event')
        self.napi=MT+0x960+496
        self.queue=GuestSkbQueue(self.transport.read,self.transport.write,QHEAD)
        need(self.queue.validate()==() and w.napis[self.napi][2],'No idle native response queue or enabled poll')
        self.irq_stack=self.host.alloc(0x10000)+0xf000
        self.events=[dict(kind='request',seq=1,cid=16,op=1)]
        self.polls=[];self.entered=[];self.rx={};self.current=None
        self.parser=None;self.returns=set();self.stage=None;self.download=None
        self.file_data=None;self.file_record=None;self.fwcheck=None
        self.expected_cmd,self.expected_seq=16,1
        self.extra=[];self.wakes=0
        for name in ('mt76_dma_rx_poll','mt7996_rx_check','mt7996_queue_rx_skb','mt7996_mcu_rx_event',
                     'mt76_mcu_rx_event','mt7996_mcu_parse_response','mt76_connac2_patch_check',
                     'mt76_connac_mcu_init_download','__mt7996_load_ram'):
            self.hook(name)
        # The first MCU wait is inside mt7996_mcu_init_firmware. Its caller is
        # still the unmodified PCI registration frame; get its return site from
        # the real call instruction rather than substituting a driver return.
        caller,size=self.host.sym['mt7996_register_device']
        init=self.host.sym['mt7996_mcu_init'][0]
        sites=[]
        for pc in range(caller,caller+size,4):
            word=rd(self.u,pc)
            if word>>26==0x25:
                delta=word&0x3ffffff
                if pc+4*(delta-(1<<26) if delta&(1<<25) else delta)==init:sites.append(pc+4)
        need(len(sites)==1,'Ambiguous radio MCU return in PCI registration')
        self.u.hook_add(UC_HOOK_CODE,self.mcu_return,begin=sites[0],end=sites[0])

    def args(self,n):
        return [self.u.reg_read(r) for r in l.A[:n]]

    def hook(self,name):
        u=self.u;addr=self.host.sym[name][0]
        def hit(vm,pc,width,_):
            self.entered.append(name)
            if name=='mt7996_queue_rx_skb':
                a,q,skb=self.args(3)
                need(a==MT and q==1 and skb in self.rx,'Wrong native WM skb dispatch')
                entry=self.rx[skb]
                length=rd(u,skb+112);data=rd(u,skb+200,8)
                need(data==entry['cpu_page'] and length==entry['length'],'Native skb does not reference completed page')
                self.events.append(dict(kind='rx',origin='modeled',len=length,seq=rd(u,data+37,1),
                                        status=rd(u,data+40,1) if length>40 else None))
            elif name=='mt7996_mcu_parse_response':
                a,cmd,skb,seq=self.args(4)
                need((a,cmd,seq)==(MT,self.expected_cmd,self.expected_seq) and skb in self.rx and self.rx[skb]['dequeued'] and
                     not self.rx[skb]['freed'] and self.parser is None,'Parser did not receive the enqueued response')
                self.parser=skb
                def parsed():
                    self.events.append(dict(kind='parse',result=hc.s32(u.reg_read(l.A[0]))))
                    self.parser=None
                self.on_return(name,parsed)
            elif name=='mt76_connac2_patch_check':
                need(self.file_record==u.reg_read(l.A[0]) and self.fwcheck is None,'Wrong checked file')
                self.on_return(name,self.checked)
            elif name=='mt76_connac_mcu_init_download':
                a,target,length,mode=self.args(4);reg=self.asset['layout']['regions'][0]
                need(a==MT and (target,length,mode)==(reg['target'],reg['length'],mode_for(reg['key_info']))
                     and self.fwcheck==0,'Wrong native patch download arguments')
                self.download=dict(target=target,length=length,mode=mode)
            elif name=='__mt7996_load_ram':
                if self.ram_entry():vm.emu_stop()
        u.hook_add(UC_HOOK_CODE,hit,begin=addr,end=addr)

    def ram_entry(self):
        need(self.file_record is None,'Unexpected RAM skip after serving ROM patch')
        self.events.append(dict(kind='patch-skip'));self.stage='patch-skip'
        return True

    def mcu_return(self,vm,pc,width,_):
        rc=hc.s32(vm.reg_read(l.A[0]))
        need(rc==-11 and not self.file_record,'Unexpected return from radio initialization')
        self.events.append(dict(kind='load-error',rc=rc));self.stage='load-error';vm.emu_stop()

    def on_return(self,name,fn):
        u=self.u;ret=u.reg_read(l.A[30])
        if (name,ret) in self.returns:return
        self.returns.add((name,ret))
        def hit(vm,pc,width,_):fn()
        u.hook_add(UC_HOOK_CODE,hit,begin=ret,end=ret)

    def checked(self):self.fwcheck=hc.s32(self.u.reg_read(l.A[0]))

    def service(self,name,v):
        u,h=self.u,self.host;a,b,c,d,e,f,k=v
        if name=='napi_build_skb':
            r=self.current
            need(r and a==r['cpu_page'] and b==self.row['buf'] and 'skb' not in r,'Unexpected RX skb backing')
            skb=h.alloc(320);r['skb']=skb;r['dequeued']=False;r['freed']=False;self.rx[skb]=r
            put(u,skb+188,b-320);put(u,skb+192,a,8);put(u,skb+200,a,8);return skb
        if name=='__dma_sync_single_for_cpu':
            need(self.current and (a,b,c,d)==(DMA_DEV,self.current['dma_page'],self.row['buf']-320,2),
                 'Wrong streaming RX DMA sync owner, length or direction')
            self.current['sync_calls']+=1;return 0
        if name=='page_pool_alloc_frag' and a==self.row['pool']:
            need(self.current and c==self.row['buf'] and not self.current.get('refill'),'Unexpected refill')
            # Supply a different still-unowned streaming page. The consumed page
            # stays pinned by its skb until the native consumer finishes with it.
            if not self.extra:
                va,dma=self.w.mem.stream(4)
                self.extra=[(va+i*PAGE,dma+i*PAGE) for i in range(4)]
            va,dma=self.extra.pop(0);res=meta(va)
            put(u,b,0);put(u,res+32,dma,8);self.current['refill']=dma;return res
        if name=='skb_queue_tail' and a==QHEAD:
            need(self.current and self.current.get('skb')==b and not self.current['freed'],'Wrong queued response')
            self.queue.append(b);self.current['enqueued']=True;return 0
        if name=='__wake_up' and a==WAIT:
            need((b,c,d)==(3,1,0) and self.queue.validate(),'Missing actual response before wake')
            self.wakes+=1;return 0
        if name=='skb_dequeue' and a==QHEAD:
            skb=self.queue.pop()
            need(skb in self.rx and self.rx[skb].get('enqueued') and not self.rx[skb]['dequeued'],
                 'Wait did not dequeue a real RX skb')
            self.rx[skb]['dequeued']=True;return skb
        if name=='skb_pull' and a in self.rx:
            length=rd(u,a+112);data=rd(u,a+200,8)
            need(self.parser==a and b==(40 if self.expected_cmd==16 else 44) and b<=length and
                 not self.rx[a]['freed'],'Invalid native response pull')
            put(u,a+112,length-b);put(u,a+200,data+b,8);return data+b
        if name=='sk_skb_reason_drop' and a==0:
            if not b:return 0
            need(b in self.rx and c==2 and not self.rx[b]['freed'] and b not in self.queue.validate(),
                 'Freed the wrong skb or freed it twice')
            r=self.rx[b];r['freed']=True
            if self.current is r:
                need(r['length']<44 and not r.get('enqueued'),'Unexpected immediate RX drop')
                self.events.append(dict(kind='drop',stage='mt7996_queue_rx_skb'))
            return 0
        if name=='request_firmware':
            need(c==EP and not self.file_record and bytes(u.mem_read(b,len(NAME)+1))==NAME.encode()+b'\0',
                 'Wrong or duplicate firmware request')
            need(l.STACK<=a<hc.SPTOP and self.queue.validate()==(),'Request escaped the native caller')
            self.file_data=h.alloc(len(self.raw));u.mem_write(self.file_data,self.raw)
            self.file_record=h.alloc(32)
            put(u,self.file_record,len(self.raw),8);put(u,self.file_record+8,self.file_data,8);put(u,a,self.file_record,8)
            self.events.append(dict(kind='file',name=NAME));return 0
        if name=='_dev_err' and a==EP:
            need(self.events[-1]==dict(kind='parse',result=0),'Unexpected radio error')
            return 0
        return None

    def write_device(self,dma,data):
        r=self.row;u=self.u
        if self.w.peer:self.w.peer.h.cpu.mem_write(g.alias(dma),data);return
        pp=self.w.pools[r['pool']]
        for base,va,size in ((r['dma'],r['desc'],r['n']*16),(pp['dma'],pp['va'],r['n']*PAGE)):
            if base<=dma and dma+len(data)<=base+size:
                u.mem_write(va+dma-base,data);return
        raise ValueError('Diagnostic device write outside registered storage')

    def poll(self,length,seq,status,event_id=4):
        u,h=self.u,self.host;r=self.row
        need(u.reg_read(l.PC)==h.sym['mt76_mcu_get_response'][0] and h.lock==[MUTEX] and
             not self.queue.validate(),'RX completion did not start at the native wait')
        ctx=u.context_save();idx=rd(u,r['q']+44,2);qcount=rd(u,r['q']+52)
        x=complete_event(r,length,seq,status,read=self.transport.read,
                         host_bytes=lambda a,n:bytes(u.mem_read(a,n)),device_write=self.write_device,
                         reg_write=lambda o,v:put(u,BAR+o,v),event_id=event_id)
        x=dict(x,sync_calls=0);self.current=x;begin=len(self.entered)
        try:
            u.reg_write(l.SP,self.irq_stack);u.reg_write(l.A[30],l.END)
            for reg,value in zip(l.A,(self.napi,1)):u.reg_write(reg,value)
            u.emu_start(h.sym['mt76_dma_rx_poll'][0],l.END,count=1500000)
            need(u.reg_read(l.PC)==l.END and u.reg_read(l.SP)==self.irq_stack and hc.s32(u.reg_read(l.A[0]))==1,
                 'Incomplete native WM receive poll')
            need(x['index']==idx and rd(u,r['q']+44,2)==x['next_index'] and rd(u,r['q']+52)==qcount and
                 x.get('refill') and x['refill']!=x['dma_page'] and h.lock==[MUTEX],'Wrong ring consumption or refill')
            trace=self.entered[begin:]
            need('mt7996_rx_check' in trace and 'mt7996_queue_rx_skb' in trace,'Missing native type dispatch')
            if length<44:
                need(not self.queue.validate() and x['freed'] and not x.get('enqueued') and
                     'mt7996_mcu_rx_event' not in trace,'Short packet passed the common frame gate')
            else:
                need(self.queue.validate()==(x['skb'],) and not x['freed'] and 'mt76_mcu_rx_event' in trace,
                     'Solicited response was not delivered to the actual wait queue')
        finally:
            self.current=None;u.context_restore(ctx)
        self.polls.append(dict(index=idx,length=length,event_id=event_id,seq=seq,status=status if length>40 else None,
                               page=x['dma_page'],replacement=x['refill'],kernel_syncs=x['sync_calls'],trace=trace))
        return length>=44

    def resume(self):
        u,h=self.u,self.host
        self.transport.resume_one_wait=True
        start=h.sym['mt76_mcu_get_response'][0]
        need(u.reg_read(l.PC)==start and self.queue.validate(),'Tried to resume the wait without a response')
        u.emu_start(start,l.END,count=3000000)
        need(not self.transport.resume_one_wait and not self.queue.validate() and self.parser is None and
             all(r['freed'] for r in self.rx.values()),'Native RX response was not consumed and released')
        if not self.stage:need(u.reg_read(l.PC)==start and h.lock==[MUTEX],'Unexpected response boundary')

    def result(self,profile):
        for length,seq,status in PROFILES[profile]:
            if self.poll(length,seq,status):self.resume()
        t=self.transport;u=self.u;wm=self.w.rows[1]
        validation=validate(self.events,profile=profile)
        if validation['requested_file']:
            need(self.file_record and self.fwcheck==0 and self.download and len(t.mappings)==2 and self.stage is None,
                 'No actual download request after accepted semaphore')
            va,dma,n=t.mappings[1];raw=bytes(u.mem_read(va,n));desc=bytes(u.mem_read(wm['desc']+16,16))
            target,length,mode=struct.unpack_from('<3I',raw,64)
            need(n==76 and raw[36]==5 and raw[39]==2 and
                 (target,length,mode)==(self.download['target'],self.download['length'],self.download['mode']) and
                 struct.unpack_from('<I',desc)[0]==dma and rd(u,wm['q']+52)==2 and rd(u,BAR+wm['bar']+8)==2 and
                 rd(u,BAR+wm['bar']+12)==0,'WM packet, descriptor, or producer index mismatch')
            if self.w.peer:
                need(bytes(self.w.peer.h.cpu.mem_read(g.alias(dma),n))==raw and
                     bytes(self.w.peer.h.cpu.mem_read(g.alias(wm['dma'])+16,16))==desc,'Device view of request differs')
            self.download.update(command_id=raw[36],sequence=raw[39],request_bytes=n,
                                 packet_sha256=hashlib.sha256(raw).hexdigest(),producer_index=2,consumer_index=0)
        else:
            need(self.stage in ('patch-skip','load-error') and len(t.mappings)==1 and self.file_record is None and
                 self.download is None,'Negative control installed the patch or submitted a download')
        return dict(validation=validation,events=self.events,ingress=self.polls,wait_queue_wakes=self.wakes,
                    patch_check=self.fwcheck,download_request=self.download,selected_patch=self.asset,
                    radio_reply_origin='modeled',physical_irq=False,patch_data_transferred=False,
                    skb_releases=sum(r['freed'] for r in self.rx.values()),native=self.entered)


def main(out,profile,prefix=None):
    raw,asset=selected_asset(cold.ROOT,g.S)
    def after(w,wire,first):
        need(first['actual_mcu_reply'] is False and first['producer_index']==1,'Missing first WM request')
        if profile.startswith('patch-release'):
            from rom_scatter_transfer import PatchTransfer
            bridge=PatchTransfer(w,raw,asset)
        else:bridge=Reply(w,raw,asset)
        try:return bridge.result(profile)
        except Exception:
            u,h=w.u,w.host
            print('At',h.where(u.reg_read(l.PC)),'from',h.where(u.reg_read(l.A[30])-4),
                  'events',bridge.events,'last native',bridge.entered[-8:],'kernel',list(h.kcalls.items())[-10:],
                  'args',[hex(u.reg_read(x)) for x in l.A[:5]],flush=True)
            raise
    _dma.run(out,prefix,'mcu-wait',on_radio_wait=after,mcu_factory=Transport)


if __name__=='__main__':
    sys.modules.setdefault('receive',sys.modules[__name__])
    p=argparse.ArgumentParser();p.add_argument('out',type=Path)
    p.add_argument('--response',choices=(*PROFILES,'patch-release','patch-release-denied'),required=True)
    p.add_argument('--prefix',type=Path);args=p.parse_args();main(args.out,args.response,args.prefix)
