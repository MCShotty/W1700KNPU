"""Trace host FWDL publication and patch release; every simulated radio reply is explicit."""
from copy import deepcopy
import hashlib
import struct

from receive import Reply, BAR, DMA_DEV, EP, MT, MUTEX, PAGE, STOP_SERVICE, g, hc, l, meta, need, rd
from scatter_audit import audit_scatter
from scatter_skb import ScatterSkbs
from unicorn import UC_HOOK_CODE


class PatchTransfer(Reply):
    def __init__(self,w,raw,asset):
        super().__init__(w,raw,asset)
        self.scatter=ScatterSkbs(self.host.alloc,lambda n:w.mem.stream((n+PAGE-1)//PAGE),
                                 self.transport.read,self.transport.write)
        self.src=None;self.in_scatter=False;self.submitted=None;self.file_released=False
        self.skb_ids=[];self.txdma={};self.samples=[];self.control=[];self.code_path=[]
        self.fwdl=next(r for r in w.rows if r['name']=='download')
        self.first_slot=rd(self.u,self.fwdl['q']+42,2)
        need(self.first_slot==0 and self.fwdl['hw']==16 and not rd(self.u,self.fwdl['q']+52),'Dirty FWDL ring')
        for name in ('__mt76_mcu_send_firmware','mt76_dma_tx_queue_skb_raw','mt76_connac_mcu_start_patch',
                     'mt76_connac_mcu_patch_sem_ctrl'):
            addr=self.host.sym[name][0]
            def hit(vm,pc,width,_,name=name):
                if name=='__mt76_mcu_send_firmware':
                    a,cmd,c,n,chunk=self.args(5)
                    reg=self.asset['layout']['regions'][0]
                    need(not self.in_scatter and not self.samples and a==MT and cmd==0xee and chunk==4096 and
                         c==self.file_data+reg['offset'] and n==reg['length'],'Wrong native patch payload')
                    self.src=bytes(vm.mem_read(c,n))
                    need(hashlib.sha256(self.src).hexdigest()==reg['sha256'],'Native loader chose different source bytes')
                    self.in_scatter=True
                    self.on_return(name,self.scatter_return)
                elif name=='mt76_dma_tx_queue_skb_raw':
                    a,q,skb,arg=self.args(4)
                    if q!=self.fwdl['q']:return
                    need(a==MT and not arg and self.in_scatter and self.submitted is None and
                         skb in self.skb_ids and skb not in self.txdma,'Unexpected raw data queue submission')
                    self.submitted=(skb,rd(vm,q+42,2));self.on_return(name,self.capture)
                elif name=='mt76_connac_mcu_start_patch':
                    need(self.src is not None and not self.in_scatter and self.samples,'Premature patch finish')
                elif name=='mt76_connac_mcu_patch_sem_ctrl':
                    a,get=self.args(2)
                    need(a==MT and get==0 and self.expected_cmd==7,'Unexpected extra semaphore request')
                self.code_path.append(name)
            self.u.hook_add(UC_HOOK_CODE,hit,begin=addr,end=addr)

    def scatter_return(self):
        need(self.in_scatter and hc.s32(self.u.reg_read(l.A[0]))==0 and self.submitted is None,
             'Incomplete firmware scatter')
        self.in_scatter=False

    def capture(self):
        u=self.u;r=self.fwdl
        # The same caller site can return from other WM submissions later.
        if self.submitted is None:return
        skb,slot=self.submitted;self.submitted=None
        need(hc.s32(u.reg_read(l.A[0]))==0 and skb in self.txdma and slot==len(self.samples),
             'Incomplete FWDL enqueue')
        cpu,dma,count=self.txdma[skb]
        raw=bytes(u.mem_read(r['desc']+16*slot,16))
        addr,ctrl,high,_=struct.unpack('<4I',raw)
        producer=rd(u,BAR+r['bar']+8);consumer=rd(u,BAR+r['bar']+12)
        need(addr==dma and not high and producer==(slot+1)%r['n'] and not consumer and
             rd(u,r['q']+42,2)==producer and rd(u,r['q']+52)==len(self.samples)+1 and
             rd(u,r['entry']+slot*40,8)==skb and rd(u,r['entry']+slot*40+16,8)==dma,
             'Doorbell, descriptor and skb do not agree')
        data=bytes(u.mem_read(cpu,count));device=data
        if self.w.peer:
            rv=self.w.peer.h.cpu
            need(bytes(rv.mem_read(g.alias(r['dma'])+16*slot,16))==raw,'FWDL descriptor is not shared')
            device=bytes(rv.mem_read(g.alias(dma),count))
        self.samples.append(dict(slot=slot,producer=producer,dma=addr,cpu_data=data,device_data=device,
                                 ctrl=ctrl,hw_ring=r['hw'],skb=skb))

    def service(self,name,v):
        a,b,c,d,e,f,k=v;u=self.u
        if name=='__alloc_skb' and self.in_scatter:
            need(self.src is not None and a==64+min(4096,len(self.src)-len(self.samples)*4096),
                 'Unexpected raw chunk allocation')
            skb=self.scatter.allocate(a-64);self.skb_ids.append(skb);return skb
        if name=='skb_put' and a in self.skb_ids:return self.scatter.put(a,b)
        if name=='is_vmalloc_addr' and self.scatter.locate(a) is not None:return 0
        if name=='dma_map_page_attrs' and self.submitted:
            skb,_=self.submitted;base=rd(u,skb+192,8)
            need(a==DMA_DEV and b==meta(base) and not f,'Wrong FWDL DMA device or source page')
            mapping=self.scatter.map(skb,base,c,d,e);self.txdma[skb]=mapping
            return mapping[1]
        if name=='release_firmware' and a==self.file_record and a:
            need(not self.file_released and not self.in_scatter and self.expected_cmd==16 and
                 self.expected_seq==14 and self.queue.validate()==(),'Premature or duplicate firmware release')
            for addr in (self.file_record,self.file_data):
                _,size=self.host.buffers.pop(addr);u.mem_unmap(addr,size)
            self.file_released=True;self.code_path.append(name);return 0
        if name=='request_firmware' and self.stage=='wm-lookup':
            need(c==EP and l.STACK<=a<hc.SPTOP and
                 bytes(u.mem_read(b,len(self.next_file)+1))==self.next_file.encode()+b'\0',
                 'Wrong firmware file requested after patch release')
            self.code_path.append('request_firmware:WM');self.stage='wm-file-request'
            u.emu_stop()
            return STOP_SERVICE
        return super().service(name,v)

    def ram_entry(self):
        need(self.file_released and self.events[-1]==dict(kind='parse',result=3),
             'RAM loader entered without a native successful patch release')
        a,kind,name,_=self.args(4);self.next_file='mediatek/mt7996/mt7996_wm.bin'
        need(a==MT and bytes(self.u.mem_read(kind,3))==b'WM\0' and
             bytes(self.u.mem_read(name,len(self.next_file)+1))==self.next_file.encode()+b'\0',
             'Not the selected WM RAM loader')
        self.stage='wm-lookup'
        return False

    def mcu_return(self,vm,pc,width,_):
        rc=hc.s32(vm.reg_read(l.A[0]))
        need(self.file_released and rc==-11 and self.events[-1]==dict(kind='parse',result=0),
             'Unexpected MCU return after release refusal')
        self.stage='release-error';vm.emu_stop()

    def pending(self,index,cmd,seq,body):
        t=self.transport;wm=self.w.rows[1];u=self.u
        need(u.reg_read(l.PC)==self.host.sym['mt76_mcu_get_response'][0] and self.host.lock==[MUTEX] and
             len(t.mappings)==index+1,'Not at the next native WM response wait')
        cpu,dma,n=t.mappings[index];packet=bytes(u.mem_read(cpu,n))
        desc=bytes(u.mem_read(wm['desc']+index*16,16))
        base,flags,hi,_=struct.unpack('<4I',desc)
        need(n==64+len(body) and (packet[36],packet[39])==(cmd,seq) and
             packet[64:]==body and base==dma and not hi and flags==((1<<30)|(n<<16)) and
             rd(u,BAR+wm['bar']+8)==index+1 and rd(u,BAR+wm['bar']+12)==0,
             'Unexpected WM request after scatter')
        if self.w.peer:
            rv=self.w.peer.h.cpu;need(bytes(rv.mem_read(g.alias(dma),n))==packet and
                bytes(rv.mem_read(g.alias(wm['dma'])+16*index,16))==desc,'WM data/descriptor mismatch')
        self.expected_cmd,self.expected_seq=cmd,seq
        self.control.append(dict(cmd=cmd,seq=seq,bytes=n,producer=index+1,sha256=hashlib.sha256(packet).hexdigest()))

    def result(self,profile):
        first=deepcopy(super().result('accepted'))
        reg=self.asset['layout']['regions'][0]
        self.pending(1,5,2,struct.pack('<3I',reg['target'],reg['length'],self.download['mode']))
        self.poll(44,2,0,event_id=1);self.resume()
        self.pending(2,7,13,bytes(4))
        need(self.src is not None and not self.in_scatter and not self.file_released,'Incomplete FWDL before finish')
        summary=audit_scatter(self.src,self.samples,first_slot=self.first_slot,ring_size=self.fwdl['n'],target=reg['target'])
        self.poll(44,13,0,event_id=1);self.resume()
        self.pending(3,16,14,struct.pack('<I',0))
        status=3 if profile=='patch-release' else 0
        self.poll(44,14,status,event_id=4);self.resume()
        need(self.file_released and self.stage==('wm-file-request' if status else 'release-error') and
             self.code_path.count('mt76_dma_tx_queue_skb_raw')==len(summary['chunks']) and
             rd(self.u,self.fwdl['q']+52)==len(summary['chunks']) and rd(self.u,BAR+self.fwdl['bar']+12)==0 and
             all(r['freed'] for r in self.rx.values()),'Wrong patch release or pending queue ownership')
        first.pop('patch_data_transferred',None)
        first.update(host_posted_patch_bytes=summary['bytes'],physical_patch_transfer=False)
        first['transfer']=dict(profile=profile,region=summary,wm_controls=self.control,
             native=self.code_path,radio_parses=[e['result'] for e in self.events if e['kind']=='parse'],
             rx=self.polls,release_status=status,linux_firmware_released=True,boundary=self.stage,
             next_file=self.next_file if status else None,retained_fwdl_skbs=len(self.skb_ids),
             observed_fwdl_consumer_index=0,device_completion=False,
             actual_radio_firmware_running=False)
        return first
