"""Run the compiled WM sender on the original PCI owner, with no physical radio."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent
PRE=HERE.parent/'2026-12-04-fwdl-retirement'
sys.path.insert(0,str(PRE))
from replay import (BAR,DMA_DEV,EP,FILE,HASH,LOCK,MT,MUTEX,ROOT,Transport,Retirement,WIRE,WM,
                    _dma,digest,g,hc,l,mode_for,need,put,rd,selected,selected_asset)
from receive import STOP_SERVICE,meta
from bus import WIPHY
import images
from scatter_skb import ScatterSkbs
from start_control import StartControl
from stream_witness import verify
from window import Window
from wm_plan import inspect_image
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE


def download_mode(feature,tag='WM'):
    return (1<<31)|(feature&6)|(9 if feature&1 else 0)|(64 if feature&16 else 0)|(16 if tag!='WM' else 0)


class Stream(Retirement):
    def __init__(self,w,raw,asset):
        self.streaming=False;self.requests=[];self.regions=[];self.plan=None
        self.rejected=None;self.failure=None;self.start=None;self.start_skb=None;self.wm_released=False
        self.rom_offset=asset['layout']['regions'][0]['offset']
        self.tag='WM';self.images={};self.files={};self.version_writes={};self.ready=None
        self.doorbells=[];self.index_reads=[]
        super().__init__(w,raw,asset)
        self.start_buffer=StartControl(self.host.alloc,lambda:w.mem.stream(1),self.transport.read,self.transport.write)
        for name in ('mt76_dma_tx_queue_skb_raw','mt76_dma_tx_cleanup','mt76_connac_mcu_start_firmware'):
            addr=self.host.sym[name][0]
            def entry(vm,pc,width,_,name=name):
                if not self.streaming:return
                a,second,third=self.args(3)
                if name=='mt76_connac_mcu_start_firmware':
                    override=next((r['target'] for r in reversed(self.plan['regions']) if r['feature']&32),0)
                    option=int(bool(override))|{'WM':0,'DSP':8,'WA':4}[self.tag]
                    need(a==MT and (second,third)==(override,option) and not self.in_scatter
                         and len(self.regions)==len(self.plan['regions']) and self.start is None,
                         'Premature or incorrect native WM start call')
                    self.start=dict(addr=second,option=third);return
                if second!=self.fwdl['q']:return
                if name=='mt76_dma_tx_cleanup':
                    self.fifo.enter_cleanup()
                else:
                    need(self.submitted and self.submitted[0]==third,'Missing native raw queue submission')
                    self.fifo.inspect_slot(self.submitted[1])
            self.u.hook_add(UC_HOOK_CODE,entry,begin=addr,end=addr)
        poll=self.host.sym['____mt76_poll_msec'][0]
        def ready_poll(vm,pc,width,_):
            if not self.streaming or self.tag!='WA' or not self.wm_released:return
            dev,offset,mask,target,timeout,tick=self.args(6)
            need((dev,offset,mask,target,timeout,tick)==(MT,0xe00f0,7,7,1000,10) and self.ready is None,
                 'Unexpected post-download firmware-state poll')
            self.ready=dict(mask=mask,target=target,timeout_ms=timeout,tick_ms=tick,reads=[])
        def sample(vm,access,address,size,value,_):
            if self.ready is not None:
                need(size==4 and address==BAR+0xe00f0,'Wrong readiness register read')
                self.ready['reads'].append(rd(vm,address)&7)
        self.u.hook_add(UC_HOOK_CODE,ready_poll,begin=poll,end=poll)
        self.u.hook_add(UC_HOOK_MEM_READ,sample,begin=BAR+0xe00f0,end=BAR+0xe00f3)
        regs=BAR+self.fwdl['bar']
        def doorbell(vm,access,addr,width,value,_):
            if not self.streaming:return
            need(self.submitted and width==4 and addr==regs+8 and value==(self.submitted[1]+1)%self.fwdl['n'],
                 'Unexpected FWDL producer write')
            self.doorbells.append(value)
        def index_read(vm,access,addr,width,value,_):
            if self.streaming and self.epoch is not None:
                need(width==4 and addr==regs+12,'Unexpected FWDL consumer read')
                self.index_reads[-1].append(rd(vm,addr))
        self.u.hook_add(UC_HOOK_MEM_WRITE,doorbell,begin=regs+8,end=regs+11)
        self.u.hook_add(UC_HOOK_MEM_READ,index_read,begin=regs+12,end=regs+15)

    def hook(self,name):
        if name!='mt76_connac_mcu_init_download':return super().hook(name)
        addr=self.host.sym[name][0]
        def request(vm,pc,width,_):
            self.entered.append(name);dev,target,size,mode=self.args(4)
            if self.wm is None:
                r=self.asset['layout']['regions'][0]
                need(dev==MT and (target,size,mode)==(r['target'],r['length'],mode_for(r['key_info']))
                     and self.fwcheck==0,'Wrong ROM region request')
                self.download=dict(target=target,length=size,mode=mode);return
            if self.plan is None:
                self.plan=inspect_image(self.wm)
                need(self.plan['file_sha256']==images.PINS[self.tag] and self.plan['region_count']==images.COUNTS[self.tag],
                     'Wrong selected radio file or region table')
                self.images[self.tag]=self.wm
            i=len(self.requests);r=self.plan['regions'][i]
            need(dev==MT and self.wm_check==0 and not self.in_scatter and len(self.regions)==i and
                 (target,size,mode)==(r['target'],r['length'],download_mode(r['feature'],self.tag)),
                 'Native region request differs from the pinned source')
            self.wm_request=dict(target=target,length=size,mode=mode);self.requests.append(self.wm_request)
        self.u.hook_add(UC_HOOK_CODE,request,begin=addr,end=addr)

    def span(self,size):
        pages=(size+4095)//4096
        need(1<=pages<=2 and self.used_pages+pages<=self.span_pages,'WM backing exhausted')
        offset=4096*self.used_pages;self.used_pages+=pages
        return self.base_cpu+offset,self.base_dma+offset

    def capture(self):
        if not self.streaming:return super().capture()
        if self.submitted is None:return
        skb,slot=self.submitted;self.submitted=None;rc=hc.s32(self.u.reg_read(l.A[0]))
        if rc:
            need(rc==-12 and self.rejected and self.rejected['skb']==skb and skb not in self.txdma
                 and rd(self.u,self.fwdl['q']+52)==126,'Unexpected raw queue refusal')
            self.rejected['queue_return']=rc;return
        self.samples.append(self.fifo.publish(skb,slot,self.region,len(self.samples)))

    def scatter_return(self):
        if not self.streaming:return super().scatter_return()
        rc=hc.s32(self.u.reg_read(l.A[0]))
        need(self.in_scatter and self.submitted is None and self.fifo.before is None and
             ((rc==-12 and self.rejected) or (rc==0 and not self.rejected)),'Incomplete WM scatter return')
        count=len(self.samples);r=self.region
        need(rc!=0 or count==len(r['chunks']),'Missing chunks at successful region return')
        length=sum(p['length'] for p in self.samples);off=r['offset']
        need(self.region_hash.hexdigest()==HASH(self.wm[off:off+length]),'WM region prefix digest differs')
        self.regions.append(dict(index=r['index'],offset=off,expected=r['length'],published=length,chunks=count,
                                 sha256=self.region_hash.hexdigest(),rc=rc))
        self.in_scatter=False

    def mcu_return(self,vm,pc,width,_):
        if not self.streaming:return super().mcu_return(vm,pc,width,_)
        rc=hc.s32(vm.reg_read(l.A[0]))
        need(self.profile=='hold' and rc==-12 and self.rejected and self.wm_released and self.start is None,
             'Unexpected exit from native MCU initialization')
        self.failure=rc;self.stage='fwdl-full';vm.emu_stop()

    def ram_entry(self):
        if not self.streaming:return super().ram_entry()
        need(self.profile=='chain' and self.wm_released and self.files[self.tag]['released']
             and self.tag in ('WM','DSP'),'Unexpected next RAM loader')
        tag=images.ORDER[images.ORDER.index(self.tag)+1]
        a,kind,path,typ=self.args(4);name=images.name(tag).encode()+b'\0';label=tag.encode()+b'\0'
        need((a,typ)==(MT,images.KINDS[tag]) and bytes(self.u.mem_read(kind,len(label)))==label
             and bytes(self.u.mem_read(path,len(name)))==name,'Wrong selected RAM type or filename')
        self.tag=tag;self.plan=None;self.wm=None;self.wm_check=None;self.wm_request=None
        self.requests=[];self.regions=[];self.start=None;self.start_skb=None;self.wm_released=False
        self.start_buffer=StartControl(self.host.alloc,lambda:self.w.mem.stream(1),self.transport.read,self.transport.write)
        self.stage='next-file-lookup';return False

    def service(self,name,v):
        a,b,c,d,e,f,k=v;u=self.u
        if self.streaming and name=='request_firmware' and self.stage=='next-file-lookup':
            filename=images.name(self.tag).encode()+b'\0'
            need(self.tag in ('DSP','WA') and c==EP and l.STACK<=a<hc.SPTOP and self.wm is None
                 and bytes(u.mem_read(b,len(filename)))==filename,'Unexpected firmware request')
            self.wm=images.raw(self.tag);self.file_data=self.host.alloc(len(self.wm))
            u.mem_write(self.file_data,self.wm);self.wm_record=self.host.alloc(32)
            put(u,self.wm_record,len(self.wm),8);put(u,self.wm_record+8,self.file_data,8);put(u,a,self.wm_record,8)
            self.stage='stream-file-served';return 0
        if self.streaming and name=='snprintf' and a==WIPHY+193:
            trailer=len(self.wm)-36;fmt=b'%.10s-%.15s\0'
            need(b==32 and self.start is not None and self.files[self.tag]['start_ack_supplied']
                 and bytes(u.mem_read(c,len(fmt)))==fmt and (d,e)==(self.file_data+trailer+7,self.file_data+trailer+17),
                 'Wrong firmware version write')
            value=self.wm[trailer+7:trailer+17].split(b'\0')[0]+b'-'+self.wm[trailer+17:trailer+32].split(b'\0')[0]
            u.mem_write(a,value+b'\0');self.version_writes[self.tag]=HASH(value);return len(value)
        if self.ready is not None and name=='usleep_range_state':
            start,span=self.host.sym['____mt76_poll_msec'];lr=u.reg_read(l.A[30])
            need(self.ready['reads']==[1] and (a,b,c)==(10000,20000,2) and start<=lr-4<start+span,
                 'Did not reach the normal sleep after the unsatisfied ready read')
            self.ready['sleep_us']=[a,b];self.stage='ready-wait';u.emu_stop();return STOP_SERVICE
        if self.streaming and self.start is not None:
            if name=='__alloc_skb' and a==72:
                self.start_skb=self.start_buffer.allocate(a)
                self.start_cpu=rd(u,self.start_skb+192,8);return self.start_skb
            if self.start_skb is not None:
                if name=='skb_put' and a==self.start_skb:return self.start_buffer.put(a,b)
                if name=='skb_push' and a==self.start_skb:return self.start_buffer.push(a,b)
                if name=='is_vmalloc_addr' and a==self.start_cpu:return 0
                if name=='dma_map_page_attrs' and b==meta(self.start_cpu):
                    need((a,c,d,e,f)==(DMA_DEV,0,72,1,0),'Wrong start-control mapping')
                    mapping=self.start_buffer.mapping(self.start_skb);self.transport.mappings.append(mapping)
                    return mapping[1]
        if self.streaming and self.submitted and name=='sk_skb_reason_drop' and b==self.submitted[0]:
            need(self.profile=='hold' and a==0 and c==2 and self.rejected is None and
                 b not in self.txdma and b not in self.live_skb and rd(u,self.fwdl['q']+52)==126,
                 'Unpublished skb was not refused at the native queue limit')
            size,span=self.host.buffers.pop(b);need((size,span)==(256,4096),'Unexpected raw skb object')
            u.mem_unmap(b,span);self.rejected=dict(skb=b,slot=self.submitted[1],mapped=False,
                    region=self.region['index'],chunk_one_based=len(self.samples)+1)
            return 0
        if self.streaming and name=='release_firmware' and a==self.wm_record:
            success=(self.profile=='chain' and self.tag in self.files and self.files[self.tag]['start_ack_supplied']
                     and self.tag in self.version_writes and self.events[-1]==dict(kind='parse',result=0))
            need(((self.rejected and self.start is None) or success) and not self.in_scatter and not self.wm_released,
                 'Premature WM file release')
            for addr in (self.wm_record,self.file_data):
                _,span=self.host.buffers.pop(addr);u.mem_unmap(addr,span)
            self.wm_released=True
            if success:self.files[self.tag]['released']=True
            return 0
        return super().service(name,v)

    def send_file(self):
        first_control=len(self.transport.mappings)-1
        control=[dict(index=0,**self.control[-1])]
        self.file_first=len(self.fifo.steps);self.file_hash=sha256()
        self.total_chunks=sum(len(r['chunks']) for r in self.plan['regions'])
        # Distinct streaming backing per chunk. Only descriptor slots are recycled.
        self.span_pages=sum((64+size+4095)//4096 for r in self.plan['regions'] for size,_ in r['chunks'])
        self.base_cpu,self.base_dma=self.w.mem.stream(self.span_pages);self.used_pages=0
        self.scatter=ScatterSkbs(self.host.alloc,self.span,self.transport.read,self.transport.write)
        self.file_data=rd(self.u,self.wm_record+8,8)
        for i,r in enumerate(self.plan['regions']):
            need(len(self.requests)==i+1 and self.wm_request==self.requests[i],'Missing native region start')
            self.region=r
            # The original scatter observer verifies the actual source pointer and hash
            # for this region; the underlying fingerprinted WM file never changes.
            self.asset={'layout':{'regions':[r]}};self.src=None;self.samples=[];self.region_hash=sha256()
            seq=self.expected_seq
            self.poll(44,seq,0,event_id=1);self.resume()
            if self.failure is not None:break
            need(len(self.regions)==i+1 and self.regions[-1]['rc']==0,'Native sender did not finish this region')
            next_seq=(seq+len(r['chunks']))%15+1
            if i+1<self.plan['region_count']:
                req=self.requests[i+1]
                self.pending(first_control+1+i,1,next_seq,struct.pack('<III',req['target'],req['length'],req['mode']))
                control.append(dict(index=i+1,**self.control[-1]))
            else:
                need(self.start is not None and not self.wm_released,'No native start after the last WM region')
                self.pending(first_control+1+i,2,next_seq,struct.pack('<II',self.start['option'],self.start['addr']))
                control.append(dict(index=None,**self.control[-1]))
        self.files[self.tag]=dict(name=images.name(self.tag),sha256=self.plan['file_sha256'],file_check=self.wm_check,
               requests=self.requests,controls=control,regions=self.regions,allocated_pages=self.used_pages,
               published_hash=self.file_hash.hexdigest(),fw_start=self.start,released=self.wm_released,start_ack_supplied=False)

    def result(self,profile):
        prefix=super().result('stationary')
        initial=prefix['posted'];need(prefix['release']['retained']==10,'Missing initial ROM owners')
        self.profile=profile;self.streaming=True;self.stage='wm-stream'
        self.fifo=Window(self,initial,self.rom_offset,profile)
        self.send_file()
        if profile=='chain':
            for tag in images.ORDER:
                need(self.tag==tag and self.start is not None and self.failure is None,'Missing RAM start wait')
                seq=self.expected_seq;index=len(self.transport.mappings)
                self.files[tag]['start_ack_supplied']=True
                self.poll(44,seq,0,event_id=1);self.resume()
                if tag!='WA':
                    req=self.wm_request
                    need(self.tag==images.ORDER[images.ORDER.index(tag)+1] and len(self.requests)==1
                         and self.files[tag]['released'],'Did not continue to the next checked RAM file')
                    self.pending(index,1,seq%15+1,struct.pack('<III',req['target'],req['length'],req['mode']))
                    self.send_file()
                else:
                    need(self.stage=='ready-wait' and self.ready['reads']==[1] and self.files[tag]['released'],
                         'Missing native radio-ready boundary')
        win=self.fifo;witness=verify(initial,win.steps,ring_size=128)
        expected={'flow':654,'hold':116,'chain':832}[profile]
        need(len(win.steps)==expected and self.used_pages<=self.span_pages and len(win.posts)==10+expected and
             witness['retired']==win.retired and witness['retained']==len(self.live_skb)==len(self.live_dma)
             and self.epoch is None and self.submitted is None and not self.in_scatter,'Incomplete WM ownership proof')
        need((profile!='hold' and self.failure is None and self.start and win.retired==len(win.posts)) or
             (profile=='hold' and self.failure==-12 and self.start is None and not win.retired),
             'Unexpected native WM terminal')
        need(len(self.doorbells)==len(win.steps)==len(self.index_reads) and self.doorbells.count(0)==witness['wraps'],
             'Native register observation counts differ')
        self.trace=dict(initial=initial,steps=win.steps,doorbells=self.doorbells,index_reads=self.index_reads)
        return dict(profile=profile,prefix=prefix['wm_command'],retained_at_start=10,
                    files=self.files,ready=self.ready,version_writes=self.version_writes,witness=witness,
                    published_sha256=win.published_hash.hexdigest(),
                    consumed_sha256=win.consumed_hash.hexdigest(),test_peripheral_reads=win.reads,
                    per_chunk_cleanup=len(win.steps),producer_writes=len(self.doorbells),
                    native_consumer_reads=sum(map(len,self.index_reads)),rejected=self.rejected,loader_error=self.failure,
                    device_cursor_origin='modeled',
                    physical_completion=False,backing_reused=False,radio_running=False)


def run(out,profile,diagnostic):
    raw,asset=selected_asset(ROOT,g.S);previous=_dma.cohort
    def advance(w,wire,first):
        b=Stream(w,raw,asset)
        try:result=b.result(profile)
        except Exception:
            print('Stage:',b.stage,'requests:',len(b.requests),'finished:',b.regions[-1:] if b.regions else [],
                  'at:',b.host.where(b.u.reg_read(l.PC)),'caller:',b.host.where(b.u.reg_read(l.A[30])-4),flush=True)
            raise
        (out/'stream.json').write_text(json.dumps(b.trace,separators=(',',':'))+'\n')
        return result
    try:
        _dma.cohort=selected
        _dma.run(out,diagnostic,'mcu-wait',on_radio_wait=advance,mcu_factory=Transport)
    finally:_dma.cohort=previous


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out',type=Path);p.add_argument('profile',choices=('flow','hold','chain'))
    p.add_argument('--diagnostic',type=Path);a=p.parse_args()
    if a.diagnostic:need(digest(a.diagnostic)==WIRE,'Wrong diagnostic input')
    run(a.out,a.profile,a.diagnostic)
