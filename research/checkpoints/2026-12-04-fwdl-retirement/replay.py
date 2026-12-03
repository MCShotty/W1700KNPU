"""Continue the checked PCI owner: modeled FWDL consumption, native cleanup, pinned WM lookup."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
OLD=HERE.parent/'2026-12-03-tx6p1-radio-response'
sys.path.insert(0,str(OLD))
from receive import BAR,DMA_DEV,EP,MT,MUTEX,Transport,_dma,g,hc,l,mode_for,need,put,rd
from rom_scatter_transfer import PatchTransfer
from rom_asset import digest,selected_asset
from wm_input import FILE,WM,MT76
from retire_witness import verify
from unicorn import UC_HOOK_CODE

AREA=ROOT/'.local/maintenance-disk-20261204/fwdl-retirement'
CORE='bf4234e280df22b7a7db0bd1e649dc4e19a0106aa76b431728051c464a963d89'
LOCK='644bab4d1a756a99484ce1842a1834a3f3379b8bf78e6814400061e758c3c1ee'
WIRE='04a72fe99c0e52b68c6666f8403d04b906eaa791cdef3b2ca01e75d51e885fa9'
HASH=lambda b:sha256(b).hexdigest()


def selected(parent,module):
    f=AREA/'core-a/mt76.ko';lock=ROOT/'firmware/source-lock.json'
    built=json.loads((AREA/'core-a/result.json').read_bytes())
    need(not parent and digest(f)==CORE==built['corrected']==built['repeat']
         and digest(lock)==built['lock']==LOCK,'Unqualified driver or source lock')
    return ((f,CORE,*_dma.MODULES[0][2:]),*_dma.MODULES[1:]),LOCK,json.loads(lock.read_bytes())


class Retirement(PatchTransfer):
    def __init__(self,w,raw,asset):
        self.wm=None;self.wm_request=None;self.epoch=None;self.native=[];self.wm_check=None;self.bh_restores=0
        super().__init__(w,raw,asset)
        for name in ('mt76_dma_tx_cleanup','mt76_queue_tx_complete','mt76_connac_tx_complete_skb'):
            addr=self.host.sym[name][0]
            def entered(vm,pc,width,_,name=name):
                if self.epoch is not None:self.native.append(name)
            self.u.hook_add(UC_HOOK_CODE,entered,begin=addr,end=addr)
        addr=self.host.sym['mt76_connac2_fw_check'][0]
        def checked(vm,pc,width,_):
            need(self.wm and self.args(2)==[self.wm_record,0],'Native RAM file check has the wrong input')
            self.on_return('wm-file-check',lambda:setattr(self,'wm_check',hc.s32(vm.reg_read(l.A[0]))))
        self.u.hook_add(UC_HOOK_CODE,checked,begin=addr,end=addr)

    def hook(self,name):
        if name!='mt76_connac_mcu_init_download':return super().hook(name)
        addr=self.host.sym[name][0]
        def request(vm,pc,width,_):
            self.entered.append(name)
            a,target,length,mode=self.args(4)
            if self.wm is None:
                reg=self.asset['layout']['regions'][0]
                need(a==MT and (target,length,mode)==(reg['target'],reg['length'],mode_for(reg['key_info']))
                     and self.fwcheck==0,'Unexpected ROM region')
                self.download=dict(target=target,length=length,mode=mode)
            else:
                n=self.wm[-34];table=len(self.wm)-36-n*40
                first=struct.unpack_from('<II',self.wm,table+16)
                need(a==MT and (target,length)==first and n==9 and self.wm_check==0 and
                     self.wm_request is None and mode & (1<<31),'Unexpected first WM region')
                self.wm_request=dict(target=target,length=length,mode=mode)
        self.u.hook_add(UC_HOOK_CODE,request,begin=addr,end=addr)

    def service(self,name,v):
        a,b,c,d,e,f,k=v
        if name=='__local_bh_enable_ip' and rd(self.u,hc.TASK+16)==1024:
            q=self.fwdl['q']
            need(b==512 and rd(self.u,q+8)==0 and rd(self.u,q+12)==1 and rd(self.u,hc.P+24)==0,
                 'Nested enable did not follow release of the FWDL queue lock')
            put(self.u,hc.TASK+16,512);self.bh_restores+=1;return 0
        if self.epoch is not None:
            epoch=self.epoch
            if name=='dma_unmap_page_attrs':
                need(a==DMA_DEV and (d,e)==(1,0) and len(epoch['unmaps'])==len(epoch['frees']),
                     'Unmap has the wrong DMA owner, direction or ordering')
                need(self.live_dma.get(b)==c,'Unmapped an unknown or previously released streaming lease')
                del self.live_dma[b]
                epoch['unmaps'].append([b,c]);return 0
            if name=='dev_kfree_skb_any_reason':
                need(len(epoch['frees'])+1==len(epoch['unmaps']) and a in self.live_skb and
                     list(self.txdma[a][1:])==epoch['unmaps'][-1],'Free does not own the just-unmapped buffer')
                size,span=self.host.buffers.pop(a)
                need(size==256 and span==4096,'Wrong raw skb allocation')
                self.u.mem_unmap(a,span);self.live_skb.remove(a)
                epoch['frees'].append(a);return 0
            if name=='__wake_up' and a==MT+16736:
                need((b,c,d)==(3,1,0) and not rd(self.u,self.fwdl['q']+52),'Premature TX wait wake')
                self.empty_wakes+=1;return 0
        if name=='request_firmware' and self.stage=='serve-wm':
            need(c==EP and l.STACK<=a<hc.SPTOP and bytes(self.u.mem_read(b,len(FILE)+1))==FILE.encode()+b'\0'
                 and self.wm is None and self.file_released,'Not the original WM file request')
            self.wm=(MT76/'firmware/mt7996/mt7996_wm.bin').read_bytes()
            need(HASH(self.wm)==WM,'Wrong WM firmware input')
            data=self.host.alloc(len(self.wm));self.u.mem_write(data,self.wm)
            self.wm_record=self.host.alloc(32)
            put(self.u,self.wm_record,len(self.wm),8);put(self.u,self.wm_record+8,data,8)
            put(self.u,a,self.wm_record,8);self.stage='wm-file-served';return 0
        return super().service(name,v)

    def observe(self,limit,posted):
        u=self.u;r=self.fwdl;q=r['q'];n=r['n']
        consume=rd(u,BAR+r['bar']+12);tail=rd(u,q+44,2);queued=rd(u,q+52)
        need(consume==tail<=limit<=len(posted) and rd(u,q+42,2)==len(posted)
             and rd(u,BAR+r['bar']+8)==len(posted),'Wrong initial FWDL cursor')
        initial=[bytes(u.mem_read(r['entry']+40*i,40)) for i in range(len(posted))]
        # A test peripheral consumes only the exact bytes of the pinned ROM region.
        # It publishes its own cursor, never the software tail, queued count or free.
        for i in range(consume,limit):
            row=posted[i];addr=r['dma']+16*i
            if self.w.peer:
                read=lambda a,s:bytes(self.w.peer.h.cpu.mem_read(g.alias(a),s))
                desc=read(addr,16);data=read(row['dma'],row['length'])
            else:
                desc=bytes(u.mem_read(r['desc']+16*i,16))
                data=bytes(u.mem_read(self.txdma[row['skb']][0],row['length']))
            dma,ctrl,high,_=struct.unpack('<4I',desc)
            need(dma==row['dma'] and ctrl==((1<<30)|(row['length']<<16)) and not high
                 and HASH(data)==row['sha256'],'Device observation differs from published ROM bytes')
        if limit!=consume:put(u,BAR+r['bar']+12,limit)
        ops=rd(u,MT+16104,8);callback=rd(u,ops+48,8)
        need(callback==self.host.sym['mt76_dma_tx_cleanup'][0] and rd(u,MT+13392+16,8)==q,
             'Not the installed queue callback or FWDL owner')
        self.epoch=dict(consumer=limit,tail_before=tail,queued_before=queued,unmaps=[],frees=[])
        self.empty_wakes=0;self.native.clear()
        need(self.host.lock==[] and rd(u,q+8)==rd(u,q+12)==rd(u,hc.TASK+16)==0,
             'File lookup was not outside the command and queue locking scopes')
        ctx=u.context_save()
        try:
            u.reg_write(l.SP,self.irq_stack);u.reg_write(l.A[30],l.END)
            for reg,value in zip(l.A,(MT,q,0)):u.reg_write(reg,value)
            u.emu_start(callback,l.END,count=400000)
            need(u.reg_read(l.PC)==l.END and u.reg_read(l.SP)==self.irq_stack and self.host.lock==[]
                 and rd(u,q+8)==rd(u,q+12)==rd(u,hc.TASK+16)==0,'Normal cleanup did not return unlocked')
        finally:u.context_restore(ctx)
        epoch=self.epoch;self.epoch=None
        cleared=[];pending=[]
        for i,row in enumerate(posted):
            current=bytes(u.mem_read(r['entry']+40*i,40))
            if tail<=i<limit:
                need(any(initial[i]) and current==bytes(40),'Completed entry was not cleared')
                cleared.append(i)
            else:
                need(current==initial[i],'Unconsumed or previously cleared entry changed')
                if i>=limit:pending.append(struct.unpack_from('<Q',current)[0])
        epoch.update(tail_after=rd(u,q+44,2),queued_after=rd(u,q+52),cleared=cleared,pending=pending)
        need(self.live_skb==set(pending) and self.live_dma=={self.txdma[s][1]:self.txdma[s][2] for s in pending},
             'Live host objects do not match the native pending entries')
        expected=['mt76_dma_tx_cleanup']+['mt76_queue_tx_complete','mt76_connac_tx_complete_skb']*(limit-tail)
        need(self.native==expected and self.empty_wakes==int(not pending),'Wrong native completion path or wake')
        return epoch

    def result(self,profile):
        first=super().result('patch-release')
        reg=self.asset['layout']['regions'][0];posted=[]
        for i,(obs,chunk) in enumerate(zip(self.samples,first['transfer']['region']['chunks'],strict=True)):
            start=reg['offset']+4096*i;length=chunk['length']
            need(HASH(self.raw[start:start+length])==chunk['sha256'] and obs['slot']==i,'Wrong source chunk')
            posted.append(dict(slot=i,skb=obs['skb'],dma=obs['dma'],length=length,sha256=chunk['sha256']))
        self.live_dma={row['dma']:row['length'] for row in posted}
        self.live_skb={row['skb'] for row in posted}
        limits=(0,4,4,10) if profile=='split' else (0,0)
        epochs=[self.observe(limit,posted) for limit in limits]
        checked=verify(posted,epochs,ring_size=self.fwdl['n'])
        need(checked['retained']==(0 if profile=='split' else 10),'Wrong retained buffer count')
        self.stage='serve-wm';u=self.u;pc=u.reg_read(l.PC)
        u.emu_start(pc,l.END,count=4000000)
        need(self.wm_request and u.reg_read(l.PC)==self.host.sym['mt76_mcu_get_response'][0]
             and self.host.lock==[MUTEX],'Did not reach first WM region response wait')
        req=self.wm_request
        self.pending(4,1,15,struct.pack('<III',req['target'],req['length'],req['mode']))
        need(rd(u,self.fwdl['q']+52)==checked['retained'] and len(self.samples)==10,'Unobserved WM data publication')
        return dict(profile=profile,patch_boundary=first['transfer']['boundary'],posted=posted,epochs=epochs,
                    release=checked,device_cursor_origin='modeled',cleanup_scheduled=True,nested_bh_returns=self.bh_restores,
                    source_file=FILE,file_hash=WM,file_check=self.wm_check,first_region=req,
                    wm_command=self.control[-1],wm_payload_published=False,hardware=False,
                    live_kernel_skbs=len(self.live_skb),live_streaming_leases=len(self.live_dma),
                    streaming_backing_reused=False,physical_quiescence=False)


def run(out,profile,diagnostic):
    raw,asset=selected_asset(ROOT,g.S)
    previous=_dma.cohort
    try:
        _dma.cohort=selected
        _dma.run(out,diagnostic,'mcu-wait',on_radio_wait=lambda w,wire,first:Retirement(w,raw,asset).result(profile),
                 mcu_factory=Transport)
    finally:_dma.cohort=previous


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out',type=Path);p.add_argument('profile',choices=('split','stationary'))
    p.add_argument('--diagnostic',type=Path);a=p.parse_args()
    if a.diagnostic:need(digest(a.diagnostic)==WIRE,'Wrong diagnostic transcript')
    run(a.out,a.profile,a.diagnostic)
