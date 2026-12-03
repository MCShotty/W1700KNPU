"""Observe the first real radio command at the WM queue. Do not synthesize an MCU reply."""
import hashlib
import struct

from bus import BAR, DMA_DEV, MT, PAGE, g, l, meta, need, put, rd
from unicorn import UC_HOOK_CODE


class Mcu:
    def __init__(self, w):
        self.w,self.host,self.u=w,w.host,w.u
        self.skb=self.head=self.dma=self.size=0
        self.ops=[];self.native=[];self.resume_one_wait=False
        for name in ('mt7996_mcu_init','mt7996_mcu_init_firmware','mt76_connac_mcu_patch_sem_ctrl',
                     'mt7996_mcu_send_message','mt76_dma_tx_queue_skb_raw','mt76_mcu_get_response'):
            p=self.host.sym[name][0]
            def hit(u,pc,width,_,name=name):
                self.native.append(name)
                if name=='mt7996_mcu_init':
                    need(w.rx_result==0 and w.rows[-1]['name']=='npu-rx1','MCU ran before DMA completed')
                    # A read-only radio ROM download-ready status, not a command reply.
                    put(u,BAR+0xe00f0,1)
                if name=='mt76_mcu_get_response':
                    if self.resume_one_wait:
                        self.resume_one_wait=False
                        return
                    self.host.reached=True;self.host.retargs=[u.reg_read(l.A[0])];u.emu_stop()
            self.u.hook_add(UC_HOOK_CODE,hit,begin=p,end=p)

    def external(self,name,v):
        u,h,w=self.u,self.host,self.w
        a,b,c,d,e,f,k=v
        if name=='__alloc_skb':
            need(not self.skb and a==68,'Unexpected MCU skb allocation: '+str(a))
            self.skb=h.alloc(320)
            self.head,self.dma=w.mem.stream(1)
            put(u,self.skb+188,256);put(u,self.skb+192,self.head,8);put(u,self.skb+200,self.head,8)
            res=self.skb
        elif name=='skb_put' and a==self.skb and self.skb:
            n=rd(u,a+184);need(b==4 and n+b<=rd(u,a+188),'Invalid MCU skb tail')
            res=self.head+n;put(u,a+184,n+b);put(u,a+112,rd(u,a+112)+b)
        elif name=='skb_push' and a==self.skb and self.skb:
            va=rd(u,a+200,8);need(b==64 and va-b==self.head,'Invalid MCU skb headroom')
            res=va-b;put(u,a+200,res,8);put(u,a+112,rd(u,a+112)+b)
        elif name=='is_vmalloc_addr' and a==self.head and self.head:res=0
        elif name=='dma_map_page_attrs' and self.head:
            need((a,b,c,d,e,f)==(DMA_DEV,meta(self.head),0,68,1,0),'Wrong transmit page mapping')
            self.size=d;res=self.dma
        else:return False
        self.ops.append(name)
        u.reg_write(l.A[0],res);u.reg_write(l.PC,u.reg_read(l.A[30]));return True

    def result(self):
        u,w,h=self.u,self.w,self.host
        q=w.rows[1];need(q['name']=='wm' and self.size==68,'No mapped WM command')
        raw=bytes(u.mem_read(self.head,self.size))
        desc=bytes(u.mem_read(q['desc'],16))
        base,ctrl,high,_=struct.unpack('<4I',desc)
        need(base==self.dma and ctrl>>16&0x3fff==self.size and ctrl&(1<<30) and not high and
             rd(u,q['q']+52)==1 and (q['bar']+8,1) in h.bar_writes and
             rd(u,BAR+q['bar']+8)==1 and rd(u,BAR+q['bar']+12)==0 and
             rd(u,q['entry'],8)==self.skb and rd(u,q['entry']+16,8)==self.dma,
             'Radio WM ring did not own and publish the command')
        need(struct.unpack_from('<H',raw,32)[0]==self.size-32 and raw[36]==0x10 and
             raw[37]==0xa0 and raw[39]==1 and raw[-4:]==struct.pack('<I',1),'Wrong initial ROM semaphore request')
        need(self.native[0]=='mt7996_mcu_init' and self.native[-1]=='mt76_mcu_get_response' and
             self.native.count('mt76_dma_tx_queue_skb_raw')==1 and h.lock==[MT+2288],
             'Not the first MCU wait under the radio command mutex')
        if w.peer:
            need(bytes(w.peer.h.cpu.mem_read(g.alias(self.dma),len(raw)))==raw and
                 bytes(w.peer.h.cpu.mem_read(g.alias(q['dma']),16))==desc,'Device-visible command mismatch')
        return dict(native=self.native,command='PATCH_SEM_CONTROL',op='GET',command_id=raw[36],sequence=raw[39],
                    qid=q['hw'],bytes=self.size,packet_sha256=hashlib.sha256(raw).hexdigest(),
                    descriptor_sha256=hashlib.sha256(desc).hexdigest(),dma=self.dma,
                    producer_index=1,consumer_index=0,modeled_rom_download_ready=True,
                    actual_mcu_reply=False,physical_irq=False,kernel=self.ops)
