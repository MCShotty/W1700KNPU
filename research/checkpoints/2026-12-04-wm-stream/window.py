"""Observe the selected FWDL FIFO. Only the test peripheral's consumer is written here."""
from hashlib import sha256
import struct

from receive import BAR,MT,g,hc,l,need,put,rd


class Window:
    def __init__(self,bridge,initial,rom_offset,profile):
        self.b=bridge;self.u=bridge.u;self.r=bridge.fwdl;self.q=self.r['q']
        self.n=self.r['n'];need((self.n,self.r['hw'])==(128,16),'Wrong download ring')
        self.profile=profile;self.initial=len(initial);self.posts=list(initial);self.steps=[]
        self.origins=[];self.retired=0;self.before=None;self.reads=0
        self.published_hash=sha256();self.consumed_hash=sha256()
        off=rom_offset
        for p in initial:
            self.origins.append(('rom',off));off+=p['length']

    def inspect_slot(self,slot):
        b,u,q=self.b,self.u,self.q
        need(slot==len(self.posts)%self.n and rd(u,q+44,2)==self.retired%self.n
             and rd(u,q+52)==len(self.posts)-self.retired and
             bytes(u.mem_read(self.r['entry']+40*slot,40))==bytes(40),'Producer slot is still owned')
        need(b.epoch is None and self.before is None,'Overlapping publication and cleanup')

    def device_data(self,row):
        b=self.b;r=self.r;slot=row['slot'];size=row['length'];skb=row['skb']
        if b.w.peer:
            rv=b.w.peer.h.cpu
            desc=bytes(rv.mem_read(g.alias(r['dma'])+slot*16,16))
            data=bytes(rv.mem_read(g.alias(row['dma']),size))
        else:
            desc=bytes(self.u.mem_read(r['desc']+slot*16,16))
            data=bytes(self.u.mem_read(b.txdma[skb][0],size))
        return desc,data

    def publish(self,skb,slot,region,i):
        b,u,r=self.b,self.u,self.r
        cpu,dma,size=b.txdma[skb];declared,pin=region['chunks'][i]
        off=region['offset']+i*4096
        data=bytes(u.mem_read(cpu,size));desc=bytes(u.mem_read(r['desc']+16*slot,16))
        addr,flags,high,info=struct.unpack('<4I',desc)
        entry=r['entry']+40*slot;head=(slot+1)%self.n
        need(size==declared and data==b.wm[off:off+size] and sha256(data).hexdigest()==pin
             and (addr,flags,high)==(dma,(1<<30)|(size<<16),0),'Published WM data or descriptor differs')
        need(rd(u,entry,8)==skb and rd(u,entry+16,8)==dma and rd(u,entry+32,2)==size
             and rd(u,self.q+42,2)==rd(u,BAR+r['bar']+8)==head and
             rd(u,self.q+52)==len(self.posts)-self.retired+1 and rd(u,BAR+r['bar']+12)==self.retired%self.n,
             'Native entry, doorbell and pending count disagree')
        need(len(b.doorbells)==len(self.posts)-self.initial+1 and b.doorbells[-1]==head,
             'No matching native producer-register write')
        row=dict(slot=slot,skb=skb,dma=dma,length=size,sha256=pin)
        need(self.device_data(row)==(desc,data) and skb not in b.live_skb and dma not in b.live_dma,
             'Publication does not own distinct backing')
        self.posts.append(row);self.origins.append((b.tag,off));b.live_skb.add(skb);b.live_dma[dma]=size
        self.published_hash.update(data);b.region_hash.update(data);b.file_hash.update(data)
        return row

    def enter_cleanup(self):
        b,u,r,q=self.b,self.u,self.r,self.q
        a,owner,flush=b.args(3);start,span=b.host.sym['__mt76_mcu_send_firmware'];lr=u.reg_read(l.A[30])
        need((a,owner,flush)==(MT,q,0) and start<=lr-4<start+span,'Not normal cleanup from the per-chunk sender')
        need(b.epoch is None and self.before is None and len(self.steps)+1==len(self.posts)-self.initial,
             'Unexpected cleanup cadence')
        live=self.posts[self.retired:];queued=len(live);tail=self.retired%self.n
        need(rd(u,q+52)==queued and rd(u,q+44,2)==rd(u,BAR+r['bar']+12)==tail and
             rd(u,q+42,2)==len(self.posts)%self.n,'Inconsistent queue on cleanup entry')
        self.before=[(p,bytes(u.mem_read(r['entry']+40*p['slot'],40))) for p in live]
        count=0
        if self.profile!='hold':
            if len(self.posts)-self.initial==b.file_first+b.total_chunks:count=queued
            elif queued>=9:count=5
        for j,p in enumerate(live[:count],self.retired):
            desc,data=self.device_data(p);addr,flags,high,_=struct.unpack('<4I',desc)
            src,off=self.origins[j];raw=b.raw if src=='rom' else b.images[src]
            need((addr,flags,high)==(p['dma'],(1<<30)|(p['length']<<16),0) and
                 data==raw[off:off+p['length']] and sha256(data).hexdigest()==p['sha256'],
                 'Test peripheral did not read the submitted bytes')
            self.consumed_hash.update(data)
        self.reads+=count;consumer=(self.retired+count)%self.n
        if count:put(u,BAR+r['bar']+12,consumer)
        b.epoch=dict(unmaps=[],frees=[]);b.empty_wakes=0;b.native.clear();b.index_reads.append([])
        b.on_return('wm-per-chunk-cleanup',self.exit_cleanup)

    def exit_cleanup(self):
        if self.before is None:return
        b,u,r,q=self.b,self.u,self.r,self.q;epoch=b.epoch
        tail=rd(u,q+44,2);consumer=rd(u,BAR+r['bar']+12);queued=rd(u,q+52);cleared=[]
        for p,previous in self.before:
            now=bytes(u.mem_read(r['entry']+40*p['slot'],40))
            need(struct.unpack_from('<Q',previous)[0]==p['skb'],'Entry did not own its original skb')
            if now==bytes(40):cleared.append(p['slot'])
            else:need(now==previous,'Pending entry changed during cleanup')
        retired=len(cleared);prefix=self.posts[self.retired:self.retired+retired]
        need(cleared==[p['slot'] for p in prefix] and epoch['unmaps']==[[p['dma'],p['length']] for p in prefix]
             and epoch['frees']==[p['skb'] for p in prefix],'Cleanup did not retire the observed FIFO prefix')
        self.retired+=retired;pending=self.posts[self.retired:]
        need(tail==consumer==self.retired%self.n and self.retired==self.reads and len(pending)==queued
             and b.live_skb=={p['skb'] for p in pending} and b.live_dma=={p['dma']:p['length'] for p in pending}
             and b.empty_wakes==int(queued==0) and rd(u,q+8)==rd(u,q+12)==rd(u,hc.TASK+16)==0,
             'Outstanding host leases or lock state differs after cleanup')
        calls=[s for s in b.native if s!='mt76_dma_tx_cleanup']
        need(calls==['mt76_queue_tx_complete','mt76_connac_tx_complete_skb']*retired,'Wrong native callback order')
        need(b.index_reads[-1]==[consumer]*(2 if retired else 1),'Missing native consumer sample or resample')
        self.steps.append(dict(post=self.posts[-1],consumer=consumer,tail=tail,queued=queued,cleared=cleared,**epoch))
        b.epoch=None;self.before=None
