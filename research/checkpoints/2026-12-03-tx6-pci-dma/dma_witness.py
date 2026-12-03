"""Validate native descriptor bytes, addresses and lifetimes at the DMA/MCU boundary."""
import hashlib
import struct

from bus import BAR, COHERENT, EP, LIFE, MT, P, PAGE, g, hc, need, rd
from queues import RX

ORDER=('tx0','wm','wa','download','wm-event','wa-event','main','main-wa','band2','band2-wa',
       'rro0','txfree0','rro2','txfree2','npu-rx0','npu-rx1')


def verify(w,wire,stop,parent):
    u,h=w.u,w.host; rows=w.rows
    fatal=w.starve is not None and not parent
    need(tuple(r['name'] for r in rows)==(ORDER[:-1] if fatal and w.starve[0]=='npu-rx0' else ORDER),
         'Unexpected DMA constructor order')
    need(w.rx_result==(-12 if fatal else 0) and w.refused==int(w.starve is not None) and
         (stop=='npu-rx-init-error')==fatal and h.lock==([MT+2288] if stop=='mcu-wait' else []) and
         rd(u,LIFE+2248)==len(rows),
         'Cold RX status or retained count mismatch')
    need(rd(u,LIFE+2240,8)==sum(r['n']*(r['stride']+40) for r in rows) and
         rd(u,MT+27240)==4 and rd(u,MT+26824,8)==P and rd(u,LIFE+2256,8)==EP,
         'Wrong provider bookkeeping byte count or owner')
    spans=[]; book=[]; made={x['role']:x for x in w.mem.allocs if x['role']!='mailbox'}
    for obj in w.mem.allocs:
        lo=obj['dma'];hi=lo+PAGE*obj['pages']
        need(COHERENT<=lo<hi<=COHERENT+(16<<20) and not any(lo<b and a<hi for a,b in spans),
             'Overlapping coherent pages')
        spans.append((lo,hi))
    expected_positions=[(8,0),(12,0),(4,1024),(0,rows[0]['dma']),(12,0)]
    need(w.regs[:5]==[('regmap_read' if i==4 else 'regmap_write',0x30d0a0+o,v)
                       for i,(o,v) in enumerate(expected_positions)],'TX0 NPU publication')
    sent=[]
    for serial,raw,flags,reply in wire.rows:
        if not 14<=serial<=22:continue
        words=g.words(bytes.fromhex(raw));ans=g.words(bytes.fromhex(reply))
        need(flags==7 and len(words)==20 and words[1:3]==(1,0x3253434e) and words[6]==serial-6 and
             ans==words[:2]+(0x3252434e,)+words[3:],'Unacknowledged cold bind')
        sent.append(words)
    need(len(sent)==9,'Missing mailbox/event bindings')
    # Inspect the command packet embedded after the authenticated header.
    event=rows[11];expected=[r['dma'] for r in w.mem.allocs[:8]]+[event['dma']]
    for i,(words,addr) in enumerate(zip(sent,expected)):
        need(words[12:14]==(0x102+i if i<8 else 0x110,addr),'Wrong mailbox or RX-event enrollment')

    posted={};seen_stream=set(); desc_hash=hashlib.sha256(); stream_hash=hashlib.sha256()
    for r in rows:
        q,n,stride,dma=r['q'],r['n'],r['stride'],r['dma']
        need(r['rc']==0 and made[r['name']]['dma']==dma and made[r['name']]['size']==n*stride,
             'A constructor did not retain its actual allocation')
        entry,nbytes=r['entry'],n*40
        need(not any(entry<a+l and a<entry+nbytes for a,l in book),'CPU entry arrays overlap')
        book.append((entry,nbytes))
        raw=bytes(u.mem_read(r['desc'],n*stride))
        if w.peer:
            need(raw==bytes(w.peer.h.cpu.mem_read(g.alias(dma),len(raw))),'Descriptor views differ')
            w.mem.canary(r['desc'],dma,len(raw)-4)
        desc_hash.update(raw)
        if not r['pool']:continue
        pp=w.pools[r['pool']];used=pp['used']
        omitted=r['name'] in ('rro0','rro2')
        want=0 if omitted else w.starve[1] if w.starve and r['name']==w.starve[0] else n-1
        need(used==want and rd(u,q+52)==used,'Wrong number of native RX posts: '+r['name'])
        posted[r['name']]=used
        host_entries=bytes(u.mem_read(entry,nbytes))
        for index in range(used):
            va=pp['va']+index*PAGE
            ptr,stored=struct.unpack_from('<Q8xQ',host_entries,index*40)
            addr,=struct.unpack_from('<I',raw,index*stride+(12 if stride==24 else 0))
            want=pp['dma']+index*PAGE
            need(ptr==va and stored==addr==want and want not in seen_stream,
                 'Wrong or aliased streaming RX page for '+r['name'])
            seen_stream.add(want);stream_hash.update(struct.pack('<IQ',addr,va))
        if used and w.peer:
            for j in {0,used-1}:w.mem.canary(pp['va']+j*PAGE,pp['dma']+j*PAGE,64)
        if stride==24:
            need(not any(raw[used*stride:]),'Nonempty unposted NPU descriptor')
            napi=MT+0x960+r['idx']*496
            need(w.napis[napi][2]==(not fatal or r['name']!=w.starve[0]),'Incorrect NPU polling state')
    need(all(not any(a<=p<b for a,b in spans) for p in seen_stream),'Streaming pages charged to coherent pool')
    need(w.irqs==([70] if len(rows)==15 else [70,71]) and
         w.counts['__tasklet_schedule']==(0 if fatal else 1),'Unexpected NPU IRQ or radio tasklet state')
    if w.peer:
        p=w.peer
        need(p.fw_status_masks==[255]*3 and len(p.events)==6 and
             p.h.cpu.reg_read(p.rvpc)==p.gate['w1700k_cold_ring_irq_window'] and
             g.j.words(p.h.cpu,g.j.STATE+20,8)==[1]*8 and g.j.words(p.h.cpu,g.j.STATE+52,13)==[0]*13,
             'Firmware did not remain parked without drain witnesses')
        need(p.rings()==[rows[0]['dma'],1024,0,0,rows[14]['dma'],rows[15]['dma'] if len(rows)>15 else 0],
             'Firmware ring window ownership mismatch')
    return dict(coherent_reserved_pages=w.mem.bitmap.bit_count(),entries_bytes=sum(n for a,n in book),
                provider_queue_bytes=rd(u,LIFE+2240,8),descriptor_sha256=desc_hash.hexdigest(),
                posted_pages=len(seen_stream),posted_sha256=stream_hash.hexdigest(),posted=posted,
                checked_event_dma=event['dma'],event_serial=rd(u,LIFE+2304),mailboxes=expected[:8],
                bidirectional_checks=bool(w.peer),physical_drains=False)
