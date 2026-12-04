"""Stop a native TX burst between its real enqueue and first doorbell on isolated COW owners."""
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import sys
import traceback

from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from bus import BAR
import r6_cohort as six
from irq_window import IRQ,LOCK,MASK,MT,MUTEX,SOC,STATUS,joins,l,need,put,rd,reply

c=six.c
BODY='c345c6a69f1dde01fe9c4e20ebae7d432e41e231c0f206369689e3328c563376'
TAIL='17d07b23c17c040f234019b12f473775952b83333976baa1cf3cf08f78bae7d1'
CALLER='2632e60016a7b6d808b9253853c6b6dd468b4a967724d0ae366bcf0afb1d699e'


def snapshot(s,kernel,tree,row,skb,dma,raw,sz,f,producer):
    u=s.u;q=row['q'];desc=bytes(u.mem_read(row['desc'],208));off=16+f['txd'];wed=rd(u,q+f['qwed'])
    txwi=s.call('split-token-lookup',kernel['idr_find'],(tree,8192))
    need(txwi and rd(u,txwi+f['skb'],8)==skb and rd(u,txwi+f['addr'])==dma and rd(u,txwi+f['len'],2)==len(raw)
         and rd(u,txwi+f['phy_idx'],1)==1 and rd(u,MT+f['count'],2)==1 and
         [rd(u,q+f['qhead'],2),rd(u,q+f['qtail'],2),rd(u,q+52)]==[1,0,1] and
         desc==bytes(s.rv.mem_read(c.g.alias(row['dma']),208)) and int.from_bytes(desc[:4],'little')==len(raw)<<18|sz<<1|1 and
         int.from_bytes(desc[4:8],'little')==dma and int.from_bytes(desc[off+f['fw_token']:off+f['fw_token']+2],'little')==8192 and
         desc[off+f['fw_nbuf']]==1 and int.from_bytes(desc[off+f['fw_buf']:off+f['fw_buf']+4],'little')==dma and
         bytes(s.rv.mem_read(c.g.alias(dma),len(raw)))==raw and [s.mem.get32(SOC+wed+i) for i in (8,12)]==[producer,0],
         'Wrong TX1 IDR owner, descriptor, payload, or producer')
    return dict(token=8192,txwi=txwi,skb=skb,dma=dma,descriptor=sha256(desc).hexdigest(),payload=sha256(raw).hexdigest(),
                queued=1,head=1,tail=0)


def sample(s,kernel,tree,row,phy,skb,dma,raw,sz,f,stopped):
    h,w,u,m=s.h,s.w,s.u,s.mem;q=row['q'];wed=rd(u,q+f['qwed']);sym=lambda n:h.sym[n][0]
    entry=sym('mt76_txq_send_burst');cut=entry+0x214;cfg=(0xd4208,0xd8208)
    need(h.sym['mt76_txq_send_burst'][1]==712 and sha256(u.mem_read(entry,712)).hexdigest()==BODY and
         sha256(u.mem_read(cut,68)).hexdigest()==TAIL and rd(u,entry+0x128)==0x089ffc1f and
         rd(u,sym('mt7996_tx_prepare_skb')+0x80)==0xd2884206,'Unexpected native burst, unlock or global WCID fallback')
    hw=rd(u,phy,8);wcid=MT+16912;txq=h.alloc(256);put(u,txq+17,2,1);sp=h.alloc(65536)+0xf000
    need(rd(u,phy+8,8)==MT and rd(u,phy+s.f['qtx']+8*f['be'],8)==q and f['be']==2 and
         rd(u,rd(u,MT+16104,8)+72,8)==sym('mt76_dma_kick_queue') and not rd(u,q+8) and not rd(u,LOCK) and not h.lock and
         not rd(u,wcid+136,8)&2 and not rd(u,q+52) and not m.get32(SOC+wed+8) and not m.get32(SOC+wed+12) and
         abs(sp-s.sp)>=65536 and len(raw)==96,'Non-pristine scheduler owner')
    state=lambda:(s.wire.pos,s.rv.reg_read(s.wire.peer.rvpc),bytes(s.rv.mem_read(c.g.j.STATE,104)),c.journal(h)[0])
    start=state();need(start[0]==339 and start[1]==s.wire.peer.gate['w1700k_cold_ring_irq_window'] and
                        c.g.words(start[2])==tuple([1,0,0,0,0]+[1]*8+[0]*13),'Non-parked firmware')
    dq=[];rates=[];actions=[];ret=[];writes=[];bars=[];sync=[];trace=[];phase='send';old=w.external
    def service(n,v):
        a,b,k,d=v[:4]
        if n=='ieee80211_tx_dequeue':
            need(phase=='send' and (a,b)==(hw,txq) and len(dq)<2,'Unexpected scheduler dequeue')
            dq.append(skb if not dq else 0);return reply(u,dq[-1])
        if n=='ieee80211_get_tx_rates':
            need(phase=='send' and list(v[:5])==[0,0,skb,skb+48,1] and not rates,'Unexpected mac80211 rate request')
            rates.append(1);return reply(u)
        if n=='regmap_write' and b==wed+8:
            writes.append([b,k]);need(not stopped and phase=='resume' and a==l.REGMAP and k==1 and rd(u,q+8) and rd(u,LOCK)
                 and len(writes)==1,'Unexpected producer write attempt')
            return old(n,v)
        if n=='regmap_update_bits_base' and b in MASK:
            need(stopped and phase=='stop' and h.lock==[MUTEX] and a==l.REGMAP and k==1<<(16+MASK.index(b))
                 and d==0 and not any(v[4:]),'Wrong RX mask')
            m.put32(SOC+b,m.get32(SOC+b)&~k);return reply(u)
        if n=='regmap_read' and b in (*MASK,STATUS) and phase=='stop':
            need(a==l.REGMAP and h.lock==[MUTEX],'Wrong IRQ readback');put(u,k,m.get32(SOC+b));return reply(u)
        if n in ('disable_irq_nosync','synchronize_irq','synchronize_rcu'):
            need(phase=='stop' and h.lock==[MUTEX] and (n=='synchronize_rcu' or a in (70,71)),'Unowned stop service')
            sync.append([n,None if n=='synchronize_rcu' else a]);return reply(u)
        if n.startswith(('regmap_write','regmap_update','dma_unmap','__dma_unmap')) or n in ('enable_irq','idr_remove','napi_consume_skb'):
            raise ValueError('Unexpected provider write, retirement or rearm: '+n)
        return old(n,v)
    def hit(name):
        args=[u.reg_read(r) for r in l.A[:6]]
        if name=='mt76_dma_tx_queue_skb':
            need(phase=='send' and args==[phy,q,2,skb,wcid,0] and rd(u,q+8),'Wrong enqueue')
        elif name in ('mt76_dma_kick_queue','mt76_npu_tx_kick'):
            need(phase=='resume' and args[:2]==[MT,q] and rd(u,q+8),'Kick before tail or on wrong owner')
        actions.append(name)
    hs=[s.hook(n,lambda n=n:hit(n)) for n in ('mt76_dma_tx_queue_skb','mt76_dma_kick_queue','mt76_npu_tx_kick')]
    hs+=joins(s,trace)
    hs.append(u.hook_add(UC_HOOK_CODE,lambda *_:ret.append(c.hc.s32(u.reg_read(l.A[0]))),begin=entry+0x120,end=entry+0x120))
    for b in (BAR,0x21000000):
        hs.append(u.hook_add(UC_HOOK_MEM_WRITE,lambda vm,op,a,n,v,_:bars.append([phase,a,n,v]),begin=b,end=b+0xfffff))
    before=[rd(u,BAR+r) for r in cfg];original=u.context_save();old_stage=s.stage,h.stage_name;w.external=service
    try:
        s.stage='data-enqueue';h.stage_name='hardware-start-test'
        for r,v in zip(l.A,(phy,q,txq+24,wcid)):u.reg_write(r,v)
        u.reg_write(l.SP,sp);u.reg_write(l.A[30],l.END);u.emu_start(entry,cut,count=2000000)
        need(u.reg_read(l.PC)==cut and u.reg_read(l.SP)==sp-112 and not h.lock and not rd(u,q+8) and
             dq==[skb,0] and actions==['mt76_dma_tx_queue_skb'] and ret==[0] and not writes and not bars and
             rd(u,IRQ+28,1)==1,'Did not reach successful first enqueue before first kick')
        paused=u.context_save();frame=bytes(u.mem_read(sp-112,112))
        owned=snapshot(s,kernel,tree,row,skb,dma,raw,sz,f,0);rc=None;admission=None
        if stopped:
            phase='stop';p=six.AREA/'r6-caller/caller.elf'
            need(sha256(p.read_bytes()).hexdigest()==CALLER and h.reset_services==dict(mutex_lock=318772576,mutex_unlock=318772592),
                 'Changed locked reset wrapper')
            helper=runpy.run_path(str(six.HW/'packet_lane.py'))['load'](u,p,0x17600000)['w1700k_locked_reset']
            rc=s.call('first-kick-reset',helper,(MT,sym('mt7996_dma_reset'),MUTEX,318772576,318772592,1))
            admission=s.call('first-kick-admit',sym('mt76_npu_io_admit'),(MT,))
            need(rc==-95 and admission==-108 and not rd(u,IRQ+28,1) and not rd(u,q+8) and not rd(u,LOCK) and
                 sync==[['disable_irq_nosync',70],['disable_irq_nosync',71],['synchronize_irq',70],['synchronize_irq',71],['synchronize_rcu',None]]
                 and [e[:2] for e in trace]==[[evt,line] for line in (70,71,None) for evt in ('call','return')]
                 and bars==[['stop',BAR+r,4,v&~5] for r,v in zip(cfg,before)] and not writes,'Stop did not close without publishing')
        need(snapshot(s,kernel,tree,row,skb,dma,raw,sz,f,0)==owned and bytes(u.mem_read(sp-112,112))==frame and state()==start,
             'Stop changed suspended frame or real owner')
        phase='resume';s.stage='data-enqueue';h.stage_name='hardware-start-test';u.context_restore(paused)
        u.emu_start(cut,l.END,count=2000000)
        need(u.reg_read(l.PC)==l.END and u.reg_read(l.SP)==sp and u.reg_read(l.A[0])==1 and not rd(u,q+8) and
             not rd(u,LOCK) and not h.lock and actions==['mt76_dma_tx_queue_skb','mt76_dma_kick_queue','mt76_npu_tx_kick'] and
             writes==([] if stopped else [[wed+8,1]]) and not any(b[0]!='stop' for b in bars) and
             snapshot(s,kernel,tree,row,skb,dma,raw,sz,f,int(not stopped))==owned and state()==start and not h.cmds,
             'Unqualified scheduler return or late doorbell')
        return dict(stopped=stopped,body=BODY,cut=0x214,tail=TAIL,frames=1,stack=sha256(frame).hexdigest(),owner=owned,
                    before_producer=0,producer=int(not stopped),consumer=0,provider_writes=writes,bar_writes=bars,
                    calls=actions,queue_returns=ret,dequeues=len(dq),rate_requests=len(rates),stop=rc,admission=admission,
                    joins=trace,wire=339,retired=False,physical=False)
    finally:
        for hook in hs:u.hook_del(hook)
        w.external=old;s.stage,h.stage_name=old_stage;u.context_restore(original)


def before_enqueue(s,kernel,tree,row,phy,skb,dma,raw,sz,f):
    need(len(list(Path('/proc/self/task').iterdir()))==1,'Burst fixture must fork a stopped single thread')
    q=row['q'];wed=rd(s.u,q+f['qwed'])
    def pristine():
        return (bytes(s.u.mem_read(q,128)),bytes(s.u.mem_read(row['desc'],208)),rd(s.u,MT+f['count'],2),
                s.mem.get32(SOC+wed+8),s.mem.get32(SOC+wed+12),rd(s.u,IRQ+28,1),s.wire.pos,c.journal(s.h)[0])
    start=pristine();results={}
    for stopped,key in ((False,'active'),(True,'stopped')):
        out=s.out/('burst-'+key);out.mkdir();sys.stdout.flush();pid=os.fork()
        if not pid:
            s.out=out
            try:
                doc=sample(s,kernel,tree,row,phy,skb,dma,raw,sz,f,stopped)
                (out/'result.json').write_text(json.dumps(doc,sort_keys=True)+'\n');os._exit(0)
            except BaseException:traceback.print_exc();sys.stderr.flush();os._exit(1)
        _,status=os.waitpid(pid,0)
        need(os.waitstatus_to_exitcode(status)==0 and pristine()==start and
             not s.call('pristine-idr',kernel['idr_find'],(tree,8192)),'Burst child failed or changed parent: '+key)
        results[key]=json.loads((out/'result.json').read_bytes())
    need(results['active']['owner']==results['stopped']['owner'] and results['active']['stack']==results['stopped']['stack'],
         'Controls did not start from the same packet and suspended scheduler frame')
    (s.out/'burst.json').write_text(json.dumps(results,sort_keys=True,indent=2)+'\n')
