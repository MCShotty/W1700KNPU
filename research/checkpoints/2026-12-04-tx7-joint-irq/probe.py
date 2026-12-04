"""Joint TX7 receipt: a real pending TX1, IRQ joins, and a stopped publisher."""
from hashlib import sha256
import json
from pathlib import Path
import runpy

from unicorn import UC_HOOK_MEM_WRITE
from bus import BAR
import r6_cohort as six
from irq_window import IRQ,LOCK,MT,MUTEX,SOC,Window,joins,l,need,rd,reply

r6=runpy.run_path(str(Path(six.__file__).with_name('probe.py')))
lane=r6['lane'];c=six.c


def save(path,obj):path.write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')


def retained(s,kernel,tree,txwi,row,packet):
    u=s.u;q=row['q'];f=json.loads((s.out/'packet-layout.json').read_bytes())['fields']
    record=bytes(u.mem_read(row['desc'],208));raw=bytes(s.rv.mem_read(c.g.alias(rd(u,row['desc']+4)),packet['bytes']))
    need(record==bytes(s.rv.mem_read(c.g.alias(row['dma']),208)) and sha256(record).hexdigest()==packet['descriptor_sha256']
         and sha256(raw).hexdigest()==packet['packet_sha256'] and s.call('still-owned',kernel['idr_find'],(tree,8192))==txwi
         and rd(u,MT+f['count'],2)==1 and rd(u,txwi+f['addr'])==rd(u,row['desc']+4) and
         [rd(u,q+f['qhead'],2),rd(u,q+f['qtail'],2),rd(u,q+52)]==[1,0,1] and
         [s.mem.get32(SOC+packet['provider_index_register']+i) for i in (8,12)]==[1,0],'Lost outstanding TX1 ownership')
    return [sha256(record).hexdigest(),sha256(raw).hexdigest(),c.journal(s.h)[0],bytes(s.rv.mem_read(c.g.j.STATE,104)).hex()]


def late(s,row,window):
    u,h,w=s.u,s.h,s.w;q=row['q'];kick=h.sym['mt76_dma_kick_queue'][0];events=[];reg=[];bar=[];poll=[]
    base=h.sym['mt76_txq_send_burst'][0]+0x214;body=bytes(u.mem_read(base,68));pin=sha256(body).hexdigest()
    need(pin=='17d07b23c17c040f234019b12f473775952b83333976baa1cf3cf08f78bae7d1' and
         rd(u,rd(u,MT+16104,8)+72,8)==kick and not rd(u,q+8),'Unexpected late scheduler code or live-in')
    old=w.external
    def service(name,v):
        if name.startswith('regmap_'):
            reg.append([name,v[1]]);raise ValueError('Stopped dispatch attempted provider access: '+str(reg[-1]))
        if name=='napi_complete_done' and window and window.i:
            napi=window.napi;state=rd(u,napi+16,8)
            need(window.queued and v[0]==napi and not v[1] and state&1,'Wrong queued NAPI completion')
            c.put(u,napi+16,state&~1,8);window.queued=False;poll.append('modeled-completion');return reply(u,1)
        return old(name,v)
    def kicked(name):
        need([u.reg_read(i) for i in l.A[:2]]==[MT,q] and rd(u,q+8) and not rd(u,IRQ+28,1),'Late kick lacks TX1 lock or stopped controller')
        events.append(name)
    hs=[s.hook(n,lambda n=n:kicked(n)) for n in ('mt76_dma_kick_queue','mt76_npu_tx_kick')]
    for b in (BAR,0x21000000):
        hs.append(u.hook_add(UC_HOOK_MEM_WRITE,lambda vm,op,a,n,v,_:bar.append([a,n,v]),begin=b,end=b+0xfffff))
    for n in ('mt76_npu_io_admit','mt7996_rx_poll_complete','mt76_npu_rearm_irq','mt76_npu_fill_rx_queue'):
        if n in h.sym:hs.append(s.hook(n,lambda n=n:poll.append(n)))
    ctx=u.context_save();sp=h.alloc(65536)+0xf000;w.external=service
    try:
        u.reg_write(l.SP,sp);u.reg_write(l.A[20],q);u.reg_write(l.A[25],MT);u.emu_start(base,base+68,count=100000)
        need(u.reg_read(l.PC)==base+68 and u.reg_read(l.SP)==sp and not rd(u,q+8) and not rd(u,LOCK)
             and events==['mt76_dma_kick_queue','mt76_npu_tx_kick'],'Did not finish native split scheduler tail')
        u.context_restore(ctx)
        if window and window.i:
            napi=window.napi;netdev=rd(u,napi+48,8);need(netdev in w.netdevs and rd(u,netdev+2496,8)==MT,'Unowned NAPI netdev')
            need(window.queued and s.call('queued-poll-after-stop',h.sym['mt76_npu_rx_poll'][0],(napi,1))==0 and not window.queued
                 and 'modeled-completion' in poll and 'mt7996_rx_poll_complete' in poll and 'mt76_npu_rearm_irq' in poll and
                 'mt76_npu_fill_rx_queue' not in poll and not rd(u,napi+16,8)&1,'Late NAPI did not finish without a refill/rearm')
        need(not bar and not reg and not h.cmds and s.wire.pos==341,'Post-stop write or command')
    finally:
        for hook in hs:u.hook_del(hook)
        u.context_restore(ctx);w.external=old
    return dict(tail=pin,native=events,provider=reg,bar=bar,queue_unlocked=True,poll=poll,first_doorbell=False)


def inspect(s,kernel,tree,txwi,row):
    mode=s.packet_mode;w=s.w;u=s.u;trace=[];old=w.external;call=s.call
    packet=json.loads((s.out/'packet.json').read_bytes());before=retained(s,kernel,tree,txwi,row,packet)
    win=Window(s,int(mode[-1])) if mode.startswith('held') else None
    def service(n,v):
        if n in ('synchronize_irq','synchronize_rcu'):
            need(s.h.lock==[MUTEX] and not rd(u,LOCK) and (n=='synchronize_rcu' or v[0] in (70,71)),'Wrong stop service caller')
            return reply(u)
        return old(n,v)
    def interleave(stage,entry,args,stop=None):
        return win.run(stage,entry,args) if win and stage=='locked-force' else call(stage,entry,args,stop)
    hs=joins(s,trace);s.call=interleave;w.external=service
    if win or mode=='first':s.packet_mode='forced'
    try:r6['inspect'](s,kernel,tree,txwi,row)
    finally:
        s.packet_mode=mode;s.call=call;w.external=old
        for hook in hs:u.hook_del(hook)
    need([e[:2] for e in trace]==[[event,line] for line in (70,71,None) for event in ('call','return')],
         'Missing or unordered native IRQ/RCU join: '+str(trace))
    after=late(s,row,win)
    need(retained(s,kernel,tree,txwi,row,packet)==before and not s.h.cmds,'Late service changed parked firmware or packet')
    save(s.out/'joint.json',dict(mode=mode,joins=trace,late=after,window=win.events if win else None,
         frames=win.frames if win else None,registered=s.h.registered_rx,retained=True,status=s.wire.pos,physical=False))


def exercise(s):
    if s.packet_mode=='first':
        from burst import before_enqueue
        lane['exercise'](s,inspect,before_enqueue=before_enqueue)
    else:lane['exercise'](s,inspect)
