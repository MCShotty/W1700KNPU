"""Fast PCI-prefix controls for the outer-scheduled ISR harness, not a full firmware boot."""
from hashlib import sha256
import argparse
import json
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE

HERE=Path(__file__).resolve().parent
i=runpy.run_path(str(HERE/'inputs.py'));sys.path.insert(0,str(i['R6']))
import r6_cohort as six
sys.path.insert(0,str(HERE.parent/'2026-12-04-pcie-tail-credits'))
from refill_control import Tape
from queues import World
from irq_window import Window,joins,reply,l,rd,put,MT,IRQ,MUTEX,SOC,STATUS,MASK,need
c=six.c
sys.path.insert(0,str(i['HW']))
import stages
from bus import BAR


def late_poll(s,win):
    u,h,w=s.u,s.h,s.w;napi=win.napi;dev=rd(u,napi+48,8);old=w.external;calls=[];returns=[];writes=[]
    need(win.queued and dev in w.netdevs and rd(u,dev+2496,8)==MT,'No linked NAPI owner')
    def service(n,v):
        if n=='napi_complete_done':
            state=rd(u,napi+16,8);need(tuple(v[:2])==(napi,0) and win.queued and state&1,'Unexpected late completion')
            put(u,napi+16,state&~1,8);win.queued=False;calls.append('modeled-completion');return reply(u,1)
        if n.startswith('regmap_'):raise ValueError('Stopped NAPI attempted provider access: '+n)
        return old(n,v)
    hs=[stages.Start.hook(s,n,lambda n=n:calls.append(n)) for n in
        ('mt76_npu_io_admit','mt7996_rx_poll_complete','mt76_npu_rearm_irq','mt76_npu_fill_rx_queue')]
    for n,off in (('mt76_npu_rx_poll',0x64),('mt7996_rx_poll_complete',0x90)):
        pc=h.sym[n][0]+off;need(rd(u,pc-4)>>26==0x25,'No linked NAPI call')
        hs.append(u.hook_add(UC_HOOK_CODE,lambda *_,n=n:returns.append([n,c.hc.s32(u.reg_read(l.A[0]))]),begin=pc,end=pc))
    for base in (BAR,0x21000000):
        hs.append(u.hook_add(UC_HOOK_MEM_WRITE,lambda vm,op,a,n,v,_:writes.append([a,n,v]),begin=base,end=base+0xfffff))
    w.external=service
    try:
        rc=s.call('late-poll',h.sym['mt76_npu_rx_poll'][0],(napi,1))
        need(rc==0 and not win.queued and not rd(u,napi+16,8)&1 and not writes and
             calls==['mt76_npu_io_admit','modeled-completion','mt7996_rx_poll_complete','mt76_npu_rearm_irq'] and
             returns==[['mt76_npu_rx_poll',-108],['mt7996_rx_poll_complete',-108]],'Unexpected admission, return or rearm')
        return dict(rc=rc,budget=1,events=calls,returns=returns,bar_writes=writes,provider_accesses=0,completion_modeled=True)
    finally:
        w.external=old
        for x in hs:u.hook_del(x)


def run(index):
    mods=six.modules(True);mods[0]=(i['CORE'],i['identity']()['core'],*mods[0][2:])
    source=i['AREA']/'current-a/proof/trial-01/wire.json';rows=json.loads(source.read_bytes())
    need(sha256(source.read_bytes()).hexdigest()==six.r5.get(i['R5']/'CURRENT.json')['wire'],'Changed PCI replay')
    with tempfile.TemporaryDirectory() as tmp:
        elfs,exports,_=c._dma.make(Path(tmp),mods);tape=Tape(rows)
        h=c.Host(elfs,exports,(i['PUB']/'DATA-published.bin').read_bytes(),'mt7996_mcu_init',peer=tape)
        w=h.queue_fixture=World(h,None);w.mcu=c.st.ProviderTransport(w);w.prepare()
        old=w.external;regs=[]
        def record(n,v):
            if n=='devm_request_threaded_irq' and v[1] in (70,71):regs.append((v[1],v[2],v[6]))
            return old(n,v)
        w.external=record;h.execute();w.external=old;h.registered_rx=regs
        u=h.u;need(tape.pos==23 and h.reached and not h.lock and len(regs)==2,'Wrong quick PCI entry')
        values={SOC+n:0 for n in (*MASK,STATUS)}
        s=SimpleNamespace(u=u,h=h,w=w,sp=h.alloc(65536)+0xf000,wire=tape,calls=[],out=Path(tmp))
        s.mem=SimpleNamespace(get32=lambda a:values.get(a,0),put32=lambda a,v:values.__setitem__(a,v))
        s.call=lambda *args,**kw:stages.Start.call(s,*args,**kw)
        def service(n,v):
            a,b,k,d=v[:4]
            if n=='regmap_update_bits_base' and b in MASK:
                need(a==l.REGMAP and k==1<<(16+MASK.index(b)) and d in (0,k),'Wrong control mask')
                values[SOC+b]=(values[SOC+b]&~k)|d;return reply(u)
            if n=='regmap_read' and b in (*MASK,STATUS):put(u,k,values[SOC+b]);return reply(u)
            if n in ('enable_irq','disable_irq_nosync','synchronize_irq'):
                need(a in (70,71),'Wrong modeled IRQ');return reply(u)
            if n=='synchronize_rcu':return reply(u)
            return old(n,v)
        w.external=service
        lane=runpy.run_path(str(i['HW']/'packet_lane.py'));p=i['AREA']/'r6-caller/caller.elf'
        need(sha256(p.read_bytes()).hexdigest()=='2632e60016a7b6d808b9253853c6b6dd468b4a967724d0ae366bcf0afb1d699e','Changed locked wrapper')
        fn=lane['load'](u,p,0x17600000)['w1700k_locked_reset']
        def args(name):return (MT,h.sym[name][0],MUTEX,exports['mutex_lock'],exports['mutex_unlock'],1)
        need(s.call('arm',fn,args('mt76_npu_start_irqs'))==0 and rd(u,IRQ+28,1)==1,'No real armed owner')
        trace=[];hs=joins(s,trace);win=Window(s,index)
        try:rc=win.run('locked-force',fn,args('mt76_npu_disable_irqs'),expected_rc=0)
        finally:
            for x in hs:u.hook_del(x)
        need([e[:2] for e in trace]==[[a,b] for b in (70,71,None) for a in ('call','return')],'Wrong join trace')
        poll=late_poll(s,win) if win.i else None
        return dict(index=index,rc=rc,events=win.events,frames=win.frames,joins=trace,pci_replay=23,late_poll=poll,full_boot=False,physical=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');a=ap.parse_args()
    result=dict(core=i['identity']()['core'],cases=[run(n) for n in (0,1)],source=sha256((HERE/'irq_window.py').read_bytes()).hexdigest())
    text=json.dumps(result,sort_keys=True,indent=2)+'\n'
    if a.write:(HERE/'SMOKE.json').write_text(text)
    else:print(text,end='')
