"""Execute the selected scheduler's split kick on an actual PCI-created queue."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import tempfile
from unicorn import UC_HOOK_MEM_WRITE

from r6_cohort import AREA,HERE,PRE,R6,c,modules,need
sys.path.insert(0,str(HERE.parent/'2026-12-04-pcie-tail-credits'))
from refill_control import Tape
from queues import World
from bus import BAR

l,rd,put,MT=c.l,c.rd,c.put,c.MT
MASK=(0x30d034,0x30d038);STATUS=0x30d030
TAIL=(0xd2800000,0x91002284,0x52800022,0xf9800091,0x885ffc81,0x4a000023,0x35000063,0x88037c82,
      0x35ffff83,0x350003c1,0xf95f7722,0xaa1903e0,0xaa1403e1,0xf9402442,0xd63f0040,0x91002280,0x089ffc1f)


def get(p):return json.loads(p.read_bytes())


def run(mode,candidate=None):
    cases={'active','stopped','close','missing','unmarked','lost-write','ambiguous-write','mask-error','partial','unregistered','wm'}
    need(mode in cases,'Unknown case');mods=modules(True)
    if candidate:
        d=AREA/candidate;pin=get(d/'core.json');ko=d/'mt76.ko'
        need(sha256(ko.read_bytes()).hexdigest()==pin['module'] and mods[0][1]==pin['parent'],'Different core modules')
        mods[0]=(ko,pin['module'],*mods[0][2:])
    tape_path=AREA/'current-a/proof/trial-01/wire.json'
    need(sha256(tape_path.read_bytes()).hexdigest()==get(PRE/'CURRENT.json')['wire'],'Different PCI prefix')
    with tempfile.TemporaryDirectory() as t:
        elfs,hooks,_=c._dma.make(Path(t),mods);_,data=c._dma.published();tape=Tape(get(tape_path))
        h=c.Host(elfs,hooks,data,'mt7996_mcu_init',peer=tape);w=h.queue_fixture=World(h,None)
        w.mcu=c.st.ProviderTransport(w);w.prepare();h.execute()
        u=h.u;need(tape.pos==23 and h.reached and u.reg_read(l.PC)==h.sym['mt7996_mcu_init'][0] and not h.lock,'Wrong PCI boundary')
        row=w.rows[0];q=row['q'];irq=MT+26832;wed=rd(u,q+96);kick=h.sym['mt76_dma_kick_queue'][0]
        need(row['name']=='tx0' and wed==0x30d0a0 and rd(u,rd(u,MT+16104,8)+72,8)==kick and
             not rd(u,q+8) and rd(u,MT+27244,1)==1 and rd(u,irq+8,8)==3,'Unexpected initial TX owner')
        if mode=='unmarked':put(u,MT+27244,0,1)
        registers={MASK[0]:0,MASK[1]:0,STATUS:0,wed+8:0}
        trace=[];attempts=[];bar=[];fault=False
        old=w.external
        def ret(v=0):
            u.reg_write(l.A[0],v&((1<<64)-1));u.reg_write(l.PC,u.reg_read(l.A[30]));return True
        def service(n,v):
            a,b,x,y=v[:4]
            if n=='regmap_update_bits_base' and b in MASK:
                bit=1<<(16+MASK.index(b))
                need(a==l.REGMAP and x==bit and y in (0,bit) and not any(v[4:]),'Unexpected IRQ update')
                trace.append(['irq-set' if y else 'irq-mask',b])
                if mode=='mask-error' and fault and not y and b==MASK[0]:return ret(-5)
                registers[b]=(registers[b]&~x)|y;return ret()
            if n=='regmap_read' and b in registers:
                need(a==l.REGMAP,'Different regmap');put(u,x,registers[b]);return ret()
            if n=='regmap_write' and b==wed+8:
                need(a==l.REGMAP and x==1 and rd(u,q+8)!=0,'Not the locked burst producer')
                err=-5 if mode in ('lost-write','ambiguous-write') else 0
                if mode!='lost-write':registers[b]=x
                attempts.append([b,x,err]);return ret(err)
            if n in ('enable_irq','disable_irq_nosync','synchronize_irq'):
                need(a in (70,71),'Wrong CPU IRQ')
                trace.append([n,a]);return ret()
            if n=='synchronize_rcu':
                need(h.lock==[MT+2200],'Grace period outside device lifetime');trace.append([n]);return ret()
            return old(n,v)
        w.external=service;sp=h.alloc(65536)+0xf000;ctx=u.context_save()
        def call(name,args,held=False):
            if held:h.lock.append(MT+2200)
            try:
                for reg,value in zip(l.A,args):u.reg_write(reg,value)
                u.reg_write(l.SP,sp);u.reg_write(l.A[30],l.END);u.emu_start(h.sym[name][0],l.END,count=1000000)
                need(u.reg_read(l.PC)==l.END and u.reg_read(l.SP)==sp and h.lock==([MT+2200] if held else []),'Unbalanced '+name)
                return c.hc.s32(u.reg_read(l.A[0]))
            finally:
                if held:h.lock.pop()
                u.context_restore(ctx)
        need(call('mt76_npu_start_irqs',(MT,),True)==0 and rd(u,irq+28,1)==1,'Cannot start actual registered controller')
        trace.clear()
        # Input at the scheduler's already-enqueued boundary. This is not an
        # RV or data-packet run; the engine and consumer are deliberately idle.
        put(u,q+42,1,2);descriptor=bytes(u.mem_read(row['desc'],208));stop=None
        if mode=='partial':put(u,irq+8,1,8)
        if mode=='unregistered':put(u,irq+8,0,8)
        if mode in ('stopped','unmarked','mask-error','partial','unregistered'):
            fault=True;stop=call('mt76_npu_disable_irqs',(MT,),True)
        if mode=='close':put(u,irq+29,1,1)
        if mode=='missing':put(u,MT+26824,0,8)
        if mode=='wm':
            row=next(v for v in w.rows if v['name']=='wm');q=row['q'];put(u,q+42,1,2)
            descriptor=bytes(u.mem_read(row['desc'],208))
        entry=h.sym['mt76_txq_send_burst'][0]+0x214;raw=struct.pack('<'+'I'*len(TAIL),*TAIL)
        need(bytes(u.mem_read(entry,len(raw)))==raw,'Scheduler tail differs: '+hex(entry))
        hook=u.hook_add(UC_HOOK_MEM_WRITE,lambda vm,op,a,n,v,x:bar.append([a-BAR,v]),begin=BAR,end=BAR+0xfffff)
        try:
            for _ in range(2):
                u.reg_write(l.A[20],q);u.reg_write(l.A[25],MT);u.reg_write(l.SP,sp);u.emu_start(entry,entry+len(raw),count=100000)
                need(u.reg_read(l.PC)==entry+len(raw) and not rd(u,q+8) and u.reg_read(l.SP)==sp,'Incomplete burst tail')
                u.context_restore(ctx)
        finally:u.hook_del(hook)
        need(bar==([[row['bar']+8,1]]*2 if mode=='wm' else []) and descriptor==bytes(u.mem_read(row['desc'],208)) and rd(u,q+42,2)==1 and not rd(u,q+44,2),
             'Late dispatch wrote direct BAR or retired a descriptor')
        return dict(case=mode,core=mods[0][1],radio=R6,stop=stop,admission=call('mt76_npu_io_admit',(MT,)),
            running=rd(u,irq+28,1),error=c.hc.s32(rd(u,irq+24)),writes=attempts,producer=registers[wed+8],
            events=trace,bar=bar,queue_lock_released=True,scheduler_tail=sha256(raw).hexdigest(),
            pci_prefix=23,projected_head=True,physical=False,retired=False)


def suite():
    before={k:run(k) for k in ('stopped','lost-write','ambiguous-write','unmarked','active','wm')}
    after={k:run(k,'publish-core-a') for k in ('stopped','close','missing','unmarked','lost-write','ambiguous-write',
                                               'active','mask-error','partial','unregistered','wm')}
    for k in ('stopped','unmarked'):
        need(before[k]['stop']==0 and before[k]['admission']==-108 and before[k]['producer']==1 and len(before[k]['writes'])==2,'Wrong r6 delayed kick')
    for k in ('lost-write','ambiguous-write'):
        need(len(before[k]['writes'])==2 and before[k]['error']==0 and len(after[k]['writes'])==1 and
             after[k]['error']==after[k]['admission']==-5 and not after[k]['running'] and
             before[k]['producer']==after[k]['producer']==int(k=='ambiguous-write'),'Wrong uncertain write handling')
    for k in ('stopped','close','mask-error','partial','unregistered','missing'):
        need(not after[k]['writes'] and after[k]['producer']==0 and after[k]['admission']<0,'Unauthorized post-stop writes '+k)
    for k,lines in [('stopped',[70,71]),('mask-error',[70,71]),('partial',[70]),('unregistered',[])]:
        joins=[a for a in after[k]['events'] if a[0] in ('synchronize_irq','synchronize_rcu')]
        need(joins==[['synchronize_irq',i] for i in lines]+[['synchronize_rcu']],'Incorrect CPU join '+k)
    need(after['active']['writes']==before['active']['writes'] and after['unmarked']['writes']==before['unmarked']['writes'] and
         after['wm']['bar']==before['wm']['bar'] and len(after['wm']['bar'])==2 and not after['wm']['writes'] and
         after['missing']['error']==-19 and after['mask-error']['stop']==-5,'Wrong normal or error route')
    return dict(parent=before,candidate=after,build=get(AREA/'publish-core-a/core.json'),physical=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('case');p.add_argument('--candidate');p.add_argument('--write',action='store_true');a=p.parse_args()
    doc=suite() if a.case=='suite' else run(a.case,a.candidate);s=json.dumps(doc,sort_keys=True,indent=2)+'\n'
    if a.write:
        need(a.case=='suite','Only preserve a complete suite');(HERE/'KICKS.json').write_text(s)
    else:print(s,end='')
