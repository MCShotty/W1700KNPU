"""Observe checked radio reset after ordinary PCI setup, stopping unguarded paths before cleanup."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import unicorn as uc

from cohort import AREA, HERE, ROOT, c, modules, need
PRE=HERE.parent/'2026-12-04-pcie-tail-credits';sys.path.insert(0,str(PRE))
from refill_control import Tape
from queues import World
from bus import BAR

l=c.l;rd=c.rd;put=c.put;MT=c.MT;CFG=(0xd4208,0xd8208);BUSY=0xd7044


def reset(h,w,case,force,updated=False):
    u=h.u;irq=MT+26832;registers={0x30d034:0x10000,0x30d038:0x20000}
    def out(v=0):
        u.reg_write(l.A[0],v&((1<<64)-1));u.reg_write(l.PC,u.reg_read(l.A[30]));return True
    before=[rd(u,BAR+r) for r in CFG]
    need(before[0]&5==before[1]&5==5 and rd(u,MT+27244,1)==1 and rd(u,MT+26824,8)==c.P,
         'No checked active PCI DMA input: '+str(before))
    for n in CFG:need(rd(u,BAR+n)!=0xffffffff,'Unavailable initial global config')
    work=case.startswith('work-')
    from unicorn.arm64_const import UC_ARM64_REG_SP_EL0
    task=u.reg_read(UC_ARM64_REG_SP_EL0)
    if case in ('detached','ordinary','detached-stop','ordinary-stop','work-detached'):
        put(u,MT+26824,0,8);put(u,irq+8,0,8);put(u,irq+16,0,8)
    if case in ('ordinary','ordinary-stop','unmarked-active'):put(u,MT+27244,0,1)
    if case=='other-rro':put(u,MT+16128,2)
    if case in ('busy','work-busy','clears-busy'):put(u,BAR+BUSY,1)
    if case=='lost-hif':put(u,BAR+CFG[1],0xffffffff)
    if case=='single':
        need(rd(u,MT+27416,8)!=0,'Missing original companion');put(u,MT+27416,0,8)
    shadow=bytes(u.mem_read(MT+16664,40));writer=[];reads=[];reached=[];timeline=[];waits=[];host=[]
    workptr=MT+41264
    if work:
        need(rd(u,workptr+56)==rd(u,workptr+68)==0 and rd(u,workptr+74,1)==0,'Wrong initial recovery state')
        put(u,workptr+56,4)
    old=w.external;hooks=[];ctx=u.context_save();sp=h.alloc(65536)+0xf000
    def external(n,v):
        a,b,d,e=v[:4]
        if n=='regmap_update_bits_base':
            need(a==l.REGMAP and b in registers and d=={0x30d034:1<<16,0x30d038:1<<17}[b]
                 and e==0 and not any(v[4:]),'Unexpected NPU IRQ mask')
            timeline.append(('mask',b));registers[b]&=~d
            return out(-5 if case=='mask-fail' else 0)
        if n=='regmap_read' and b in (*registers,0x30d0e0,0x30d030):
            need(a==l.REGMAP,'Different regmap');timeline.append(('read',b));put(u,d,registers.get(b,0));return out()
        if n=='disable_irq_nosync':
            need(a in (70,71),'Unexpected CPU IRQ');timeline.append(('block',a));return out()
        if n in ('__const_udelay','__udelay'):
            waits.append((n,a));return out()
        if work and n in ('_dev_info','_dev_err','ieee80211_stop_queues','__wake_up','cancel_work_sync',
                           'cancel_delayed_work_sync','disable_delayed_work_sync','enable_delayed_work','synchronize_rcu',
                           'napi_disable','__local_bh_enable_ip'):
            if n=='napi_disable':
                need(a in w.napis and w.napis[a][2],'Unowned NAPI disabled');w.napis[a][2]=False
            elif n=='__local_bh_enable_ip':
                need(b==512 and rd(u,task+16)>=b,'Incorrect BH depth');put(u,task+16,rd(u,task+16)-b)
            host.append(n);return out()
        return old(n,v)
    def seen(n):
        def enter(*_):
            reached.append(n)
            if n in ('mt7996_tx_token_put','mt76_dma_tx_cleanup','mt76_dma_rx_cleanup','mt7996_wfsys_reset'):
                raise ValueError('Unqualified cleanup reached')
            if n=='mt7996_rmw' and (case=='ordinary' or (case=='detached' and not updated)):u.emu_stop()
        return enter
    def register(vm,op,a,n,v,user):
        off=a-BAR
        if op==uc.UC_MEM_WRITE:
            need(n==4 and off in CFG,'Unexpected BAR write: '+hex(off))
            writer.append([off,v])
        elif off in (*CFG,BUSY):
            reads.append(off)
            if case=='stuck-enable' and writer and off==CFG[0]:put(u,a,rd(u,a)|1)
            if case=='late-link' and writer and off==CFG[1]:put(u,a,0xffffffff)
            if case=='lost-readback' and len(writer)==2 and off==CFG[1]:put(u,a,0xffffffff)
            if case=='clears-busy' and off==BUSY and reads.count(BUSY)==7:put(u,a,0)
    w.external=external
    for name in ('mt76_npu_disable_irqs','mt7996_dma_hold_npu','mt7996_npu_hw_stop','mt7996_npu_rro_reset_close',
                 'mt7996_npu_rro_reset_join','mt7996_rmw','__mt76_poll','mt7996_tx_token_put',
                 'mt76_dma_tx_cleanup','mt76_dma_rx_cleanup','mt7996_wfsys_reset'):
        if name in h.sym:
            pc=h.sym[name][0];hooks.append(u.hook_add(uc.UC_HOOK_CODE,seen(name),begin=pc,end=pc))
    hooks.append(u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,register,begin=BAR,end=BAR+0xfffff))
    stop_only=case.endswith('-stop')
    own_lock=not stop_only and not work
    if own_lock:h.lock.append(MT+2200)
    try:
        u.reg_write(l.A[0],workptr if work else MT);u.reg_write(l.A[1],force);u.reg_write(l.A[30],l.END);u.reg_write(l.SP,sp)
        fn='mt7996_mac_reset_work' if work else ('mt7996_npu_hw_stop' if stop_only else 'mt7996_dma_reset')
        u.emu_start(h.sym[fn][0],l.END,count=2000000)
        pc=u.reg_read(l.PC);rc=c.hc.s32(u.reg_read(l.A[0])) if pc==l.END else None
        need((rc is None and reached[-1]=='mt7996_rmw' or rc is not None and u.reg_read(l.SP)==sp) and
             bytes(u.mem_read(MT+16664,40))==shadow and h.lock==([MT+2200] if own_lock else []),'Reset changed the token owner or caller')
        if work:
            rc=c.hc.s32(rd(u,workptr+68));trace=(len(host),len(reached),len(writer),len(timeline))
            need(rc<0 and not h.lock,'L1 work did not latch its error')
            u.reg_write(l.A[0],workptr);u.reg_write(l.A[30],l.END);u.reg_write(l.SP,sp)
            u.emu_start(h.sym[fn][0],l.END,count=20000)
            need(u.reg_read(l.PC)==l.END and u.reg_read(l.SP)==sp and c.hc.s32(rd(u,workptr+68))==rc and
                 (len(host),len(reached),len(writer),len(timeline))==trace,'Repeated failed L1 work did not stay held')
    finally:
        if own_lock:h.lock.pop()
        u.context_restore(ctx);w.external=old
        for hook in hooks:u.hook_del(hook)
    after=[rd(u,BAR+r) for r in CFG]
    return dict(case=case,force=force,rc=rc,frontier=reached[-1] if rc is None else None,
                config_before=before,config_after=after,writes=writer,read_counts={hex(r):reads.count(r) for r in (*CFG,BUSY)},
                npu_steps=timeline,delay_calls=len(waits),token_tree_unchanged=True,modeled_lifecycle=case!='active',
                **(dict(work_calls=host,work_path=reached,repeat_held=True) if work else {}),physical_drain=False)


def case_run(case,force,candidate):
    mods=modules(True);t=AREA/'tail-c/proof/trial-01/wire.json';rows=json.loads(t.read_bytes())
    need(sha256(t.read_bytes()).hexdigest()==json.loads((PRE/'COMPOSITE.json').read_text())['wire_sha256'],'Wrong real PCI transcript')
    if candidate:
        p=AREA/candidate/'mt7996e.ko';b=json.loads((p.parent/'module.json').read_text());pin=sha256(p.read_bytes()).hexdigest()
        need(pin==b['module']!=b['parent'] and [m[1] for m in mods if m[0].name==p.name]==[b['parent']],'Wrong reset build')
        mods=[(p,pin,a,e) if f.name==p.name else (f,h,a,e) for f,h,a,e in mods]
    with tempfile.TemporaryDirectory() as tmp:
        elfs,exports,_=c._dma.make(Path(tmp),mods);_,data=c._dma.published();tape=Tape(rows)
        h=c.Host(elfs,exports,data,'mt7996_mcu_init',peer=tape)
        w=h.queue_fixture=World(h,None);w.mcu=c.st.ProviderTransport(w);w.prepare();h.execute()
        need(tape.pos==23 and h.reached and h.u.reg_read(l.PC)==h.sym['mt7996_mcu_init'][0] and not h.lock,'Wrong original PCI boundary')
        return reset(h,w,case,force,bool(candidate))


def qualify():
    b={};n={}
    for case in ('active','detached','detached-stop','ordinary','ordinary-stop','work-active'):
        b[case]=case_run(case,1,None)
    for case in ('active','l1','detached','detached-stop','ordinary','ordinary-stop','busy','lost-hif','stuck-enable',
                 'mask-fail','other-rro','unmarked-active','work-active','work-busy','work-detached',
                 'single','late-link','lost-readback','clears-busy'):
        n[case]=case_run(case,int(case!='l1'),'radio-hold-b')
    need(b['active']['writes']==[] and b['active']['rc']==-95 and b['detached-stop']['rc']==0 and
         b['detached']['frontier']=='mt7996_rmw','Wrong parent stop boundaries')
    for case,expected in {'active':-95,'l1':-95,'detached':-19,'detached-stop':-19,'ordinary-stop':0,
                          'busy':-110,'lost-hif':-19,'stuck-enable':-5,'mask-fail':-5,
                          'other-rro':-95,'unmarked-active':-95,'single':-95,'late-link':-19,'lost-readback':-19,'clears-busy':-95}.items():
        need(n[case]['rc']==expected,'Wrong candidate '+case+' return '+str(n[case]['rc']))
    for k in ('active','l1','busy','stuck-enable','lost-readback','clears-busy'):
        row=n[k];need(row['writes']==[[r,before&~5] for r,before in zip(CFG,row['config_before'],strict=True)],
                      'Changed registers other than radio enable')
    for k in ('detached','detached-stop','ordinary-stop','lost-hif','mask-fail','unmarked-active','other-rro'):
        need(n[k]['writes']==[] and n[k]['read_counts'][hex(BUSY)]==0,'Early failure issued device control')
    need(n['active']['read_counts'][hex(BUSY)]==n['l1']['read_counts'][hex(BUSY)]==1 and
         n['busy']['read_counts'][hex(BUSY)]==n['busy']['delay_calls']==101 and
         n['ordinary']['frontier']==b['ordinary']['frontier']=='mt7996_rmw' and
         n['ordinary-stop']['rc']==b['ordinary-stop']['rc']==0,'Wrong radio wait or ordinary route')
    need(n['single']['writes']==[[CFG[0],n['single']['config_before'][0]&~5]] and
         n['single']['read_counts'][hex(CFG[1])]==0 and n['late-link']['read_counts'][hex(BUSY)]==0 and
         n['late-link']['writes']==[[CFG[0],n['late-link']['config_before'][0]&~5]] and
         n['clears-busy']['read_counts'][hex(BUSY)]==7 and n['clears-busy']['delay_calls']==6,'Wrong partial HIF coverage')
    need(b['work-active']['rc']==-22 and not b['work-active']['writes'] and
         all(n[k]['rc']==v for k,v in [('work-active',-22),('work-busy',-110),('work-detached',-19)]) and
         not n['work-detached']['writes'] and n['work-busy']['delay_calls']==101,'Wrong complete L1 outcome')
    for k in ('work-active','work-busy','work-detached'):
        a=n[k];need(a['repeat_held'] and a['work_path'][:5]==['mt7996_npu_hw_stop','mt7996_npu_rro_reset_close',
            'mt7996_npu_rro_reset_join','mt7996_dma_hold_npu','mt76_npu_disable_irqs'] and
            a['work_calls'].index('ieee80211_stop_queues')<a['work_calls'].index('synchronize_rcu')<
            a['work_calls'].index('_dev_err'),'Wrong L1 hold ordering')
    return dict(parent=b,candidate=n,source='verified 23-exchange PCI prefix; projected faults',
                build=json.loads((AREA/'radio-hold-b/module.json').read_text()),physical=False,drain=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('case');ap.add_argument('--candidate');ap.add_argument('--force',type=int,default=1)
    ap.add_argument('--write',action='store_true')
    a=ap.parse_args()
    d=qualify() if a.case=='suite' else case_run(a.case,a.force,a.candidate)
    if a.write:
        need(a.case=='suite','Only write fully checked suite');(HERE/'RADIO.json').write_text(json.dumps(d,sort_keys=True,indent=2)+'\n')
    else:print(json.dumps(d,sort_keys=True))
