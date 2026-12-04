"""Measure one selected-driver shutdown on a reset-born TX1 owner with a real IDR token."""
from hashlib import sha256
import json
import runpy
import struct

from unicorn import UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from bus import BAR
from r6_cohort import AREA,PRE,R6,c,need

r5probe=runpy.run_path(str(PRE/'probe.py'));lane=r5probe['lane']
rd,put,l,MT=c.rd,c.put,c.l,c.MT
CFG=(0xd4208,0xd8208);BUSY=0xd7044
MASK=(0x30d034,0x30d038);STATUS=0x30d030;SOC=0x1e900000


def inspect(s,kernel,tree,txwi,qrow):
    r5probe['inspect'](s,kernel,tree,txwi,qrow)
    u,rv,h,w,m=s.u,s.rv,s.h,s.w,s.mem;mode=s.packet_mode
    packet=json.loads((s.out/'packet.json').read_bytes());layout=json.loads((s.out/'packet-layout.json').read_bytes())['fields']
    q=qrow['q'];wed=packet['provider_index_register'];desc=qrow['desc'];irq=MT+26832
    record=bytes(u.mem_read(desc,208));dma=rd(u,desc+4);barrier=bytes(rv.mem_read(c.g.j.STATE,104))
    origin=sha256(bytes(rv.mem_read(c.g.alias(dma),packet['bytes']))).hexdigest()
    def owned(tag):
        need(s.call(tag,kernel['idr_find'],(tree,8192))==txwi and rd(u,MT+layout['count'],2)==1 and
             rd(u,txwi+layout['addr'])==dma and rd(u,q+52)==1 and
             record==bytes(u.mem_read(desc,208))==bytes(rv.mem_read(c.g.alias(qrow['dma']),208)) and
             sha256(bytes(rv.mem_read(c.g.alias(dma),packet['bytes']))).hexdigest()==origin==packet['packet_sha256'] and
             [m.get32(SOC+wed+i) for i in (8,12)]==[1,0] and bytes(rv.mem_read(c.g.j.STATE,104))==barrier,
             'Lost the posted skb, descriptor, cursor or parked generation: '+tag)
    owned('before-shutdown');coh=c.journal(h)[0]
    before=[rd(u,BAR+r) for r in CFG];enable=[m.get32(SOC+r) for r in MASK]
    need(all(v&5==5 and v!=0xffffffff for v in before) and
         [enable[i]&(1<<(16+i)) for i in range(2)]==[1<<16,1<<17] and s.wire.pos==340 and
         [rd(u,irq+8,8),rd(u,irq+16,8),rd(u,irq+28,1)]==[3,0,1] and not m.get32(SOC+STATUS),
         'Not the actual armed reset-born owner')
    work=mode=='l1';workptr=MT+41264;owner=h.reset_alloc[0]
    need(bytes(u.mem_read(owner+108,4))==bytes(4) and not rd(u,workptr+68),'RRO reset owner already closed')
    if work:put(u,workptr+56,4)  # Model the ordinary STOP_DMA event, not a radio reply.
    if mode=='busy':put(u,BAR+BUSY,1)
    if mode=='irq':m.put32(SOC+STATUS,(1<<16)|(1<<17))
    old=w.external;ctx=[];writes=[];busy=[];events=[];actions=[];services=[];delays=[];hooks=[]
    def result(value=0):
        u.reg_write(l.A[0],value&((1<<64)-1));u.reg_write(l.PC,u.reg_read(l.A[30]));return True
    def service(n,v):
        a,b,d,e=v[:4]
        if n=='regmap_update_bits_base' and b in MASK:
            bit=1<<(16+MASK.index(b));addr=SOC+b;previous=m.get32(addr)
            need(a==l.REGMAP and d==bit and e==0 and not any(v[4:]),'Wrong IRQ mask operation')
            m.put32(addr,previous&~bit);events.append(['mask',b,previous,m.get32(addr)]);return result()
        if n=='regmap_read' and b in (*MASK,STATUS):
            need(a==l.REGMAP,'Wrong regmap');v0=m.get32(SOC+b);put(u,d,v0);events.append(['read',b,v0]);return result()
        if n=='regmap_write' and b==STATUS:
            need(mode=='irq' and a==l.REGMAP and d in (1<<16,1<<17),'Unanticipated IRQ acknowledgement')
            original=m.get32(SOC+b);m.put32(SOC+b,original&~d);events.append(['w1c',b,d,original,m.get32(SOC+b)])
            if d==1<<17:
                m.put32(SOC+b,m.get32(SOC+b)|(1<<16));events.append(['injected-reassertion',b,1<<16])
            return result()
        if n=='disable_irq_nosync':
            need(a in (70,71),'Unowned IRQ line');events.append(['cpu-mask',a]);return result()
        if n in ('__const_udelay','__udelay'):
            need(mode=='busy','Unexpected idle delay');delays.append(a);return result()
        if work and n in ('_dev_info','_dev_err','ieee80211_stop_queues','__wake_up','cancel_work_sync','synchronize_rcu',
                          'cancel_delayed_work_sync','disable_delayed_work_sync','enable_delayed_work','napi_disable',
                          '__local_bh_enable_ip','__list_add_valid_or_report','__list_del_entry_valid_or_report'):
            services.append(n)
            if n=='napi_disable':
                need(a in w.napis and w.napis[a][2],'Disabled an unowned NAPI');w.napis[a][2]=False
            elif n=='__local_bh_enable_ip':
                depth=rd(u,h.task+16);need(b==512 and depth in (512,1024,1536),'Unbalanced BH service')
                put(u,h.task+16,depth-b)
            elif n=='__list_add_valid_or_report':
                need(a not in (b,d) and rd(u,b,8)==d and rd(u,d+8,8)==b,'Invalid list insertion');return result(1)
            elif n=='__list_del_entry_valid_or_report':
                x=rd(u,a,8);y=rd(u,a+8,8);need(rd(u,x+8,8)==rd(u,y,8)==a,'Invalid unlink');return result(1)
            return result()
        if n.startswith(('dma_unmap','__dma_unmap')) or n in ('idr_remove','napi_consume_skb','kfree_skb_reason'):
            raise ValueError('Uncompleted TX owner reached retirement: '+n)
        return old(n,v)
    def register(vm,op,a,n,v,_):
        if op==UC_MEM_WRITE:
            need(n==4 and a-BAR in CFG,'Non-fetch radio register changed: '+hex(a));writes.append([a-BAR,v])
        elif a==BAR+BUSY:busy.append(rd(u,a))
    for name in ('mt7996_dma_hold_npu','mt76_npu_disable_irqs','mt7996_npu_hw_stop','mt7996_npu_rro_reset_close',
                 'mt7996_npu_rro_reset_join','__mt76_poll','mt7996_tx_token_put','mt76_npu_io_admit'):
        if name in h.sym:
            def hit(name=name):
                actions.append(name)
                if name=='mt7996_dma_hold_npu':ctx.append(list(h.lock))
                need(name!='mt7996_tx_token_put','Unretired TX token purge')
            hooks.append(s.hook(name,hit))
    for base in (BAR,0x21000000):
        hooks.append(u.hook_add(UC_HOOK_MEM_WRITE|UC_HOOK_MEM_READ,register,begin=base,end=base+0xfffff))
    w.external=service
    try:
        if work:
            s.call('l1-worker',h.sym['mt7996_mac_reset_work'][0],(workptr,));rc=c.hc.s32(rd(u,workptr+68))
            need(rc==-22 and bytes(u.mem_read(owner+108,4))==bytes((1,0,1,1)) and
                 'synchronize_rcu' in services and 'ieee80211_stop_queues' in services,'L1 shutdown not joined/held')
            stamp=(len(events),len(writes),len(services),len(actions));s.call('l1-repeat',h.sym['mt7996_mac_reset_work'][0],(workptr,))
            need(stamp==(len(events),len(writes),len(services),len(actions)),'Repeated L1 perturbed its held owner')
        else:
            p=AREA/'r6-caller';info=json.loads((p/'caller.json').read_bytes());blob=p/'caller.elf'
            need(info['module']==R6 and info['elf']==sha256(blob.read_bytes()).hexdigest()=='2632e60016a7b6d808b9253853c6b6dd468b4a967724d0ae366bcf0afb1d699e'
                 and all(info['calls'][k]==h.sym[k][0] for k in ('mt7996_dma_hold_npu','mt7996_dma_reset','mt7996_mac_reset_work')) and
                 (info['calls']['mutex_lock'],info['calls']['mutex_unlock'])==(318772576,318772592),'Different locked caller or kernel linkage')
            sym=lane['load'](u,blob,0x17600000);f=info['calls']
            rc=s.call('locked-force',sym['w1700k_locked_reset'],(MT,f['mt7996_dma_reset'],MT+2200,f['mutex_lock'],f['mutex_unlock'],1))
            need(rc==(-110 if mode=='busy' else -95) and bytes(u.mem_read(owner+108,4))==bytes(4),'Unexpected forced reset')
        admission=s.call('admission-after',h.sym['mt76_npu_io_admit'][0],(MT,))
    finally:
        w.external=old
        for hook in hooks:u.hook_del(hook)
    after=[rd(u,BAR+r) for r in CFG];irq_after=[m.get32(SOC+r) for r in MASK];pending=m.get32(SOC+STATUS)
    need(ctx==[[MT+2200]] and writes==[[r,v&~5] for r,v in zip(CFG,before)] and after==[v&~5 for v in before] and
         [e[1] for e in events if e[0]=='cpu-mask']==[70,71] and irq_after==[v&~(1<<(16+i)) for i,v in enumerate(enable)] and
         [rd(u,irq+8,8),rd(u,irq+16,8),rd(u,irq+28,1)]==[3,3,0] and admission==-108 and
         len(busy)==(101 if mode=='busy' else 1) and len(delays)==(101 if mode=='busy' else 0) and pending==(1<<16 if mode=='irq' else 0)
         and c.journal(h)[0]==coh and s.wire.pos==340,'Radio, IRQ, or admission hold mismatch')
    owned('post-hold')
    prior=s.wire.path;s.wire.path=s.out/'post-wire.json'
    try:ack=s.call('v2-after',h.sym['npu_linux_control_exchange'][0],(c.hc.CTRL,3))
    finally:s.wire.path=prior
    seq,raw,flags,resp=s.wire.rows[-1];a=c.g.words(bytes.fromhex(raw));b=c.g.words(bytes.fromhex(resp))
    need(ack==0 and flags==7 and seq==341 and a[16]==b[16]==335 and b[6]==1 and
         b[9:16]==(0,0x27,255,0,0,0,0) and not h.cmds,'Unqualified second status')
    owned('after-hold-status')
    doc=dict(mode=mode,rc=rc,admission=admission,before=before,after=after,writes=writes,busy_reads=len(busy),
        waits=len(delays),irq_before=enable,irq_after=irq_after,irq_events=events,late_status=pending,actions=actions,
        host_services=services,local_rro_joined=work,journal_unchanged=True,second_status_sequence=b[16],second_status=seq,
        token=8192,retained=True,descriptor=sha256(record).hexdigest(),payload=origin,producer=1,consumer=0,
        parked=b[11],drained=b[13],ready=b[12],released=b[14],armed=b[15],physical=False,txfree=False)
    (s.out/'hold.json').write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')


def exercise(s):lane['exercise'](s,after_packet=inspect)
