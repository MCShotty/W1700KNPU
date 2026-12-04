"""Publish one ordinary synthetic data frame and interrogate the real kernel token tree."""
from collections import Counter
from hashlib import sha256
import json
import struct
from pathlib import Path

from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import riscv_const as rr
import constructor as c
from bus import BAR,DMA_DEV,meta

l,rd,put,need,MT=c.l,c.rd,c.put,c.need,c.MT
R5_TRIAL = False


def load(u,path,base):
    with path.open('rb') as fd:
        e=l.ELFFile(fd);ss=[s for s in e.iter_sections() if s['sh_flags']&2 and s['sh_size']];pages={}
        for s in ss:
            a=s['sh_addr'];z=a+s['sh_size'];need(base<=a<z<=base+0x100000,'Unexpected guest ELF range')
            mode=1|(2 if s['sh_flags']&1 else 0)|(4 if s['sh_flags']&4 else 0)
            for p in range(a//4096,(z-1)//4096+1):pages[p]=pages.get(p,0)|mode
        for p,v in sorted(pages.items()):u.mem_map(p*4096,4096,v)
        for s in ss:u.mem_write(s['sh_addr'],s.data())
        return {s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()
                if s.name and isinstance(s['st_shndx'],int)}


def exercise(s,after_packet=None,*,before_enqueue=None):
    h,w,u,rv=s.h,s.w,s.u,s.rv;doc=json.loads((s.out/'packet-layout.json').read_bytes());f=doc['fields']
    if R5_TRIAL:corrected_callee(s)
    need(all(sha256((s.out/name).read_bytes()).hexdigest()==doc[pin] for name,pin in
             [('packet.elf','fixture'),('kernel.elf','linked_kernel')]),'Changed token kernel or skb fixture')
    kernel=load(u,s.out/'kernel.elf',0x17400000);fixture=load(u,s.out/'packet.elf',0x17500000)
    ksvc={a:n for n,a in doc['service'].items()};u.mem_map(0x17700000,4096)
    cache=h.alloc(64);put(u,kernel['radix_tree_node_cachep'],cache,8)
    nodes=[];calls=Counter();sync=[];maps={};retained=[];actions=[];allocs=[]
    qrow=w.rows[-1];q=qrow['q'];phy=s.phys[0];drv=rd(u,MT+f['drv'],8);sz=rd(u,drv+f['dsz'],2)
    need(qrow['name']=='tx1' and rd(u,MT+f['count'],2)==0 and rd(u,MT+f['start'],2)==8192 and
         rd(u,MT+f['size'],2)==16384 and 32<=sz<=192 and not rd(u,q+52),'Unexpected token owner or data queue')
    ident=MT+f['token'];data,dma=w.mem.stream(1)
    raw=bytes.fromhex('02000000000202000000000188b5')+bytes(range(82));u.mem_write(data,raw)
    skb=h.alloc(f['skb_bytes']);s.call('skb-fixture',fixture['w1700k_fixture_skb'],(skb,data,len(raw)))
    def answer(value=0):
        u.reg_write(l.A[0],value);u.reg_write(l.PC,u.reg_read(l.A[30]));return True
    def bh(v):
        depth=rd(u,h.task+16)
        need(v==512 and depth in (512,1024,1536),'Unbalanced BH depth: '+str(depth))
        put(u,h.task+16,depth-v);return answer()
    def kernel_service(vm,pc,n,_):
        a,b,k=[u.reg_read(x) for x in l.A[:3]];name=ksvc[pc];calls['kernel:'+name]+=1
        if name=='kmem_cache_alloc_noprof':
            need(a==cache and len(nodes)<8,'Unexpected radix slab')
            node=h.alloc(576);nodes.append(node);put(u,node+24,node+24,8);put(u,node+32,node+24,8);answer(node)
        elif name=='memset':
            need(any(n<=a and a+k<=n+576 for n in nodes) and not b,'Unexpected kernel clear')
            u.mem_write(a,bytes(k));answer(a)
        elif name=='__local_bh_enable_ip':bh(b)
        else:raise ValueError('Unmodeled kernel token service '+name)
    u.hook_add(UC_HOOK_CODE,kernel_service,begin=0x17700000,end=0x17700fff)
    old=w.external
    def service(name,v):
        a,b,k,d,e,attr,_=v
        if name=='__kmalloc_noprof' and s.stage=='data-enqueue':
            need(not allocs and a==((sz+f['cache_bytes']+63)&~63),'Wrong TXWI allocation '+str(a))
            va,addr=w.mem.stream(1);allocs.append((va,addr));return answer(va)
        if name=='is_vmalloc_addr' and (a==data or any(a==va for va,_ in allocs)):return answer()
        if name=='dma_map_page_attrs':
            for va,addr,n in [(data,dma,len(raw)),*[(va,addr,sz) for va,addr in allocs]]:
                if (a,b,k,d,e,attr)==(DMA_DEV,meta(va),0,n,1,0):
                    need(addr not in maps,'Duplicate streaming map');maps[addr]=(va,n);return answer(addr)
            raise ValueError('Unknown TX DMA map '+str((a,b,k,d,e,attr)))
        if name in ('__dma_sync_single_for_cpu','__dma_sync_single_for_device',
                    'dma_sync_single_for_cpu','dma_sync_single_for_device'):
            need(a==DMA_DEV and b in maps and k==maps[b][1] and d==1,'Incorrect packet DMA sync: '+str((name,a,b,k,d,maps)))
            sync.append((name,b,k));return answer()
        if name=='idr_alloc':
            need(a==ident and allocs and b==allocs[0][0]+sz and k==8192 and d==8192+16384 and not retained,
                 'Unexpected real IDR allocation')
            retained.append(b);u.reg_write(l.PC,kernel['idr_alloc']);return True
        if name=='__local_bh_enable_ip':return bh(b)
        if name.startswith('dma_unmap') or name in ('idr_remove','kfree','napi_consume_skb'):
            raise ValueError('Unexpected retirement of uncompleted TX: '+name)
        return old(name,v)
    w.external=service
    for name in ('mt76_dma_tx_queue_skb','mt76_npu_io_admit','mt7996_tx_prepare_skb','mt76_token_consume',
                 'mt76_npu_dma_add_buf','mt76_dma_kick_queue'):
        s.hook(name,lambda name=name:actions.append(name))
    stores=[]
    def publish(vm,op,a,n,v,_):
        if a==qrow['desc']:
            need(n==4 and not stores and v&1,'Wrong ownership write')
            stores.append(v&0xffffffff)
    u.hook_add(UC_HOOK_MEM_WRITE,publish,begin=qrow['desc'],end=qrow['desc']+3)
    try:
        if before_enqueue:before_enqueue(s,kernel,ident,qrow,phy,skb,dma,raw,sz,f)
        before=s.wire.pos;rc=s.call('data-enqueue',fixture['w1700k_submit_frame'],(phy,skb))
        need(rc==0 and len(retained)==len(allocs)==len(stores)==1 and len(maps)==2 and s.wire.pos==before,
             'No complete TX1 handoff')
        t=retained[0];lookup=s.call('token-lookup',kernel['idr_find'],(ident,8192))
        slot=bytes(u.mem_read(qrow['desc'],208));need(slot==bytes(rv.mem_read(c.g.alias(qrow['dma']),208)),
                                                     'Firmware sees a different descriptor')
        ctrl,addr=struct.unpack_from('<II',slot)
        off=16+f['txd'];token=int.from_bytes(slot[off+f['fw_token']:off+f['fw_token']+2],'little')
        wed=rd(u,q+f['qwed']);producer=s.mem.get32(0x1e900000+wed+8);consumer=s.mem.get32(0x1e900000+wed+12)
        need(lookup==t and rd(u,t+f['skb'],8)==skb and rd(u,t+f['addr'])==addr==dma and
             rd(u,t+f['len'],2)==len(raw) and rd(u,t+f['phy_idx'],1)==1 and rd(u,MT+f['count'],2)==1 and
             rd(u,q+f['qhead'],2)==producer==1 and rd(u,q+f['qtail'],2)==consumer==0 and rd(u,q+52)==1 and
             ctrl==stores[0]==((len(raw)<<18)|(sz<<1)|1) and token==8192 and slot[off+f['fw_nbuf']]==1 and
             int.from_bytes(slot[off+f['fw_buf']:off+f['fw_buf']+4],'little')==dma and
             bytes(rv.mem_read(c.g.alias(dma),len(raw)))==raw and nodes,'Unowned TX descriptor, token or doorbell')
        # Resume the actual stopped coordinator for one observation loop. No
        # PREPARE/RELEASE request or consumed index is manufactured for this test.
        peer=s.wire.peer;wait=peer.gate['w1700k_cold_ring_irq_window']
        need(rv.reg_read(peer.rvpc)==wait and s.mem.run(wait,[wait])==wait and
             c.g.j.words(rv,c.g.j.STATE+20,8)==[1]*8 and not any(c.g.j.words(rv,c.g.j.STATE+52,13)) and
             s.mem.get32(0x1e900000+wed+12)==0 and s.call('token-still-pending',kernel['idr_find'],(ident,8192))==t,
             'Coordinator observation changed pending ownership')
        result=dict(bytes=len(raw),packet_sha256=sha256(raw).hexdigest(),token=token,tree_nodes=len(nodes),
                    descriptor_sha256=sha256(slot).hexdigest(),ctrl=ctrl,txwi_bytes=sz,actions=actions,
                    provider_index_register=wed,producer=producer,consumer=consumer,streaming_maps=len(maps),
                    synchronization=sync,linux_token_count=1,coordinator_still_parked=True,physical_tx=False,
                    completed=False,txfree=False,physical_drains=0,radio_commands=len(h.cmds))
        (s.out/'packet.json').write_text(json.dumps(result,indent=2)+'\n')
        print('Pending native TX1 token',token,'mapped bytes',len(raw),'no TXFREE observed',flush=True)
    except BaseException:
        (s.out/'packet-debug.json').write_text(json.dumps(dict(actions=actions,services=calls,sync=sync,
                maps=maps,retained=retained,owner_writes=stores,allocated_nodes=len(nodes),
                linux_queued=rd(u,q+52),linux_tokens=rd(u,MT+f['count'],2)))+'\n')
        raise
    finally:w.external=old
    if after_packet:
        after_packet(s,kernel,ident,t,qrow)
    else:
        if R5_TRIAL:pending_stop(s,kernel,ident,t,qrow)
        limited_refill(s,kernel,bh,ident,t)


def corrected_callee(s):
    """Execute only the exact linked r5 callee on this stopped parent-cohort owner."""
    p=Path(c.__file__).resolve().parents[3]/'.local/maintenance-disk-20261204/npu-hw-start/rro-fix-a'
    info=json.loads((p/'guard.json').read_bytes());body=(p/'guard.bin').read_bytes();u=s.u
    need(info['sha256']==sha256(body).hexdigest()=='1aa4744c5c05b6a38bb433f0eb23f2f4009ba9a49f56f434ca3d653824dadeca' and
         info['radio']=='8e50cc97accbfe3d17f866b3f1dc7c2c6c6b96e7189f564924460d8a18a4b67f' and
         info['entry']==0x17005260 and info['bytes']==len(body)==636 and info['io_admit']==s.h.sym['mt76_npu_io_admit'][0],
         'Wrong r5 side-by-side entry')
    base=info['entry']&~4095;need(not any(a<=base<=z for a,z,_ in u.mem_regions()),'Relocation page already owned')
    u.mem_map(base,4096,5);u.mem_write(info['entry'],body)
    ids=(8,10,11,12,13,17);rows={r['idx']:r for r in s.w.rows if r['idx'] in ids}
    def rings():return [[rd(u,BAR+rows[i]['bar']+v),rd(u,rows[i]['q']+52)] for i in ids for v in (0,8)]
    before=rings();masks=bytes(u.mem_read(MT+26968,16));added=len(s.w.napis);io=[];writes=[];rx=[]
    hooks=[s.hook('mt76_npu_io_admit',lambda:io.append(True)),s.hook('mt76_dma_rx_queue_init',lambda:rx.append(True)),
           u.hook_add(UC_HOOK_MEM_WRITE,lambda vm,op,a,n,v,x:writes.append([a,n,v]),begin=BAR,end=BAR+0xfffff)]
    try:
        rc=s.call('tx6p3-rro-start',info['entry'],(MT,))
        need(rc==0 and io==[True] and not writes and not rx and before==rings() and len(s.w.napis)==added and
             bytes(u.mem_read(MT+26968,16))==masks,'Unexpected r5 owner change')
    finally:
        for hook in hooks:u.hook_del(hook)
        u.mem_unmap(base,4096)
    (s.out/'corrected-rro.json').write_text(json.dumps(dict(module=info['radio'],entry_hash=info['sha256'],rc=rc,
          queue_ids=list(ids),credits=[r[0] for r in before[1::2]],native_irq_checks=len(io),bar_writes=len(writes),
          generic_refills=len(rx),napi_masks_unchanged=True,full_new_radio_boot=False))+'\n')


def pending_stop(s,kernel,identity,txwi,qrow):
    rv=s.rv;m=s.mem;state=c.g.j.STATE;before=bytes(rv.mem_read(state,104));c0=rv.context_save()
    slot=bytes(s.u.mem_read(qrow['desc'],208));serial=s.wire.pos;wait=rv.reg_read(s.wire.peer.rvpc);calls={}
    need(c.g.words(before)==tuple([1,0,0,0,0]+[1]*8+[0]*13),'Unexpected live barrier')
    try:
        for name,want in [('npu_barrier_workers_parked',1),('npu_barrier_reclaimable',0),('npu_barrier_prepare',0),
                          ('npu_barrier_release',0),('npu_barrier_arm',0)]:
            rv.context_restore(c0);sp=c.st.STACK_TOPS[0]-0x1800
            rv.reg_write(rr.UC_RISCV_REG_SP,sp);rv.reg_write(rr.UC_RISCV_REG_RA,c.st.RV_END)
            rv.reg_write(rr.UC_RISCV_REG_MSTATUS,rv.reg_read(rr.UC_RISCV_REG_MSTATUS)&~8)
            rv.reg_write(rr.UC_RISCV_REG_A0,state);rv.reg_write(rr.UC_RISCV_REG_A1,1)
            need(m.run(m.rv.symbols[name],[])==c.st.RV_END and rv.reg_read(rr.UC_RISCV_REG_SP)==sp,'Unbalanced '+name)
            calls[name]=rv.reg_read(rr.UC_RISCV_REG_A0)
            need(calls[name]==want and bytes(rv.mem_read(state,104))==before,'Modified barrier on unqualified drain')
    finally:rv.context_restore(c0)
    seen=[]
    hook=s.hook('airoha_npu_wlan_msg_send_session',lambda:seen.append([s.u.reg_read(x) for x in l.A[:3]]))
    try:rc=s.call('stop-pending',s.h.sym['mt7996_npu_hw_stop'][0],(MT,))
    finally:s.u.hook_del(hook)
    need(rc==-22 and seen==[[c.P,4,24]] and s.wire.pos==serial and rv.reg_read(s.wire.peer.rvpc)==wait and
         s.call('pending-after-stop',kernel['idr_find'],(identity,8192))==txwi and slot==bytes(s.u.mem_read(qrow['desc'],208))
         and slot==bytes(rv.mem_read(c.g.alias(qrow['dma']),208)),'Stop changed uncompleted TX ownership')
    (s.out/'pending-stop.json').write_text(json.dumps(dict(rc=rc,selector=4,api=24,new_wire=0,token=8192,retained=True,
           barrier=calls,physical_drains=0,reused=False,txfree=False))+'\n')


def limited_refill(s,kernel,bh,tx_tree=None,txwi=None):
    """Observe the genuine later RX caller with one available fragment on this COW owner."""
    h,w,u=s.h,s.w,s.u;row=next(r for r in w.rows if r['name']=='rro0')
    reg=BAR+row['bar'];q=row['q'];pool=w.pools[row['pool']];rx_tree=MT+16704
    before=[rd(u,reg+i*4) for i in range(4)];native=before[0]|0x20000000
    need(before[2]==1535 and before[0]!=row['dma'] and not pool['used'] and not rd(u,q+52) and
         not s.call('empty-rx-token',kernel['idr_find'],(rx_tree,0)),'Unexpected initial host/RV RRO state')
    def native_hash():return sha256(s.rv.mem_read(native,row['n']*16)).hexdigest()
    old_hash=native_hash();shadow=bytes(u.mem_read(row['desc'],16))
    save,starve=w.external,w.starve;cache_slot=h.cache128-4096+0x30;cache=rd(u,cache_slot,8)
    if not cache:cache=h.alloc(64);put(u,cache_slot,cache,8)
    asks=[];rxwis=[];kicks=[];stop=[];log=[]
    def service(name,v):
        a,b,d,e,flags=v[:5]
        if name=='page_pool_alloc_frag':
            need(a==row['pool'] and d==row['buf'] and len(asks)<2,'Unexpected refill fragment')
            asks.append(d)
            if len(asks)==1:
                need(not pool['va'],'RX page already prepared')
                pool['va'],pool['dma']=w.mem.stream(1)
            else:w.starve=('rro0',1)
        elif name=='__kmalloc_cache_noprof' and h.where(u.reg_read(l.A[30])-4).startswith('mt76_get_rxwi+'):
            need(a==cache and b==2336 and d==64 and not rxwis,'Unexpected RXWI cache request')
            va=h.alloc(d);rxwis.append(va);u.reg_write(l.A[0],va);u.reg_write(l.PC,u.reg_read(l.A[30]));return True
        elif name=='idr_alloc':
            need(a==rx_tree and rxwis==[b] and not d and e==rd(u,MT+16728,2) and flags==2080,'Incorrect RRO RX token owner')
            u.reg_write(l.PC,kernel['idr_alloc']);return True
        elif name=='__local_bh_enable_ip':return bh(b)
        return save(name,v)
    def frontier(*_):
        idx=u.reg_read(l.A[1]);log.append(idx)
        if idx==10:stop.append(idx);u.emu_stop()
    pc=h.sym['mt76_dma_rx_queue_init'][0]
    hit=u.hook_add(UC_HOOK_CODE,frontier,begin=pc,end=pc)
    trace=u.hook_add(UC_HOOK_MEM_WRITE,lambda vm,op,a,n,v,_:kicks.append((a,n,v)),begin=reg+8,end=reg+11)
    ctx=u.context_save();stage=h.stage_name;s.stage='credit-refill';h.stage_name='hardware-start-test';w.external=service
    try:
        u.reg_write(l.A[0],MT);u.reg_write(l.A[30],l.END);u.reg_write(l.SP,s.sp)
        u.emu_start(h.sym['mt7996_dma_rro_start'][0],l.END,count=1000000)
        need(log==[8,10] and stop==[10] and not h.lock,'RRO caller did not finish its first NAPI')
    finally:
        w.external=save;w.starve=starve;h.stage_name=stage;s.stage=None;u.context_restore(ctx);u.hook_del(hit);u.hook_del(trace)
    after=[rd(u,reg+i*4) for i in range(4)];frag=rd(u,row['desc']);unchanged=native_hash()==old_hash
    need(len(asks)==2 and pool['used']==1 and rd(u,q+52)==1 and after[:2]==before[:2] and
         before[2]==1535 and after[2]==1 and after[3]==before[3] and kicks==[(reg+8,4,1)] and unchanged and
         pool['dma']<=frag<pool['dma']+4096 and shadow!=bytes(u.mem_read(row['desc'],16)),'Different short refill ownership')
    if tx_tree is not None:need(s.call('tx-remains-held',kernel['idr_find'],(tx_tree,8192))==txwi,'Pending TX changed')
    if rxwis:need(s.call('rx-token-lookup',kernel['idr_find'],(rx_tree,0))==rxwis[0],'Missing RX token for shadow page')
    (s.out/'limited-refill.json').write_text(json.dumps(dict(qid=8,next_qid=10,native_base=before[0],
          retained_dma=row['dma'],indices_before=before,indices_after=after,visible_index_store=1,linux_pages=1,
          second_allocation_empty=True,linux_rx_tokens=len(rxwis),linux_descriptors_changed=True,
          native_descriptors_unchanged=unchanged,native_table_sha256=old_hash,tx_token_still_held=True if tx_tree is not None else None,
          physical=False))+'\n')
