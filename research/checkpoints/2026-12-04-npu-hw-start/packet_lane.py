"""Publish one ordinary synthetic data frame and interrogate the real kernel token tree."""
from collections import Counter
from hashlib import sha256
import json
import struct

from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
import constructor as c
from bus import DMA_DEV,meta

l,rd,put,need,MT=c.l,c.rd,c.put,c.need,c.MT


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


def exercise(s):
    h,w,u,rv=s.h,s.w,s.u,s.rv;doc=json.loads((s.out/'packet-layout.json').read_bytes());f=doc['fields']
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
        if name.startswith('dma_sync_single_for_'):
            need(a==DMA_DEV and b in maps and k==maps[b][1] and d==1,'Incorrect packet DMA sync')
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
    finally:w.external=old
