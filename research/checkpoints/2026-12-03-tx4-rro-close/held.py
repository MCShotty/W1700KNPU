"""Keep one real Linux IDR mapping live while the checked provider detaches."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import tempfile

from unicorn import UC_HOOK_CODE
import host_close as hc
import cases as tx
import linux_return as linux
import host as submit
import peer as outgoing
import return_peer as returning

g,l,fw=hc.g,hc.l,hc.fw
need=g.need


class JointReturn(returning.ReturnPeer):
    stop_stage='retained'
    def __init__(self,session,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.session=session;self.cpu=session.u;self.hot=False

    def fixtures(self,defaults):
        need(defaults[-1]==self.session.packet,'Unexpected warm-fixture return sentinel')
        return (*defaults[:-1],0x45900000)

    def attach(self,addr,n,perm):
        if addr in (g.j.CODE,g.j.DATA):
            need(any(lo==addr and hi>=addr+(len(self.code) if addr==g.j.CODE else len(self.data))-1
                     for lo,hi,_ in self.cpu.mem_regions()),'Missing published firmware')
            return
        self.cpu.mem_map(addr,n,perm)

    def begin_hot(self):
        need(not self.hot and not self.session.calls,'Wrong TXFREE starting state')
        self.hot=True
        self.cpu.emu_start(g.j.CODE+0x18,g.j.CODE+0x20,count=2)

    def receive(self,*args,**kwargs):
        try:return super().receive(*args,**kwargs,joint=self)
        finally:self.hot=False

    def owners(self):
        spans=[(returning.PRIVATE,8192),(returning.HOST_RING,512*24),(returning.PENDING,12),
               (returning.PACKET,0x8000),(g.j.STATE,104),(g.ADM,44)]
        return [bytes(self.cpu.mem_read(a,n)) for a,n in spans]


def share(src,dst,a,n,*,replace=False):
    # The submit and teardown linkers have different text addresses. Both CPUs
    # use the very same backing and virtual addresses for these live objects.
    n=(n+4095)&~4095
    memory=ct.create_string_buffer(bytes(src.mem_read(a,n)),n)
    src.mem_unmap(a,n);src.mem_map_ptr(a,n,3,ct.addressof(memory))
    if replace:dst.mem_unmap(a,n)
    dst.mem_map_ptr(a,n,3,ct.addressof(memory))
    return memory


class Detach:
    def __init__(self,host):
        self.host=host;self.u=host.u;self.events=[]

    def external(self,n,args):
        h=self.host;u=self.u;a,b,c=args
        if n in ('mt76_unregister_device','mt76_free_device','mt76_napi_cleanup','mt76_npu_shutdown_irqs'):
            need(a==l.MT,'Wrong radio detach device');u.reg_write(l.PC,h.sym[n][0]);return True
        if n=='airoha_npu_put':
            need(a==l.P and not h.lock and l.rd(u,l.MT+26824,8)==0,'Provider reference before unlink')
            self.events.append(n);u.reg_write(l.PC,h.sym[n][0]);return True
        if n=='synchronize_rcu':
            if not h.lock:
                need(l.rd(u,hc.RESET+108,1) and l.rd(u,l.MT+26824,8)==l.P,'Wrong reset-owner grace period')
                n='reset-synchronize_rcu'
            else:need(h.lock==[l.MT+2200] and not l.rd(u,l.MT+26824,8),'Provider RCU join before unlink')
        elif n=='disable_work_sync':need(l.MT<a<l.MT+65536,'Wrong radio work item')
        elif n=='disable_delayed_work_sync':need(submit.PHY<=a<submit.PHY+4096,'Wrong radio delayed work')
        elif n=='tasklet_kill':need(a==l.MT+13320,'Wrong ingress tasklet')
        elif n=='skb_queue_purge_reason':
            need(a==l.MT+0x918 and l.rd(u,a+16)==0 and l.rd(u,a,8)==a,'Nonempty MCU response fixture')
        elif n=='_dev_warn':
            message=b'holding NPU packet DMA pending retirement proof\n'
            need(a==hc.EP and bytes(u.mem_read(b,len(message)))==message,
                 'Unexpected detach warning')
        elif n=='devm_free_irq':
            need(a==hc.EP and b in (70,71) and c==linux.RXQ+(b-70)*128,'Wrong IRQ removal')
        elif n=='module_put':need(a!=0 and not h.lock,'Bad provider module release')
        elif n=='put_device':need(a==hc.EP+4096 and not h.lock,'Bad provider reference release')
        elif n=='page_pool_disable_direct_recycling':need(a==linux.POOL,'Wrong page pool')
        elif n in ('_find_next_bit','_find_first_bit'):
            size=b;start=0 if n=='_find_first_bit' else c
            need(size<=128 and start<=size,'Unexpected NAPI mask geometry')
            value=int.from_bytes(u.mem_read(a,(size+7)//8),'little')>>start
            result=min(size,start+(value&-value).bit_length()-1) if value else size
            u.reg_write(l.A[0],result);u.reg_write(l.PC,u.reg_read(l.A[30]));return True
        else:return False
        self.events.append(n);u.reg_write(l.A[0],0);u.reg_write(l.PC,u.reg_read(l.A[30]));return True

    def arm(self,source):
        u=self.u
        need(l.MT==submit.DEV and linux.PROVIDER==l.P,'Mismatched device identity')
        self.backing={addr:share(source,u,addr,sz,replace=addr==l.MT) for addr,sz in (
            (l.MT,65536),(submit.DRIVER,4096),(submit.CACHE-4096,8192),(submit.SKB,4096),
            (submit.BODY,0x4000),(linux.k.NODES,65536),(submit.Q,4096),(submit.ENTRIES,0xa000),
            (submit.RING,512*208),(linux.RING,512*24),(linux.ENTRIES,0x5000),(linux.PAGE,514*4096),
            (linux.POOL,4096),(linux.NETDEV,4096),(linux.RESERVED,4096),(submit.DMA,4096),
            (submit.PHY,4096),(submit.BUS,4096),(submit.HW,4096),(submit.OPS,4096))}
        need(l.rd(u,l.MT+26824,8)==l.P and l.rd(u,linux.HOLD,1)==1,'Original radio did not retain this provider')
        l.put(u,l.MT+2272,hc.EP,8);l.put(u,l.P,hc.EP+4096,8)
        l.put(u,l.MT+27248,l.MT+27648,8);l.put(u,l.MT+27648,submit.PHY,8)
        for off in (0,8):l.put(u,l.MT+0x918+off,l.MT+0x918,8)
        l.put(u,l.MT+43736,hc.RESET,8);l.put(u,l.MT+0xb000+794,1,1)
        for head,node in [(hc.RESET+40,hc.RESET+256),(hc.RESET+56,hc.RESET+384)]:
            for off in (0,8):l.put(u,head+off,node,8);l.put(u,node+off,head,8)
        ops=linux.raw_ops(l.WIFI);u.mem_write(submit.DRIVER,ops[:4])
        need(l.rd(u,submit.DRIVER)&256,'Not the selected MT7996 NAPI lifetime')
        u.mem_map(linux.IRQ_STUB,4096)
        for off,(name,field) in linux.IRQ_CALLS.items():
            addr=linux.IRQ_STUB+off;l.put(u,l.P+field,addr,8)
            def irq(cpu,pc,sz,_,action=name):
                p,q,v=[cpu.reg_read(r) for r in l.A[:3]]
                need(p==l.P and q in (0,1) and action in ('mask','read','ack'),'Unexpected IRQ operation')
                if action=='read':l.put(cpu,v,0)
                if action=='ack':need(v==0,'Wrong masked IRQ snapshot')
                self.events.append('irq-'+action);cpu.reg_write(l.A[0],0);cpu.reg_write(l.PC,cpu.reg_read(l.A[30]))
            u.hook_add(UC_HOOK_CODE,irq,begin=addr,end=addr)
        pci=linux.IRQ_STUB+32;l.put(u,submit.BUS+8,pci,8)
        def mask(cpu,*_):
            a,b,c=[cpu.reg_read(reg) for reg in l.A[:3]]
            need(a==l.MT and b==0xd4204 and c==0,f'Wrong PCI mask write: {b:#x}')
            self.events.append('pci-mask');cpu.reg_write(l.PC,cpu.reg_read(l.A[30]))
        u.hook_add(UC_HOOK_CODE,mask,begin=pci,end=pci)
        for name in ('mt7996_cleanup_device','mt7996_npu_rro_reset_close','mt7996_npu_rro_reset_join',
                     'mt7996_tx_token_put','mt7996_dma_cleanup','mt76_free_device','mt76_npu_deinit',
                     'mt76_npu_shutdown_irqs','mt76_napi_cleanup','mt76_npu_queue_cleanup'):
            addr=self.host.sym[name][0]
            u.hook_add(UC_HOOK_CODE,lambda cpu,pc,sz,_,n=name:self.events.append(n),begin=addr,end=addr)
        self.host.lifecycle=self


def run(provider,pin,case):
    plan,journal,broker,rows=fw.live()
    with tempfile.TemporaryDirectory() as folder:
        elfs,hooks=l.make(Path(folder),provider,pin);h=hc.Host(elfs,hooks,plan)
        h.initialize(rows,g.source_trace())
        h.case=case;h.peer=fw.Firmware(plan,broker)
        images,geom,kernel,_,_=tx.drivers()
        reset=json.loads(g.j.checked(g.j.RET/'RESET.json',g.j.RESET))
        manifest=json.loads(g.j.checked(fw.BASE/'manifest.json',reset['selected_manifest']))
        pins=tuple(manifest[n]['sha256'] for n in ('code','data'))
        rx=JointReturn(h.peer,fw.BASE,pins=pins,manifest_pin=reset['selected_manifest'],retry=True)
        txp=outgoing.Peer(fw.BASE,pins=pins,manifest_pin=reset['selected_manifest'])
        live=linux.ReturnPath(kernel,geom,rx,busy=True,stop_at_reset=True)
        _,row=submit.enqueue(images,npu=True,group=1,length=4096,mac=False,coherent=False,token=8194,
                    fixed=True,dma_addr=submit.BUFFER,mapping_owner=True,complete=txp.run,return_path=live)
        v=live.vm;need(row['returned']['tx_mapping_still_owned'] and live.owner(8194)==submit.CACHE,'Missing live TX')
        f_before=rx.owners()
        need(h.peer.journal()==journal and l.rd(rx.cpu,returning.PRIVATE+511*12)!=0xffffffff and
             l.rd(rx.cpu,returning.PRIVATE+511*12+10,1)!=0,'No queued firmware notification before CLOSE')
        d=Detach(h);d.arm(v);u=h.u
        def witness():
            return (live.owner(8194),l.rd(u,submit.CACHE+24,8),l.rd(u,submit.CACHE+34,2),
                    l.rd(u,submit.CACHE+36),bytes(u.mem_read(linux.RING,512*24)),
                    bytes(u.mem_read(linux.k.NODES,65536)))
        before=witness()
        need(before[:4]==(submit.CACHE,submit.SKB,4096,submit.BUFFER),'Wrong real cache/SKB/DMA owner')
        h.call('mt7996_unregister_device',l.MT)
        after=witness()
        need(f_before==rx.owners() and before==after and l.rd(v,l.MT+26824,8)==l.rd(u,l.MT+26824,8)==0 and l.rd(v,linux.HOLD,1)==1
             and l.rd(u,l.MT+27245,1)==1 and l.rd(u,l.LIFE+2312,8)==l.OWNER,'Free-device dropped held ownership')
        need(d.events.count('mt76_free_device')==d.events.count('mt7996_cleanup_device')==d.events.count('_dev_warn')==1 and
             d.events.count('mt7996_npu_rro_reset_join')==1 and l.rd(u,hc.RESET+110,1)==1 and
             d.events.count('mt76_npu_deinit')==1 and d.events.count('mt76_napi_cleanup')==3 and
             d.events.count('mt76_npu_shutdown_irqs')==3 and not {'mt7996_tx_token_put','mt7996_dma_cleanup','mt76_npu_queue_cleanup'}&set(d.events) and
             [x for x in d.events if x in ('synchronize_rcu','airoha_npu_put','module_put','put_device')]==
             ['synchronize_rcu','airoha_npu_put','module_put','put_device'],'Unexpected detach order')
        need(h.close_calls['airoha_npu_wlan_rro_close_session']==1 and h.close_calls['mt76_npu_rro_close']==0
             and h.doorbell==1 and h.peer.retirements==1,'Deinit did not deliver CLOSE via the provider')
        wanted=0 if case=='normal' else -5
        need(hc.s32(l.rd(u,hc.ERR))==wanted and g.words(h.peer.journal()[:60])[9:]==(0,)*6,
             'Deinit hid a firmware error or granted a physical drain')
        return dict(case=case,token=8194,bytes=4096,doorbells=h.doorbell,accepted_status_reads=h.readbacks,
                    provider_error=wanted,ring_sha256=fw.sha(before[4]),idr_nodes_sha256=fw.sha(before[5]),
                    same_rv32_broker_and_queue=True,private_ring_sha256=fw.sha(f_before[0]),
                    firmware_host_ring_sha256=fw.sha(f_before[1]),
                    retained_skb=True,hold=True,provider_unlinked=True,queue_cleanup=False,unmaps=0,
                    reset_errno=row['returned']['reset_errno'],events=d.events,hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('provider',type=Path);p.add_argument('pin')
    p.add_argument('case',choices=['normal','reply-lost']);a=p.parse_args()
    print(json.dumps(run(a.provider,a.pin,a.case),indent=2))
