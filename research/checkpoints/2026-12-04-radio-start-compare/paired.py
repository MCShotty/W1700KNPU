"""Continue the checked primary PCI probe with a separately probed, matched companion."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PRE = HERE.parent/'2026-12-04-radio-ready-unwind'
sys.path.insert(0,str(PRE))
from unwind import ProviderTransport, Unwind, Stream, EP, MT, IRQ, PDEV, ID, P, LIFE, _dma, digest, g, hc, l, need, put, rd, selected, selected_asset
from pci_owner import BAR, BUS
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ, UC_MEM_READ
from witness import verify_poll

BASE = _dma.Host
P2 = 0x42600000
EP2,BUS2,ID2,MAP2,HIF,LINK = P2+0xc8,P2+0x2000,P2+0x3000,P2+0x4000,P2+0x5000,P2+0x6000
BAR2,IRQ2,RECOG,READY = 0x21000000,48,0xd7090,0xe00f0


class PairHost(BASE):
    def __init__(self,elfs,hooks,*args,**kwargs):
        super().__init__(elfs,hooks,*args,**kwargs)
        u=self.u;u.mem_map(P2,0x8000);u.mem_map(BAR2,0x100000)
        with elfs[2].open('rb') as f:
            sy=l.ELFFile(f).get_section_by_name('.symtab')
            driver=sy.get_symbol_by_name('mt7996_hif_driver')[0]['st_value']
        for addr,v,n in ((P2+16,BUS2,8),(P2+60,0x14c3,2),(P2+62,0x7991,2),
                         (P2+916,IRQ2,4),(P2+920,BAR2,8),(P2+928,BAR2+0xfffff,8),(P2+944,0x200,8),
                         (BUS+216,1,1),(BUS2+216,1,1),(BUS2+220,2,4),
                         (ID2,0x14c3,4),(ID2+4,0x7991,4),(MAP2,BAR2,8),
                         (EP2+80,ID2+128,8),(EP2+104,driver+0x68,8)):
            put(u,addr,v,n)
        u.mem_write(ID2+128,b'0002:01:00.0\0')
        self.hif_actions=[];self.recognition=[];self.cmds=[];self.packets=[];self.own=[];self.radio=False
        def rec(cpu,op,a,n,v,_):
            need(n==4,'Invalid recognition width')
            if op==UC_MEM_READ:self.recognition.append(['read',rd(u,a)])
            else:
                need(a==BAR+RECOG and v==0x80000001,'Wrong recognition token')
                self.recognition.append(['write',v]);put(u,BAR2+RECOG,v)
        u.hook_add(UC_HOOK_MEM_WRITE,rec,begin=BAR+RECOG,end=BAR+RECOG+3)
        u.hook_add(UC_HOOK_MEM_READ,rec,begin=BAR2+RECOG,end=BAR2+RECOG+3)
        def hook(name, fn):
            a=self.sym[name][0];u.hook_add(UC_HOOK_CODE,fn,begin=a,end=a)
        hook('mt7996_mcu_init',lambda *_: setattr(self,'radio',True))
        def regs(cpu,op,addr,n,v,_):
            if self.radio and addr-BAR in (0xe0010,0xe0014,0xe0020,0xe0024,READY):
                need(n==4 and (addr!=BAR+READY or op==UC_MEM_READ),'Unexpected radio-state store')
                self.own.append(['read' if op==UC_MEM_READ else 'write',addr-BAR,rd(u,addr) if op==UC_MEM_READ else v])
        u.hook_add(UC_HOOK_MEM_WRITE|UC_HOOK_MEM_READ,regs,begin=BAR,end=BAR+0xfffff)
        def send(*_):
            a,cmd,ptr,n,wait,reply=[u.reg_read(x) for x in l.A[:6]]
            need(self.radio and a==MT and 0<n<=4096 and wait in (0,1) and not reply,'Unexpected radio transmit')
            self.cmds.append([cmd,bool(wait),n,sha256(u.mem_read(ptr,n)).hexdigest()])
        def queue(*_):
            if not self.radio:return
            a,q,skb=[u.reg_read(x) for x in l.A[:3]]
            need(len(self.cmds)==len(self.packets)+1 and a==MT,'Unmatched queue submission')
            cmd,wait,size,payload=self.cmds[-1]
            obj=next(r for r in self.queue_fixture.rows if r['q']==q)
            n=rd(u,skb+112);ptr=rd(u,skb+200,8)
            need(obj['name']==('download' if cmd==0xee else 'wm') and n==size+(0 if cmd==0xee else 64)
                 and sha256(u.mem_read(ptr+n-size,size)).hexdigest()==payload,'Native queued data differs')
            self.packets.append([cmd,wait,n,sha256(u.mem_read(ptr,n)).hexdigest()])
        hook('mt76_mcu_send_and_get_msg',send);hook('mt76_dma_tx_queue_skb_raw',queue)

    def external(self,name,args):
        u=self.u;a,b,c,d,e,f,k=[u.reg_read(x) for x in l.A[:7]]
        if name in ('pcim_enable_device','pcim_iomap_regions','pci_set_master','pcim_iomap_table') and a==P2:
            if name=='pcim_iomap_regions':need((b,c)==(1,ID2+128),'Wrong companion BAR request')
            val=MAP2 if name=='pcim_iomap_table' else 0
        elif name in ('dma_set_mask','dma_set_coherent_mask') and a==EP2:
            need(b==(1<<(36 if name=='dma_set_mask' else 32))-1,'Wrong companion DMA mask');val=0
        elif name=='pcie_capability_read_word' and a==P2:
            need(b==16,'Wrong ASPM capability');put(u,c,0,2);val=0
        elif name=='devm_kmalloc' and a==EP2:
            need(32<=b<=64 and not rd(u,EP2+120,8),'Duplicate companion allocation');val=HIF
        elif name=='pcie_bandwidth_available' and a==P2:
            need(not b and HIF<=c<HIF+64 and HIF<=d<HIF+64,'Wrong negotiated bandwidth destination')
            put(u,c,0x15);put(u,d,1);val=4000
        elif name=='pci_dev_present':
            need(rd(u,a)==0x14c3 and rd(u,a+4)==0x7991,'Wrong secondary device match');val=1
        elif name=='get_device' and a==EP2:
            need(self.recognition==[['write',0x80000001],['read',0x80000001]],'Supplier acquired before recognition')
            val=EP2
        elif name=='device_link_add' and (a,b)==(EP,EP2):
            need(c==2 and rd(u,EP2+120,8)==HIF,'Wrong managed supplier link');put(u,LINK+760,2);val=LINK
        elif name=='pci_dev_get' and a==P2:
            need(rd(u,MT+27244,1)==1,'Companion was not retained with the DMA hold');val=P2
        elif name=='pci_alloc_irq_vectors' and a==P2:
            need((b,c,d)==(1,1,7),'Wrong companion vector allocation');val=1
        elif name=='devm_request_threaded_irq' and b==IRQ2:
            need((a,c,d,e,k)==(EP,self.sym['mt7996_irq_handler'][0],0,0x200080,MT),'Wrong companion IRQ owner')
            val=0
        else:return super().external(name,args)
        self.hif_actions.append(name); self.kcalls[name]+=1
        u.reg_write(l.A[0],val);u.reg_write(l.PC,u.reg_read(l.A[30]));return True

    def execute(self):
        u=self.u
        for reg,value in zip(l.A,(P2,ID2)):u.reg_write(reg,value)
        u.reg_write(l.SP,hc.SPTOP);u.reg_write(l.A[30],l.END)
        u.emu_start(self.sym['mt7996_pci_probe'][0],l.END,count=1200000)
        need(u.reg_read(l.PC)==l.END and u.reg_read(l.SP)==hc.SPTOP and not u.reg_read(l.A[0]) and
             rd(u,EP2+120,8)==HIF and rd(u,HIF+16,8)==EP2 and rd(u,HIF+24,8)==BAR2,
             'The real companion probe did not publish its own object')
        return super().execute()


class Paired(Unwind):
    def service(self,name,v):
        if not self.unwinding:return super().service(name,v)
        a,b,c=v[:3];caller=self.host.where(self.u.reg_read(l.A[30])-4).split('+')[0]
        if name=='devm_free_irq' and b==IRQ2:
            need((a,c)==(EP,MT) and IRQ2 in self.irqs and IRQ in self.irqs and caller=='mt7996_pci_shutdown_irqs',
                 'Wrong companion IRQ release')
            self.irqs.remove(IRQ2)
        elif name=='pci_free_irq_vectors' and a==P2:
            need(not self.irqs and caller=='mt7996_pci_probe','Freeing active secondary vector')
        elif name=='put_device' and a==EP2:
            need(caller=='mt7996_pci_probe' and self.call_counts()['pci_free_irq_vectors']==2,
                 'Wrong matched companion reference release')
        elif name=='dev_err_probe' and a==EP2:
            need(caller=='mt7996_pci_probe' and hc.s32(b)==-16 and
                 bytes(self.u.mem_read(c,36)).startswith(b'NPU DMA retirement is still pending'),
                 'Companion refused for unrelated reason')
            self.calls.append((name,caller));return -16
        else:return super().service(name,v)
        self.calls.append((name,caller));return 0

    def call_counts(self):return Counter(k for k,_ in self.calls)

    def finish(self):
        result=Stream.result(self,'chain')
        h,u=self.host,self.u
        need(self.stage=='ready-wait' and self.ready['reads']==[1] and len(h.cmds)==len(h.packets)==867
             and h.recognition==[['write',0x80000001],['read',0x80000001],['read',0x80000001]],
             'Wrong radio or matched PCI prefix')
        geometry={r['name']:r['bar'] for r in self.w.rows}
        routing={hex(b):rd(u,BAR+b) for b in (0xd7030,0xd4154,0xd7500,0xd7508)}
        need(int(routing['0xd7030'])&0x700001==0x100001 and routing['0xd4154']&8 and
             routing['0xd7500']&31==20 and rd(u,HIF+32)==IRQ2, 'Wrong native dual-HIF DMA routing')
        pairs=Counter(h.hif_actions)
        need(all(pairs[n]==1 for n in ('get_device','device_link_add','pci_dev_get','pci_alloc_irq_vectors',
                                        'devm_request_threaded_irq')), 'Missing companion resource ownership')
        self.irqs={IRQ,IRQ2,*self.w.irqs};self.detached=set();self.removed=set();self.native.clear()
        self.unwinding=True;before=self.owners();nwire=len(h.wires)
        start,size=h.sym['____mt76_poll_msec'];fp=u.reg_read(l.A[29])
        need(fp==u.reg_read(l.SP) and l.STACK<=fp<hc.SPTOP and start<=u.reg_read(l.A[30])-4<start+size,
             'Not at the original poll sleep')
        site=rd(u,fp+8,8);op=rd(u,site-4);d=(op&0x3ffffff)-((1<<26) if op&(1<<25) else 0)
        need(op>>26==0x25 and site-4+4*d==start and h.where(site).startswith('mt7996_mcu_init_firmware+'),
             'Unexpected poll caller')
        u.hook_add(UC_HOOK_CODE,lambda *_:self.poll_events.append(['poll_return',u.reg_read(l.A[0])]),begin=site,end=site)
        for name in ('mt7996_cleanup_device','mt76_free_device','mt76_npu_deinit','airoha_npu_wlan_rro_close_session',
                     'mt7996_dma_cleanup','mt7996_tx_token_put','mt76_npu_queue_cleanup','mt76_register_device'):
            addr=h.sym[name][0];u.hook_add(UC_HOOK_CODE,lambda *_,n=name:self.native.append(n),begin=addr,end=addr)
        try:u.emu_start(u.reg_read(l.PC),l.END,count=12000000)
        except Exception:
            print('Paired unwind at',h.where(u.reg_read(l.PC)),'caller',h.where(u.reg_read(l.A[30])-4),
                  'recent services',self.calls[-6:],flush=True);raise
        rc=hc.s32(u.reg_read(l.A[0]));stats=self.call_counts()
        need(u.reg_read(l.PC)==l.END and u.reg_read(l.SP)==hc.SPTOP and self.observed_rc==rc==-5
             and not h.lock and not self.irqs and stats['devm_free_irq']==4 and stats['pci_free_irq_vectors']==2
             and before==self.owners() and self.detached==self.w.pools.keys() and self.removed==self.w.napis.keys()
             and rd(u,MT+27245,1) and len(h.wires)==nwire==23 and self.native==['mt7996_cleanup_device',
             'mt76_free_device','mt76_npu_deinit','airoha_npu_wlan_rro_close_session'], 'Incomplete paired unwind')
        reprob=[]
        for dev,ids in ((PDEV,ID),(P2,ID2)):
            prior=Counter(h.kcalls)
            u.reg_write(l.A[0],dev);u.reg_write(l.A[1],ids);u.reg_write(l.A[30],l.END)
            u.emu_start(h.sym['mt7996_pci_probe'][0],l.END,count=100000)
            delta=h.kcalls-prior;ret=hc.s32(u.reg_read(l.A[0]))
            need(ret==-16 and u.reg_read(l.PC)==l.END and u.reg_read(l.SP)==hc.SPTOP and not h.lock and
                 delta==Counter(mutex_lock=1,mutex_unlock=1,dev_err_probe=1) and self.owners()==before,
                 'Retained primary or secondary identity was enabled')
            reprob.append(ret)
        return dict(pci_error=rc,reprobes=reprob,hold=before,poll=verify_poll(self.poll_events,mask=7,target=7,
                    timeout_ms=1000,tick_ms=10),routing=routing,geometry=geometry,recognition=h.recognition,
                    provider_callbacks=len(self.transport.provider_table),hif_calls=h.hif_actions,ingress=dict(stats),
                    commands=h.cmds,packets=h.packets,radio_access=h.own,transfer=result['witness'],
                    files={k:v['sha256'] for k,v in result['files'].items()},hardware=False,physical_drain=False)


def run(out,diagnostic):
    raw,asset=selected_asset(_dma.cold.ROOT,g.S)
    old,host=_dma.cohort,_dma.Host
    try:
        _dma.cohort,_dma.Host=selected,PairHost
        _dma.run(out,diagnostic,'mcu-wait',on_radio_wait=lambda w,*_:Paired(w,raw,asset).finish(),
                 mcu_factory=ProviderTransport)
    finally:_dma.cohort,_dma.Host=old,host


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('out',type=Path)
    p.add_argument('--diagnostic',type=Path);a=p.parse_args()
    if a.diagnostic:need(digest(a.diagnostic)=='04a72fe99c0e52b68c6666f8403d04b906eaa791cdef3b2ca01e75d51e885fa9',
                         'Wrong diagnostic transcript')
    run(a.out,a.diagnostic)
