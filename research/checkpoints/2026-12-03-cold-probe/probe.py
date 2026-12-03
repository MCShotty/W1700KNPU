"""Run the native checked NPU probe lane against a published RV32 pair."""
import argparse
from functools import partial
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

from probe_arm import Probe, cold, l, hc, g, need, MT, P, LIFE
from test_firmware_mailbox_dispatch import MBOX
from unicorn import riscv_const as rv

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'2026-12-03-r38728-live-owner'))
from full_activation import LOCK,EXPORT
SELECTED_LOCK='0aaa2a6921a5953ab0f4519520615fe9dfeb98e8c17ec502c9a135fac7e7c53a'
REG=(0x1ec0d0a0,0x1ec0d0a4,0x1ec0d0b0,0x1ec0d0b4,0x1ec0d180,0x1ec0d190)


class Peer:
    rvpc=rv.UC_RISCV_REG_PC
    def __init__(self,code,data,request,candidate):
        h,_,files,_=g.j.raw.load(cold.PAIR,factory=partial(g.j.Joint,request=request),published=(code,data))
        self.gate=g.j.raw.image.symbols(files['cold-rings']) if candidate else None
        self.h=h;self.request=request;self.events=[];self.fw_status_masks=[]
        h.hart=0;h.cpu.context_restore(h.fresh)
        need(h.reset()==0x8400420a and h.get32(g.j.STATE)==1,'Missing fresh native reset')
        need(not any(self.rings()),'Firmware starts with populated rings')

    def rings(self):return [self.h.get32(a) for a in REG]

    def wire(self,serial,wire):
        h=self.h;w=list(g.words(wire));h.put32(MBOX+0x38,serial)
        r=h.message(w,length=len(wire),flags=1,address=self.request)
        if len(wire)==12:
            need(w==g.j.raw.composition.native.sequence()[len(self.events)] and r['words']==w and
                 len(r['callbacks'])==1,'Unexpected native bootstrap delivery')
            self.events.append(w)
            if w[1]==32:
                need(h.run(h.cpu.reg_read(rv.UC_RISCV_REG_PC),[0x8400e330])==0x8400e330 and
                     h.clear_count==0x7000,'Missing original coherent clear')
        if len(wire)==80 and w[1]==0 and w[5]==3:self.fw_status_masks.append(r['words'][11])
        return r['flags'],struct.pack('<'+'I'*len(r['words']),*r['words'])

    def tick(self,n):
        h=self.h
        if n==1:
            need(len(self.events)==6 and h.run(h.cpu.reg_read(rv.UC_RISCV_REG_PC),[0x8400d1d4])==0x8400d1d4
                 and h.l2_writes*4==0x40000,'Missing original L2 clear')
            h.l2_clear_active=False
            stop=self.gate['w1700k_cold_ring_irq_window'] if self.gate else 0x8400f836
            need(h.run(0x8400d1d4,[stop])==stop,'Did not enter selected ring wait')
            print('Coordinator wait PC',hex(stop),'parked',h.get32(g.j.STATE+20),flush=True)
            h.contexts[0]=h.cpu.context_save()
            for hart in range(1,8):h.worker(hart)
            h.on_core0()
        pc=h.cpu.reg_read(rv.UC_RISCV_REG_PC)
        stop=self.gate['w1700k_cold_ring_irq_window'] if self.gate else 0x8400f836
        need(pc==stop and not any(self.rings()) and h.run(pc,[pc])==pc and
             h.get32(g.j.STATE+20)==int(bool(self.gate)),'Unexpected register or coordinator owner')
        if self.gate:
            need(h.cpu.reg_read(rv.UC_RISCV_REG_MSTATUS)&8 and not h.get32(0x3e904708) and
                 not h.get32(0x3e90472c),'Closed wait cannot service IRQs or signalled native readiness')


def run(candidate=None):
    parent=json.loads(g.j.checked(g.S/'dec03-3e26-tx5p1/firmware/source-lock.json',LOCK))
    selected=json.loads(g.j.checked(cold.ROOT/'firmware/source-lock.json',SELECTED_LOCK))
    receipt=json.loads(g.j.checked(HERE.parent/'2026-12-03-openwrt-ft-sync/EVIDENCE.json',EXPORT))
    for key in ('board','kernel','mt76','component_sources','feeds','luci','official_openwrt_integrated'):
        need(parent[key]==selected[key],'Changed probe source cohort: '+key)
    apk=receipt['native_package']['archive_sha256']
    folder=cold.PUB if not candidate else g.S/'dec03-r38728-cold-probe'/candidate[0]/'publication/gate-loader'
    pub=json.loads(g.j.checked(folder/'result.json',candidate[2] if candidate else cold.LOADER))
    manifest=json.loads(g.j.checked(cold.PAIR/'manifest.json',candidate[1] if candidate else cold.MANIFEST))
    pins=(selected if candidate else parent)['checked_npu_pair']
    need(all(manifest[k]['sha256']==v for k,v in pins.items()),'Pair does not match its own selected lock')
    need(pub['passed'] and len(pub['cases'])==60 and len(pub['rejected_mutants'])==8,'Unqualified loader')
    code,data=[g.j.checked(folder/'nominal'/n,pub['publication_output'][n]) for n in ('CODE-copied.bin','DATA-published.bin')]
    need(pub['publication_output']['CODE-copied.bin']==manifest['code']['sha256'] and
         manifest['data']['sha256'] in pub['inputs'].values(),'Wrong loader input pair')
    plan=list(struct.iter_unpack('<II',data[0x6300:0x6330]));identity=struct.unpack_from('<Q',data,0x63a0)[0]
    ppin=json.loads(g.j.checked(cold.i.BUILD/'result.json',cold.i.KRESULT))['builds']['corrected']['ko_sha256']
    with tempfile.TemporaryDirectory() as temp:
        elfs,hooks=l.make(Path(temp),cold.i.BUILD/'corrected/airoha_npu.ko',ppin)
        peer=Peer(code,data,plan[-1][0],candidate);arm=Probe(elfs,hooks,plan,identity,peer)
        result=arm.invoke()
        print('Native probe returned:',result,'sleeps',arm.sleeps,'wires',len(arm.wires),flush=True)
        host_error=hc.s32(l.rd(arm.u,P+1468))
        ops=[w['op'] for w in arm.wires if w['serial'] is not None]
        parked=g.j.words(peer.h.cpu,g.j.STATE+20,8)
        endpoint=l.rd(arm.u,LIFE+2256,8);attached=l.rd(arm.u,MT+26824,8)
        need(arm.delays==60 and not arm.functions['mt76_dma_alloc_queue'] and not any(peer.rings()),'Unexpected early queue install')
        if candidate:
            need(result==host_error==0 and arm.sleeps==1 and ops==[0,1,2,3] and peer.fw_status_masks==[255]
                 and parked==[1]*8 and arm.functions['airoha_npu_wlan_bind_endpoint_session']==1
                 and attached==P and endpoint==hc.EP and l.rd(arm.u,LIFE+2292,1)==1 and
                 [w['op'] for w in arm.wires if w['bytes']==80 and w['serial'] is None]==[1,1],
                 'Checked Linux endpoint did not bind with empty registers: '+repr((result,ops,parked,host_error,endpoint)))
        else:
            need(result==-110 and arm.sleeps==100 and ops==[0,1,2]+[3]*100 and
                 peer.fw_status_masks==[254]*100 and parked==[0]+[1]*7 and
                 not arm.functions['airoha_npu_wlan_bind_endpoint_session'] and not attached and not endpoint and host_error==-110,
                 'The compiled host did not exhibit the predicted ring-order boundary: '+repr((result,ops[:10],parked,host_error)))
        attached_rx=None
        if candidate:
            import attached_rx as rx
            attached_rx=rx.run(arm,peer)
        return dict(source_lock=SELECTED_LOCK if candidate else LOCK,parent_package=apk,manifest=candidate[1] if candidate else cold.MANIFEST,
                    loader=candidate[2] if candidate else cold.LOADER,code=hashlib.sha256(code).hexdigest(),provider=ppin,radio=l.RADIO_PIN,
                    result=result,sleeps=arm.sleeps,delays=arm.delays,functions=dict(arm.functions),
                    references=dict(arm.refs),wires=arm.wires,setup=peer.events,parked=parked,
                    rings=peer.rings(),pc=hex(peer.h.cpu.reg_read(rv.UC_RISCV_REG_PC)),
                    attached_rx=attached_rx,session_error=host_error,endpoint=endpoint,hardware=False,pci_entry='mt76_npu_init',
                    hardware_irq=False,platform_lookup_modeled=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out',type=Path);p.add_argument('--candidate',nargs=3);args=p.parse_args()
    doc=run(args.candidate)
    with (args.out/'result.json').open('x') as f:
        json.dump(doc,f,indent=2);f.write('\n')
