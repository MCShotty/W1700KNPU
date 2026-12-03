"""Execute the native PCI caller; replayed traffic is accepted only in diagnostic mode."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from bus import COHERENT, EP, HERE, LIFE, LOADER, MANIFEST, MT, P, PAIR, PCI, SELECTED_LOCK, Host, Peer, Trace, cold, g, hc, l, make, need, published, rd
from queues import World
from native_link import MODULES
from dma_witness import verify

from selection import FIXED, LOCK, PATCH, PARENT


def cohort(parent, module):
    if parent:
        blob=subprocess.check_output(['git','-C',cold.ROOT,'show',PARENT+':firmware/source-lock.json'])
        need(hashlib.sha256(blob).hexdigest()==SELECTED_LOCK,'Wrong parent source lock')
        return MODULES,SELECTED_LOCK,json.loads(blob)
    lock=json.loads(g.j.checked(cold.ROOT/'firmware/source-lock.json',LOCK))
    built=json.loads((module/'result.json').read_bytes())
    need((built['parent'],built['corrected'],built['repeat'],built['patch'])==
         (MODULES[0][1],FIXED,FIXED,PATCH),'Unqualified radio candidate')
    return ((module/'mt76.ko',FIXED,*MODULES[0][2:]),*MODULES[1:]),LOCK,lock


def run(out, prefix=None, stop='mt7996_mcu_init', starve=None, parent=False, module=None, *, on_radio_wait=None, mcu_factory=None):
    if on_radio_wait is not None:
        need(stop=='mcu-wait' and not parent and not starve,'Continuation requires the selected healthy WM wait')
    code,data=published()
    modules,lock_pin,lock=cohort(parent,module or g.S/'dec03-tx6-pci-dma/radio-a')
    manifest=json.loads(g.j.checked(PAIR/'logical/checked-pair/manifest.json',MANIFEST))
    need(all(manifest[k]['sha256']==v for k,v in lock['checked_npu_pair'].items()) and
         hashlib.sha256(code).hexdigest()==manifest['code']['sha256'],'Selected pair mismatch')
    mail,=struct.unpack_from('<I',data,0x6328)
    need(mail==COHERENT,'Unexpected first coherent mailbox')
    with tempfile.TemporaryDirectory() as tmp:
        files,hooks,bindings=make(Path(tmp),modules)
        peer=None
        if not prefix:
            g.j.checked(cold.PAIR/'manifest.json',MANIFEST)
            peer=Peer(code,data,mail,True)
        wire=Trace(peer,prefix or out/'wire.json')
        host=Host(files,hooks,data,stop,peer=wire)
        world=host.queue_fixture=World(host,peer,starve)
        if stop=='mcu-wait':
            from radio_mcu import Mcu
            need(not starve,'MCU transport test requires a complete cold refill')
            world.mcu=(mcu_factory or Mcu)(world)
        world.prepare()
        try:
            row=host.execute()
        finally:
            print('Queue constructors:',[(r['name'],r['n'],r.get('rc')) for r in world.rows],
                  'active',world.active and world.active['name'],'requests',wire.pos,flush=True)
        need(host.reached and (host.retargs[0]==MT or host.stop=='npu-rx-init-error') and
             host.lock==([MT+2288] if host.stop=='mcu-wait' else []) and
             rd(host.u,LIFE+2256,8)==EP and rd(host.u,MT+26824,8)==P,
             'Did not reach normal native radio boundary')
        doc=dict(mode='diagnostic-transcript' if prefix else 'native-reset',boundary=host.stop,
                 starvation=starve,refusals=world.refused,rx_init_result=world.rx_result,
                 source_lock=lock_pin,modules={p.name:h for p,h,*_ in modules},loader=LOADER,manifest=MANIFEST,
                 pci_events=row['events'],native_exports=len(bindings),queues=world.rows,
                 allocations=world.mem.allocs,ring_registers=world.regs,stream_pages=world.mem.stream_pages,
                 posted={v['r']['name']:v['used'] for v in world.pools.values()},
                 napi=list(world.napis.values()),irqs=world.irqs,services=dict(world.counts),
                 calls=host.wires,wire_count=wire.pos,hardware=False,physical_irqs=False)
        if peer:
            doc.update(windows=peer.rings(),masks=peer.fw_status_masks,pc=peer.h.cpu.reg_read(peer.rvpc),
                       parked=g.j.words(peer.h.cpu,g.j.STATE+20,8),drain_state=g.j.words(peer.h.cpu,g.j.STATE+52,13))
        doc['verified']=verify(world,wire,host.stop,parent)
        if world.mcu:doc['radio_mcu']=world.mcu.result()
        if on_radio_wait is not None:
            # The next native call mutates the same device. Preserve the observed wait.
            doc=deepcopy(doc)
            doc['response']=on_radio_wait(world,wire,doc['radio_mcu'])
        (out/'result.json').write_text(json.dumps(doc,indent=2)+'\n')
        print('At',host.stop,doc['mode'],'with',len(world.rows),'queues',flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out',type=Path);p.add_argument('--prefix',type=Path)
    p.add_argument('--stop',default='mt7996_mcu_init')
    p.add_argument('--starve',choices=['zero','partial'])
    p.add_argument('--parent',action='store_true');p.add_argument('--module',type=Path)
    args=p.parse_args();run(args.out,args.prefix,args.stop,{'zero':('npu-rx0',0),'partial':('npu-rx1',17)}.get(args.starve),args.parent,args.module)
