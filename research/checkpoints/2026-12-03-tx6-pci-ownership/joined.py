"""Run the outer PCI caller against a freshly reset tx6 peer, or an explicitly diagnostic wire trace."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from pci_owner import BAR, BAR_SIZE, EP, Host, LIFE, LOADER, MT, P, PAIR, cold, g, hc, l, make, need, published, rd
from probe import Peer, SELECTED_LOCK

MANIFEST = 'c624bd8660f06d0f79aea38aebcd7aca5df01421059e732798b743f6bd7bc2c8'


class Trace:
    def __init__(self, peer=None, path=None):
        self.peer, self.path = peer, path
        self.rows = [] if peer else json.loads(path.read_text())
        self.pos = 0

    def wire(self, serial, request):
        if self.peer:
            flags, reply = self.peer.wire(serial, request)
            self.rows.append([serial,request.hex(),flags,reply.hex()])
            self.path.write_text(json.dumps(self.rows)+'\n')
        else:
            s, req, flags, res = self.rows[self.pos]
            need((s,req) == (serial,request.hex()), 'Diagnostic prefix request mismatch')
            reply = bytes.fromhex(res)
        self.pos += 1
        return flags,reply

    def tick(self, n):
        if self.peer: self.peer.tick(n)
        else: need(n == 1, 'Unexpected diagnostic prefix poll')


def run(folder, stop, prefix=None, fault=None):
    code,data = published()
    chosen = json.loads(g.j.checked(cold.ROOT/'firmware/source-lock.json',SELECTED_LOCK))
    manifest = json.loads(g.j.checked(PAIR/'logical/checked-pair/manifest.json',MANIFEST))
    need(manifest['code']['sha256'] == hashlib.sha256(code).hexdigest() and
         all(manifest[k]['sha256'] == v for k,v in chosen['checked_npu_pair'].items()), 'Different selected pair')
    peer = None
    with tempfile.TemporaryDirectory() as tmp:
        files,hooks,found = make(Path(tmp))
        if not prefix:
            need((cold.PAIR/'manifest.json').read_bytes() == (PAIR/'logical/checked-pair/manifest.json').read_bytes(),
                 'tx6 pair is not mounted')
            import struct
            address, = struct.unpack_from('<I',data,0x6328)
            peer = Peer(code,data,address,True)
        wire = Trace(peer, prefix or folder/'prefix.json')
        host = Host(files,hooks,data,stop,peer=wire)
        queue = None
        if stop in ('tx0-installed','tx0-failed'):
            from tx_queue import TxQueue
            need(bool(fault) == (stop == 'tx0-failed'), 'Fault and boundary differ')
            queue = host.queue_fixture = TxQueue(host,peer,fault)
        row = host.execute()
        tx0 = queue.result() if queue else None
        need(host.reached and (host.retargs[0] == MT or stop == 'tx0-failed' or
                               stop == 'mt7996_init_tx_queues' and rd(host.u,host.retargs[0],8) == MT) and
             rd(host.u,MT+26824,8) == P and rd(host.u,LIFE+2256,8) == EP and
             host.sleeps == 1 and host.delays == 60 and host.refs['get_device'] == 1 and
             not host.lock, 'Did not reach the stopping boundary on the checked owner')
        need(host.kcalls['pci_dev_get'] == host.kcalls['pci_alloc_irq_vectors'] ==
             host.kcalls['devm_request_threaded_irq'] == 1 and
             host.functions['airoha_npu_wlan_bind_endpoint_session'] == 1,
             'Missing retained PCI function, vector or provider')
        ordered = iter(host.events)
        need(all(event in ordered for event in ('pcim_iomap_regions','dma_set_mask','dma_set_coherent_mask',
                 'mt76_alloc_device','mt7996_wfsys_reset','try_module_get','mt76_npu_init','airoha_npu_get',
                 'airoha_npu_wlan_bind_endpoint_session','pci_dev_get','pci_alloc_irq_vectors',
                 'devm_request_threaded_irq','mt7996_register_device')), 'Wrong PCI ownership order')
        if peer:
            need(peer.h.cpu.reg_read(peer.rvpc) == peer.gate['w1700k_cold_ring_irq_window'] and
                 peer.fw_status_masks == [255] and len(peer.events) == 6 and
                 g.j.words(peer.h.cpu,g.j.STATE+20,8) == [1]*8 and
                 not any(g.j.words(peer.h.cpu,g.j.STATE+52,13)), 'Unqualified live guest')
        doc = dict(mode='reset-to-pci-owner' if peer else 'diagnostic-wire-prefix', pci=row,
                   selected_lock=SELECTED_LOCK, loader=LOADER, manifest=MANIFEST,
                   native_exports=len(found), firmware_status=peer.fw_status_masks if peer else None,
                   windows=peer.rings() if peer else None,
                   rv_pc=peer.h.cpu.reg_read(peer.rvpc) if peer else None,
                   parked=g.j.words(peer.h.cpu,g.j.STATE+20,8) if peer else None,
                   drain_state=g.j.words(peer.h.cpu,g.j.STATE+52,13) if peer else None,
                   radio_ppe_lookup_modeled=True, references=dict(host.refs),
                   tx0=tx0, wires=wire.pos, hardware=False, real_irqs=False, elapsed_polls=host.sleeps)
        if folder: (folder/'result.json').write_text(json.dumps(doc,indent=2)+'\n')
        print(doc['mode'],stop,'native calls',host.seen,'wires',wire.pos,flush=True)


if __name__ == '__main__':
    p=argparse.ArgumentParser(); p.add_argument('folder',type=Path); p.add_argument('stop')
    p.add_argument('--diagnostic-prefix',type=Path)
    p.add_argument('--fault',choices=['object','entry','descriptor'])
    args=p.parse_args(); run(args.folder,args.stop,args.diagnostic_prefix,args.fault)
