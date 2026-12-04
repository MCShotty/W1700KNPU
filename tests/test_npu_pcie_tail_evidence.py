"""Credit publication is not a firmware reply, and a pool ID is not an skb."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'research/checkpoints/2026-12-04-pcie-tail-credits'


def module(name):
    spec=importlib.util.spec_from_file_location('test_joined_'+name,SRC/(name+'.py'))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


class TailEvidenceTests(unittest.TestCase):
    def test_joined_packet_is_publication_not_retirement(self):
        v=json.loads((SRC/'COMPOSITE.json').read_bytes());ref=json.loads((SRC/'NATIVE.json').read_bytes())
        s,p=v['startup'],v['packet'];stop=v['stop_pending'];guard=v['corrected_rro']
        self.assertEqual((v['acknowledgements'],s['messages'],s['rc'],s['irqs'],s['duplicate_rc'],s['duplicate_wire']),
                         (339,38,0,[70,71],-16,0))
        self.assertEqual(v['crosscheck']['native_wire_rows'],ref['acknowledgements'])
        self.assertEqual(v['crosscheck']['same_native_register_events'],7)
        self.assertEqual((ref['tail']['337']['acknowledged'],v['tail']['337']['acknowledged']),(False,True))
        self.assertEqual([v['tail'][k]['owners']['npu_emulation_inode_state'][7:9] for k in ('338','339')],
                         [[1030,1030],[1036,1036]])
        self.assertEqual(p['actions'],['mt76_dma_tx_queue_skb','mt76_npu_io_admit','mt7996_tx_prepare_skb',
                                      'mt76_token_consume','mt76_npu_dma_add_buf','mt76_dma_kick_queue'])
        self.assertEqual((p['token'],p['bytes'],p['producer'],p['consumer'],p['linux_token_count']),(8192,96,1,0,1))
        self.assertEqual([x[0] for x in p['synchronization']],['__dma_sync_single_for_cpu','__dma_sync_single_for_device'])
        self.assertEqual(p['synchronization'][0][1:],p['synchronization'][1][1:])
        self.assertEqual(p['ctrl'],(p['bytes']<<18)|(p['txwi_bytes']<<1)|1)
        self.assertTrue(stop['retained'] and v['limited_refill']['tx_token_still_held'])
        self.assertFalse(p['completed'] or p['txfree'] or stop['new_wire'] or stop['physical_drains'] or stop['reused'])
        self.assertEqual((stop['rc'],stop['selector'],stop['api'],sum(stop['barrier'].values())),(-22,4,24,1))
        self.assertEqual(stop['barrier']['npu_barrier_workers_parked'],1)
        self.assertEqual(guard['credits'],[1535,1023,255,511,1023,1535])
        self.assertEqual((guard['rc'],guard['generic_refills'],guard['bar_writes']),(0,0,0))
        self.assertEqual(guard['module'],json.loads((SRC/'RADIO_FIX.json').read_bytes())['radio'])
        self.assertFalse(guard['full_new_radio_boot'] or v['full_fit'] or v['current_radio_ready'] or v['physical_drain'])

    def test_activation_reference_excludes_unresolved_jumps(self):
        try:m=module('activation_edges')
        except ImportError as e:self.skipTest(str(e))
        program="""1010: 00000097 auipc ra,0x0
1014: f14080e7 jalr ra,-236(ra) # 0x1020
1018: 8082 c.jr ra
101a: 00058067 jalr zero,0(a1)
101e: a001 c.j 0x1020
1020: 00052083 lw ra,0(a0) # 0x1020"""
        self.assertEqual(m.read_edges(program,{0x1020:'prepare'}),[(0x1014,'jalr','prepare'),(0x101e,'c.j','prepare')])
        v=json.loads((SRC/'ACTIVATION.json').read_bytes())
        self.assertTrue(v['unresolved_indirect_edges_excluded'])
        for n in m.CONTROL:
            self.assertEqual((v['resolved'][n],v['hook_targets'][n],sum(v['literal_pointers'][n].values())),([],[],0))
        self.assertTrue(any(r['symbol']==['w1700k_cold_ring_gate'] for r in v['resolved']['poll']))

    def test_store_only_is_not_an_acknowledged_readback(self):
        try:m=module('audit_tail')
        except ImportError as e:self.skipTest(str(e))
        wanted=[(1,0x100,511)];sy={1:0x1000};pub=(0x2000,0x2100);initial={0x100:511}
        store=dict(kind='store',addr=0x20000100,value=511,before=511,pc=0x1000-68,lease=1)
        read=dict(kind='readback',addr=0x20000100,value=511,before=None,pc=0x201c,lease=1)
        self.assertFalse(m.effects([store],wanted,sy,pub,False,initial)[0]['readback'])
        with self.assertRaises(ValueError):m.effects([store],wanted,sy,pub,True,initial)
        self.assertTrue(m.effects([store,read],wanted,sy,pub,True,initial)[0]['readback'])
        for rows in ([read,store],[dict(store,lease=0),read],[dict(store,before=0),read],
                     [dict(store,pc=0x7000),read],[store,dict(read,value=0)]):
            with self.assertRaises(ValueError):m.effects(rows,wanted,sy,pub,True,initial)

    def test_selected_idr_allocation_and_neighbor(self):
        try:m=module('token_control')
        except ImportError as e:self.skipTest(str(e))
        if not (m.BUILD/'kernel.elf').is_file():self.skipTest('requires selected kernel objects')
        report=m.run();self.assertEqual((report['token'],report['slab_nodes'],report['lookup'],report['neighbor_empty']),
                                        (8192,3,True,True));self.assertFalse(report['packet'])

    def test_original_checked_provider_stop_routing(self):
        try:m=module('stop_route')
        except ImportError as e:self.skipTest(str(e))
        if not m.KO.is_file():self.skipTest('requires selected provider')
        v=m.verify()
        self.assertEqual([x['route'] for x in v['cases']],['returns-before-transport','cold','cold','legacy'])
        self.assertFalse(v['transport_executed'])
