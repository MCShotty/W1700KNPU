import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parents[1] / 'research/checkpoints/2026-12-03-r38728-live-owner'
sys.path.insert(0, str(HERE))
from ring_contract import expected_writes


def receipt(name):
    return json.loads((HERE / name).read_bytes())


class R38728Npu(unittest.TestCase):
    def test_full_owner_retained_for_both_close_results(self):
        d = receipt('LIVE.json')
        self.assertFalse(d['hardware'] or d['inserted_broker_snapshot'])
        self.assertTrue(d['simulated_allocator'] and d['actual_linux_control'] and d['actual_rv32_dispatch'])
        self.assertEqual((d['prefix'],d['parked'],d['through'],d['operations']),
                         (21,[1]*8,291,{'1':1,'2':139,'3':129,'4':1}))
        self.assertEqual((d['mapped']['published_bytes'], d['memory_totals']),
                         (8396800,[129,258,3146752,3146752]))
        self.assertEqual(d['negative_map_controls'], ['duplicate','swapped'])
        for row, (status, reads) in zip(d['close_cases'], [(0,1),(-5,0)], strict=True):
            self.assertEqual((row['deliveries'], row['wire_sequence'], row['ack_reads'], row['returns']),
                             (1,292,reads,[status]*2))
            self.assertEqual(row['map_after_close'],d['mapped'])
            self.assertEqual((row['retained_extents'],row['cpu_joined'],row['drains']), (139,0,[0]*5))

    def test_rx0_installer_and_forged_base(self):
        d = receipt('RX0.json')
        self.assertEqual(len(d['cases']),2)
        self.assertNotEqual(*[r['allocation']['dma'] for r in d['cases']])
        for row in d['cases']:
            self.assertEqual((row['queue']['depth'],row['queue']['stride'],row['posted']), (512,24,511))
            self.assertEqual(row['register_writes'][-1]['value'], row['allocation']['dma'])
            self.assertTrue(row['dma_view_verified'])
            self.assertEqual(row['order'], ['coherent-allocation','page-pool-create','base-installed',
                                          'masked-irq','first-descriptor','napi-enable'])
        self.assertEqual((d['forged_base']['base_installed'],d['forged_base']['posted']), (False,0))

    def test_cross_cpu_ring_publication(self):
        d = receipt('RINGS.json')
        self.assertFalse(d['hardware'] or d['full_probe'])
        self.assertTrue(d['allocator_modeled'] and d['regmap_modeled'])
        expected = [['TX1','TX1','RX1','RX1',None], ['TX1','TX1','TX1','TX1',None]]
        self.assertNotEqual(*[c['rx0_allocation']['dma'] for c in d['cases']])
        for c, waits in zip(d['cases'],expected,strict=True):
            self.assertEqual([s['waiting'] for s in c['stages']], waits)
            self.assertEqual((c['provider_calls'],c['rx0_posted'],c['shared_ring_and_page_canaries']), (4,511,True))
            self.assertEqual(c['cached'],[(a & 0x3fffffff) | 0x40000000 for a in c['dma']])
            self.assertEqual(c['dma'][2],int(c['rx0_allocation']['dma'],16))
            observed=[tuple(row[:3]) for row in c['linux_regmap']]
            expected_events=[]
            for name in c['order']:
                i=('TX0','TX1','RX0','RX1').index(name)
                expected_events.extend(expected_writes(name[:2].lower(),i%2,1024 if i==0 else 512,c['dma'][i]))
            self.assertEqual(observed,expected_events)

    def test_ring_contract_refuses_invalid_input(self):
        for args in [('tx',0,512,4096),('rx',1,1024,4096),('rx',True,512,4096),('rx',2,512,4096),
                     ('other',0,512,4096),('rx',0,512,4097),('rx',0,512,1<<32),('tx',1,512,0)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                expected_writes(*args)
