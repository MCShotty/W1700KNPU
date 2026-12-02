from pathlib import Path
from collections import Counter
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / n) for n in ('research/checkpoints/2026-12-02-current-module-link', 'tests/npu', 'tools')]
from boot_published import FIXED, layout
from pool_enrollment import place
from test_npu_firmware_loader import queue_header
import test_rro_wire_native_pair as matrix


class PublishedPool(unittest.TestCase):
    def setUp(self):
        self.fixed = {n:(0x90000000+i*0x10000,0x10000) for i,n in enumerate(FIXED)}
        self.plan = [v for n in FIXED for v in self.fixed[n]] + [0x83000000,256]

    def make(self, plan):
        return layout([0x80000000,0xc0000000],16<<20,16<<20,self.fixed,plan,
                      [0x20000]*2+[0x40000]*4,8192)

    def test_actual_request_is_the_first_modeled_page(self):
        result = self.make(self.plan)
        self.assertEqual([r['dma'] for r in result[:8]], [0x83000000+i*4096 for i in range(8)])
        self.assertEqual([r['role'] for r in result], ['mailbox']*8+['rx_event']+['tx']*6)
        for i,r in enumerate(result):
            self.assertEqual(r['dma'] % r['reserved'],0)
            for other in result[i+1:]:
                self.assertTrue(r['dma']+r['reserved'] <= other['dma'] or other['dma']+other['reserved'] <= r['dma'])

    def test_fixed_dtb_and_request_geometry_are_bound(self):
        for slot,bad in ((0,1),(1,0x40000),(10,0x43000000),(10,0x83001000),(10,0x90000000),(11,128)):
            p=self.plan.copy(); p[slot]=bad
            with self.subTest(slot=slot,bad=bad), self.assertRaises(ValueError):
                self.make(p)

    def test_legacy_loader_without_queue_ledger_needs_no_header(self):
        self.assertIsNone(queue_header(Path('old-fixture.c'), 'struct airoha_npu_dma_lifetime;'))
        with self.assertRaisesRegex(ValueError,'matching kernel'):
            queue_header(Path('unpaired.c'), 'struct airoha_npu_retained_queue_mem {')

    def test_rro_reservations_do_not_reuse_cold_pages(self):
        cold = self.make(self.plan)
        extents, charged = place(cold,[(1,0,65536),(2,0,8192),(3,0,16)],self.plan[10],16<<20)
        self.assertEqual(charged,sum(s['reserved'] for s in cold+extents))
        for extent in extents:
            self.assertEqual(extent['dma'] % extent['reserved'],0)
            for other in cold:
                self.assertTrue(extent['dma']+extent['reserved'] <= other['dma'] or
                                other['dma']+other['reserved'] <= extent['dma'])
        with self.assertRaises(ValueError):
            place(cold+[cold[0]],[],self.plan[10],16<<20)

    def test_selected_rpc_alias_only_admits_the_mailbox(self):
        engine=matrix.Pair.__new__(matrix.Pair)
        self.assertEqual(engine.rpc_payload,matrix.PAYLOAD)
        engine.rpc_active=True
        engine.rpc_payload=0x43000000
        engine.retained=[(engine.rpc_payload,256),(0x43010000,8192)]
        engine.counts=Counter()
        engine.read_hook(None,0,engine.rpc_payload+252,4,0,None)
        self.assertEqual(engine.counts['payload_reads'],1)
        with self.assertRaisesRegex(AssertionError,'protected retained'):
            engine.read_hook(None,0,0x43010000,4,0,None)
