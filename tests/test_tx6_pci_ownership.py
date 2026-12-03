"""Portable checks on the tx6 native PCI receipts; no router or binary corpus needed."""
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1]/'research/checkpoints/2026-12-03-tx6-pci-ownership'


class NativePciOwnership(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = json.loads((HERE/'EVIDENCE.json').read_text())

    def test_early_pci_refusals_never_bind(self):
        cases = self.e['pci_cases']
        for point in ('pcim_enable_device','pcim_iomap_regions','dma_set_mask','dma_set_coherent_mask'):
            with self.subTest(point=point):
                self.assertEqual(cases[point]['rc'],-5)
                self.assertEqual(cases[point]['events'][-1],point)
                self.assertNotIn('mt76_alloc_device',cases[point]['events'])
        self.assertEqual(cases['ieee80211_alloc_hw_nm']['rc'],-12)
        self.assertNotIn('mt76_npu_init',cases['ieee80211_alloc_hw_nm']['events'])
        self.assertEqual(cases['primary']['boundary'],'mt76_npu_init')

    def test_retained_pci_callback_precedes_irq_and_queue(self):
        expect = ['mt7996_pci_probe','pcim_enable_device','pcim_iomap_regions','dma_set_mask',
                  'dma_set_coherent_mask','mt76_alloc_device','mt7996_wfsys_reset','try_module_get',
                  'mt76_npu_init','airoha_npu_get','airoha_npu_wlan_bind_endpoint_session',
                  'pci_dev_get','pci_alloc_irq_vectors','devm_request_threaded_irq','mt7996_register_device',
                  'mt7996_dma_init','mt7996_init_tx_queues','mt76_connac_init_tx_queues','mt76_init_queue',
                  'mt76_dma_alloc_queue','airoha_npu_wlan_alloc_queue_mem','mt76_init_queue']
        events = self.e['positive_order']; ordered = iter(events)
        for call in expect: self.assertIn(call,ordered)
        self.assertEqual(events.count('pci_dev_get'),1)
        self.assertEqual(events.count('mt7996_init_tx_queues'),1)
        self.assertNotIn('mt7996_mcu_init',events)

    def test_both_register_windows_and_shared_backing(self):
        positive = self.e['positive']; tx = positive['tx0']
        base,dma = 0x30d0a0,0x83040000
        self.assertEqual(positive['windows'],[dma,1024,0,0,0,0])
        self.assertEqual(tx['registers'],[['regmap_write',base+8,0],['regmap_write',base+12,0],
                         ['regmap_write',base+4,1024],['regmap_write',base,dma],['regmap_read',base+12,0]])
        self.assertEqual((tx['wfdma_offset'],tx['descriptor_stride'],tx['entry_stride']),(0xd4450,208,40))
        self.assertEqual((tx['coherent_bytes'],tx['reserved_pages'],tx['queue_aliases']),(212992,64,5))
        self.assertTrue(tx['shared_canary'])

    def test_allocator_failures_do_not_publish(self):
        cases = self.e['diagnostic_allocation_refusals']
        for stage, row in cases.items():
            self.assertEqual((row['native_error'],row['retained_queue_objects']),(-12,int(stage != 'object')))
            self.assertEqual(row['retained_descriptors'],0)
            self.assertEqual(row['registers'],[])
            self.assertEqual(row['kernel'].count('kvfree'),int(stage == 'descriptor'))
        failure = self.e['failure']
        self.assertEqual(failure['tx0'],cases['descriptor'])
        self.assertEqual(failure['windows'],[0]*6)
        self.assertEqual(failure['mode'],'reset-to-pci-owner')

    def test_scope_and_repeat(self):
        for key in ('positive','failure'):
            row = self.e[key]
            self.assertEqual((row['firmware_status'],row['wires'],row['elapsed_polls']),([255],12,1))
            self.assertFalse(row['hardware'] or row['real_irqs'])
        self.assertEqual((self.e['parked'],self.e['drain_state']),([1]*8,[0]*13))
        self.assertEqual(self.e['rv_pc'],0x840474de)
        self.assertEqual(len(self.e['modules']),4)
        self.assertEqual(self.e['linked_driver_exports'],130)
        self.assertEqual(len({r['run'] for r in self.e['repeat_and_failure']}),3)
        self.assertFalse(any(self.e[k] for k in ('physical_board','physical_packet','radio_mcu','tx1')))
