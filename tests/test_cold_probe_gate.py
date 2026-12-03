import hashlib
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / 'research/checkpoints/2026-12-03-cold-probe'


def receipt(name):
    return json.loads((HERE / name).read_bytes())


class ColdProbeGate(unittest.TestCase):
    def test_baseline_all_polls_and_no_endpoint(self):
        row = receipt('BASELINE.json')
        self.assertEqual((row['result'], row['sleeps'], row['pc']), (-110,100,'0x8400f836'))
        self.assertEqual(row['parked'], [0]+[1]*7)
        self.assertEqual(row['rings'], [0]*6)
        self.assertEqual([w['doorbell'] for w in row['wires']], list(range(1,110)))
        controls = [w for w in row['wires'] if w['serial'] is not None]
        self.assertEqual([w['serial'] for w in controls], list(range(1,104)))
        self.assertEqual([w['op'] for w in controls], [0,1,2]+[3]*100)
        self.assertEqual([w['mask'] for w in controls[3:]], [254]*100)
        self.assertEqual(row['functions'].get('airoha_npu_wlan_bind_endpoint_session',0), 0)
        self.assertEqual(row['endpoint'],0)
        self.assertFalse(row['hardware'])

    def test_native_probe_and_both_attached_rings(self):
        row = receipt('PROBE.json')
        self.assertEqual((row['result'],row['session_error'],row['sleeps'],row['parked']), (0,0,1,[1]*8))
        self.assertEqual([w['doorbell'] for w in row['wires']], list(range(1,13)))
        self.assertEqual([(w['op'],w['mask']) for w in row['wires'] if w['serial'] is not None],
                         [(0,0),(1,0),(2,0),(3,255)])
        self.assertEqual(row['setup'],receipt('BASELINE.json')['setup'])
        self.assertEqual(row['functions']['airoha_npu_wlan_bind_endpoint_session'],1)
        self.assertEqual(row['functions']['mt76_dma_alloc_queue'],2)
        self.assertEqual(row['attached_rx']['retained_queues'],2)
        self.assertEqual(row['pci_entry'],'mt76_npu_init')
        for i,r in enumerate(row['attached_rx']['rings']):
            self.assertEqual((r['qid'],r['register'],r['posted']), (19+i,0x30d180+16*i,511))
            self.assertEqual(r['dma'],row['rings'][4+i])
            self.assertTrue(r['shared_canaries'])
        self.assertEqual(row['rings'][:4],[0]*4)
        self.assertFalse(row['hardware'] or row['attached_rx']['physical_drains'])

    def test_tools_and_package_match(self):
        evidence=receipt('EVIDENCE.json');pkg=receipt('PACKAGE.json');edge=receipt('EDGES.json')
        self.assertEqual(evidence['manifest'],pkg['solver']['upgraded_files'][-1])
        self.assertEqual(receipt('PROBE.json')['manifest'],evidence['manifest'])
        self.assertEqual(pkg['native']['source_lock'],evidence['source_lock'])
        self.assertEqual(pkg['solver']['upgraded_files'][:2],[evidence['code'],evidence['data']])
        self.assertEqual((evidence['loader_cases'],evidence['loader_rejected_mutants'],evidence['raw_parked']),
                         (60,8,[1]*8))
        self.assertEqual(evidence['image_groups'], {'previous':24,'selected':24})
        self.assertTrue(evidence['repeat_probe_behavior_identical'])
        self.assertEqual(hashlib.sha256((HERE/'HARNESS.json').read_bytes()).hexdigest(),
                         evidence['same_probe_harness_sha256'])
        self.assertEqual(edge['code'],evidence['code'])
        self.assertEqual(set(edge['cases']),{'unbound','overlap','mailbox-page','below-window','cross-window',
                         'wrong-count','unaligned','zero','wrong-session','torn-register-set','open-admission',
                         'deferred-irq','exclusive-upper-end','changed-after-ready'})
        self.assertTrue(edge['hypothetical_drains'])
        self.assertEqual((pkg['solver']['previous'],pkg['solver']['selected']), ('20261124_p4-r1','20261124_p4-r2'))
        self.assertTrue(pkg['native']['missing_data_refused'] and evidence['repeats_identical'])
        self.assertFalse(evidence['actual_board'] or evidence['full_pci_probe'] or evidence['physical_drains'])
        for key,f in [('package','PACKAGE.json'),('baseline','BASELINE.json'),('probe','PROBE.json'),('edges','EDGES.json')]:
            self.assertEqual(hashlib.sha256((HERE/f).read_bytes()).hexdigest(),evidence['terminal_sha256'][key])
