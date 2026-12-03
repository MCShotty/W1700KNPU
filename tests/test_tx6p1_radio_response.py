"""Offline regression checks: per-run provenance, native decisions and worker unit cases."""
import importlib.util
import hashlib
import json
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parents[1]/'research/checkpoints/2026-12-03-tx6p1-radio-response'


class RadioResponse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc=json.loads((HERE/'EVIDENCE.json').read_bytes())

    def test_one_cold_prefix_distinct_resets(self):
        d=self.doc;q=d['qualification']
        self.assertEqual(q['profiles'],7)
        self.assertEqual(len({r['result_hash'] for r in d['runs'].values()}),7)
        self.assertEqual({r['wire_hash'] for r in d['runs'].values()},{q['wire_hash']})
        self.assertEqual(d['patch']['layout']['sha256'],q['rom_sha256'])
        self.assertFalse(q['physical_reply'] or q['physical_completion'])

    def test_worker_review_binds_the_delivered_and_reviewed_code(self):
        review_file=HERE/'REVIEW.json'
        self.assertEqual(hashlib.sha256(review_file.read_bytes()).hexdigest(),self.doc['worker_review_sha256'])
        r=json.loads(review_file.read_bytes())
        self.assertEqual((r['requests'],len(r['workers']),r['children']),(8,8,9))
        changed=0
        for worker in r['workers'].values():
            self.assertEqual((worker['baseline'],worker['altered_implementation']),('passed','rejected'))
            module=worker['module']+'.py'
            self.assertEqual(set(worker['files']),{module,'test_'+module})
            for name,hashes in worker['files'].items():
                data=((HERE/name).read_text().rstrip('\n')+'\n').encode()
                self.assertEqual(hashlib.sha256(data).hexdigest(),hashes['reviewed'])
                if name==module and hashes['delivered']!=hashes['reviewed']:changed+=1
        self.assertEqual(changed,5)
        self.assertEqual(r['abi']['assertions'],hashlib.sha256((HERE/'layout_check.c').read_bytes()).hexdigest())
        self.assertEqual((r['abi']['result'],r['hardware_tested']),('pass',False))

    def test_recompute_public_qualification(self):
        spec=importlib.util.spec_from_file_location('tx6p1_public_qualification',HERE/'qual_radio.py')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        self.assertEqual(m.qualify_runs(self.doc['runs']),self.doc['qualification'])
        self.assertEqual(self.doc['reviewed_runtime']['files'],37)
        self.assertEqual(self.doc['qualification']['queued_payload_sha256'],
                         '566f8ed9abd2b3d7424486599572eb9befc20f0e58fa623e91397979419e1474')

    def test_dispatch_bounds_and_sequence(self):
        runs=self.doc['runs'];source=self.doc['source']
        self.assertEqual(runs['stale-then-accepted']['parser_results'],[-11,2])
        short=source['short-then-accepted']['ingress']
        self.assertEqual([r['length'] for r in short],[40,41,43,44])
        self.assertEqual([r['trace'][-1] for r in short],['mt7996_queue_rx_skb']*3+['mt76_mcu_rx_event'])
        self.assertFalse(runs['denied']['requests_file'] or runs['already-loaded']['requests_file'])
        self.assertEqual(runs['accepted']['download_cmd'],5)

    def test_published_not_consumed(self):
        yes=self.doc['runs']['patch-release']['transfer']
        no=self.doc['runs']['patch-release-denied']['transfer']
        region,=self.doc['patch']['layout']['regions']
        self.assertEqual((region['offset'],region['target'],region['length']),(160,0x900000,37056))
        self.assertEqual(yes['sha256'],region['sha256'])
        self.assertEqual(yes['chunk_lengths'],[4096]*9+[192])
        self.assertEqual(yes['chunk_hashes'],no['chunk_hashes'])
        self.assertEqual(yes['wm_seqs'],[2,13,14])
        self.assertEqual((yes['release_status'],no['release_status']),(3,0))
        self.assertEqual(yes['next_file'],'mediatek/mt7996/mt7996_wm.bin')
        self.assertIsNone(no['next_file'])
        self.assertEqual((yes['fwdl_consumer_idx'],no['fwdl_consumer_idx']),(0,0))
        self.assertFalse(any(self.doc[k] for k in ('physical_radio','wm_ram_loaded','tx1','hardware_drains','full_fit')))

    def test_wm_input_identity_is_not_a_dma_completion(self):
        wm=json.loads((HERE/'WM-INPUT.json').read_bytes())
        self.assertEqual(wm['host_evidence_sha256'],hashlib.sha256((HERE/'EVIDENCE.json').read_bytes()).hexdigest())
        self.assertEqual(wm['sha256'],'99020e57ff91fdee09b833f9d35f97ff70722d0ef32fa8b02f70c8d3c6f95592')
        self.assertEqual(wm['file_bytes'],sum(wm['region_bytes'])+9*40+36+wm['bytes_between_payload_and_table'])
        self.assertEqual(wm['observed_prior_ring'],self.doc['final_paths']['patch-release']['fwdl'])
        self.assertEqual(wm['observed_prior_ring']['room_without_retirement'],116)
        plan=wm['no_retirement_projection']
        self.assertEqual((plan['total_chunks'],plan['first_without_space']),(654,dict(region_index=2,chunk_one_based=75)))
        self.assertFalse(wm['wm_transfer_observed'] or wm['device_consumption_observed'])


def load_tests(loader, suite, pattern):
    sys.path.insert(0,str(HERE))
    try:
        for f in sorted(HERE.glob('test_*.py')):
            spec=importlib.util.spec_from_file_location('tx6p1_radio_'+f.stem,f)
            m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
            suite.addTests(loader.loadTestsFromModule(m))
    finally:
        sys.path.remove(str(HERE))
    return suite
