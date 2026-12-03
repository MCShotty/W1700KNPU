"""Portable source and published-replay regression checks for non-flushing FWDL retirement."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
HERE=ROOT/'research/checkpoints/2026-12-04-fwdl-retirement'
PATCH='package/kernel/mt76/patches/904-w1700k-bound-fwdl-retirement.patch'


def module(name):
    spec=importlib.util.spec_from_file_location('tx6p2_'+name,HERE/(name+'.py'))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


class Retirement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=json.loads((HERE/'EVIDENCE.json').read_bytes())

    @unittest.skipUnless(shutil.which('cc'),'C compiler unavailable')
    def test_exact_selected_window(self):
        self.assertEqual(module('window_check').window_check(),self.e['portable_guard_cases'])

    def test_package_and_firmware_boundary(self):
        e=self.e;lock=json.loads((ROOT/'firmware/source-lock.json').read_bytes())
        self.assertEqual({r['path']:r['sha256'] for r in lock['openwrt']['changed_files']}[PATCH],e['build']['patch'])
        self.assertEqual(sha256((ROOT/'firmware/overlay/openwrt'/PATCH).read_bytes()).hexdigest(),e['build']['patch'])
        build=e['build'];p=e['package']
        self.assertEqual(build['change'],['./dma.o'])
        self.assertEqual(p['selected']['module'],build['repeat'])
        self.assertEqual(p['parent']['depends'],p['selected']['depends'])
        self.assertTrue(p['parent']['version'].endswith('-r3') and p['selected']['version'].endswith('-r4'))
        self.assertEqual(e['layout']['result'],'pass')
        self.assertFalse(e['physical_completion'] or e['radio_boot'] or e['full_fit'])

    def test_same_inputs_and_different_consumer_observations(self):
        s,h=(self.e['runs'][k] for k in ('split','stationary'))
        for k in ('source_manifest','wire_sha256','posted','wm_command','first_region','file_hash'):
            self.assertEqual(s[k],h[k],k)
        self.assertNotEqual(s['result_sha256'],h['result_sha256'])
        self.assertEqual([len(x['unmaps']) for x in s['epochs']],[0,4,0,6])
        self.assertEqual([x['queued_after'] for x in s['epochs']],[10,6,6,0])
        self.assertEqual([x['queued_after'] for x in h['epochs']],[10,10])
        self.assertEqual(s['wm_command']['cmd'],1)
        self.assertEqual((s['first_region']['length'],s['wm_command']['seq']),(137488,15))
        for row in (s,h):
            self.assertEqual(row['release'],module('retire_witness').verify(row['posted'],row['epochs'],ring_size=128))
            self.assertEqual(row['live_kernel_skbs'],row['live_streaming_leases'])
            self.assertEqual(row['live_kernel_skbs'],row['release']['retained'])
            self.assertEqual(row['device_cursor_origin'],'modeled')
            self.assertFalse(row['physical_quiescence'] or row['streaming_backing_reused'] or row['wm_payload_published'])

    def test_release_receipt_cannot_drop_or_reorder_a_buffer(self):
        row=self.e['runs']['split'];verify=module('retire_witness').verify
        for field in ('unmaps','frees','cleared','pending'):
            epochs=deepcopy(row['epochs']);epochs[1][field].reverse()
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify(row['posted'],epochs,ring_size=128)


def load_tests(loader,suite,pattern):
    sys.path.insert(0,str(HERE))
    try:suite.addTests(loader.loadTestsFromModule(module('test_retire_witness')))
    finally:sys.path.remove(str(HERE))
    return suite
