"""Keep the checked NPU's descriptor credits separate from Linux shadow queues."""
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/checkpoints/2026-12-04-pcie-tail-credits'
AREA = ROOT / '.local/maintenance-disk-20261204/npu-hw-start'
PATCH = 'package/kernel/mt76/patches/905-w1700k-preserve-checked-rro-credits.patch'


def read(name):
    return json.loads((HERE / name).read_bytes())


class CheckedRroCredits(unittest.TestCase):
    def test_selected_radio_and_unchanged_neighbor_modules(self):
        release = read('TX6P3.json')
        lock = json.loads((ROOT / 'firmware/source-lock.json').read_bytes())
        manifest = {r['path']: r['sha256'] for r in lock['openwrt']['changed_files']}
        build, packages = release['module'], release['packages']
        self.assertEqual(manifest[PATCH], sha256((ROOT / 'firmware/overlay/openwrt' / PATCH).read_bytes()).hexdigest())
        self.assertEqual(manifest[PATCH], build['patch'])
        self.assertEqual(build['changed_objects'], ['mt7996/dma.o'])
        self.assertTrue(build['repeat_identical'] and packages['rebuild_equal'])
        parent, new = packages['parent'], packages['candidate']
        self.assertEqual((parent['module'], new['module']), (build['parent'], build['module']))
        self.assertNotEqual(parent['installed'], new['installed'])
        self.assertEqual(parent['depends'], new['depends'])
        self.assertTrue(parent['version'].endswith('-r4') and new['version'].endswith('-r5'))
        self.assertEqual(parent['adjacent'].keys(), new['adjacent'].keys())
        for k, v in parent['adjacent'].items():
            for key in ('module', 'installed', 'depends'):
                self.assertEqual(v[key], new['adjacent'][k][key])
        self.assertTrue(release['firmware_pair_unchanged'])
        self.assertFalse(packages['installed_on_device'] or release['physical'] or release['full_fit'])

    def test_original_refill_changed_the_index_not_the_native_descriptor(self):
        old = read('REFILL.json')
        event, = read('NATIVE.json')['tail']['335']['credits']
        self.assertTrue(event['readback'])
        self.assertEqual(old['indices_before'][2], event['value'])
        self.assertEqual(old['indices_after'], [*old['indices_before'][:2], 1, old['indices_before'][3]])
        self.assertNotEqual(old['native_base'], old['retained_dma'])
        self.assertEqual((old['linux_pages'], old['linux_rx_tokens']), (1, 1))
        self.assertTrue(old['linux_descriptors_changed'] and old['native_descriptors_unchanged'])
        self.assertTrue(old['isolated_linux_callee'] and old['projected_credit'] and old['native_table_is_unit_sentinel'])

    def test_corrected_call_admits_only_the_qualified_checked_owner(self):
        d = read('RADIO_FIX.json')
        cases = {v['case']: (v['rc'], v['first_generic_qid']) for v in d['cases']}
        self.assertEqual(cases, {
            'qualified': (0, None), 'no-provider': (-19, None), 'no-rro': (-11, None),
            'no-tx-preparation': (-11, None), 'no-tx-lease': (-11, None), 'irq-fault': (-5, None),
            'closing': (-108, None), 'irq-not-running': (-108, None),
            'unmarked': (None, 8), 'other-rro-mode': (None, 8)})
        self.assertEqual({v['credit'] for v in d['cases']}, {1535})
        self.assertEqual((d['bar_stores'], d['linux_shadow_pages'], d['host_npu_pollers_retained']), ([], 0, 2))
        self.assertEqual(d['radio'], read('TX6P3.json')['module']['module'])

    @unittest.skipUnless((AREA / 'rro-fix-a/mt7996e.ko').is_file() and
                         importlib.util.find_spec('unicorn'), 'requires retained offline replay inputs')
    def test_selected_arm_callees_reproduce_both_receipts(self):
        env = os.environ.copy()
        paths = [ROOT / 'tools', ROOT / 'tests', ROOT / 'tests/npu', ROOT / '.local/npu-reset/python-lib']
        env['PYTHONPATH'] = os.pathsep.join(map(str, paths))
        for args, receipt in (([], 'REFILL.json'), (['--candidate', 'rro-fix-a'], 'RADIO_FIX.json')):
            with self.subTest(receipt=receipt):
                result = subprocess.run([sys.executable, '-B', str(HERE / 'refill_control.py'), *args],
                                        env=env, cwd=ROOT, check=True, capture_output=True, timeout=120)
                self.assertEqual(json.loads(result.stdout), read(receipt))
