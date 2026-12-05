"""Actual-input assertions and in-memory corruption controls for W28 role 07."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from struct import pack
import unittest

import actual
from joins import ContractError


class ActualTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = actual._load()  # Required for qualification, not an optional skip.

    def test_supplied_receipts(self):
        report = actual.check()
        self.assertEqual(sha256(self.inputs.capture).hexdigest(), self.inputs.boot['register_capture'])
        self.assertEqual(report['register_capture_sha256'], self.inputs.boot['register_capture'])
        self.assertEqual(report['boot_projections_checked'], 20)
        self.assertEqual(report['strict_gpr_joins'],
                         ['stand', 'boot', 'small_ptr', 'small_clear', 'regular_ptr', 'finish'])
        cold = report['cold']
        self.assertTrue(cold['all_lanes_paired'])
        self.assertEqual(cold['intermediate_slot_contents'], 'not observed')
        self.assertEqual(cold['native_frame_bytes'], 16)
        self.assertTrue({'sp', 'a0', 'a4', 'a5'} <= set(cold['joins']['boot']['written_gprs']))
        self.assertEqual(cold['joins']['finish']['written_gprs'], ['a5'])
        for side in ('parent', 'child'):
            stack = cold['stack_and_links'][side]
            self.assertEqual(stack['caller_sp'] - stack['frame_sp'], 16)
            self.assertEqual([c['return_link'] for c in stack['getter_calls']],
                             [0x84004eca, 0x84004eee, 0x84004f2c])
        for phase, sym, entry, link in self.inputs.boot['phases']['child']['calls']:
            call = cold['child_c_calls'][phase]
            self.assertEqual((call['symbol'], call['entry'], call['return_link']), (sym, entry, link))
            self.assertIn(link - call['site'], (2, 4))
            self.assertNotEqual(link, call['native_join'])
        stand = report['standalone']
        self.assertEqual(stand['fixtures'], 4)
        self.assertEqual(stand['public_returns'], {'parent': 6, 'child': 6})
        self.assertEqual(stand['measured_peak_stack_bytes'], {'parent': 0, 'child': 64})
        self.assertEqual(stand['written_gprs'], ['a1', 'a2', 'a3', 'a4', 'a5'])
        self.assertLess(len(json.dumps(report).encode('utf-8')), 12 * 1024)

    def test_same_json_different_raw_bytes_does_not_pass(self):
        changed = self.inputs.capture + b'\n'
        self.assertEqual(json.loads(changed), json.loads(self.inputs.capture))
        with self.assertRaisesRegex(ContractError, 'raw SHA256 differs from BOOT'):
            actual._capture(changed, self.inputs.boot)

    def test_bad_sp_or_ra_in_independent_projection(self):
        for key in ('sp', 'ra'):
            with self.subTest(field=key):
                boot = deepcopy(self.inputs.boot)
                boot['phases']['child']['stages']['regular_ptr']['before'][key] ^= 0x10
                with self.assertRaisesRegex(ContractError, r'child\.regular_ptr\.before: BOOT GPR/SP/RA'):
                    actual._capture(self.inputs.capture, boot)

    def test_matching_sides_and_rehashed_projections_do_not_replace_isa(self):
        # Rebind only test copies, on both sides, to isolate the ISA check.
        raw, boot = json.loads(self.inputs.capture), deepcopy(self.inputs.boot)
        for side in ('parent', 'child'):
            gprs = raw[side]['finish']['after']
            gprs[15] ^= 0x1000  # The finish AUIPC determines a5; it is not an arbitrary result.
            boot['phases'][side]['stages']['finish']['after']['gpr'] = sha256(pack('<32I', *gprs)).hexdigest()
        encoded = json.dumps(raw).encode('utf-8')
        boot['register_capture'] = sha256(encoded).hexdigest()
        actual._capture(encoded, boot)  # The negative really reaches the ISA layer.
        with self.assertRaisesRegex(ContractError, r'finish\.after native ISA:.*x15/a5'):
            actual._verify(replace(self.inputs, capture=encoded, boot=boot))

    def test_native_join_is_not_child_c_return_link(self):
        boot = deepcopy(self.inputs.boot)
        boot['phases']['child']['calls'][0][3] = self.inputs.build['paths']['boot']['join']
        with self.assertRaisesRegex(ContractError, 'C call entry/order/true return link mismatch'):
            actual._verify(replace(self.inputs, boot=boot))

    def test_leaf_c_source_link_is_not_public_return(self):
        leaf = deepcopy(self.inputs.leaf)
        child = next(iter(leaf['cases'].values()))['child']
        child['returns'][0]['link'] = child['source'][0][1]
        with self.assertRaisesRegex(ContractError, 'wrong public return link'):
            actual._verify(replace(self.inputs, leaf=leaf))


if __name__ == '__main__':
    unittest.main()
