"""Opt-in checks against the host-supplied checkpoint files, not a workload."""
import copy
import hashlib
import json
import os
import unittest

from w24_evidence_join import EvidenceError, actual_inputs, join


HAVE_CODE_CONFIG = any(os.environ.get(k) for k in ('W24_PARENT_CODE', 'W24_CHILD_CODE'))


@unittest.skipUnless(HAVE_CODE_CONFIG, 'host-only: set W24_PARENT_CODE and W24_CHILD_CODE')
class ActualInputsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # A partial configuration is an error, not a skipped positive result.
        cls.inputs = actual_inputs()
        cls.report = join(cls.inputs)

    def test_exact_two_original_edges_in_the_two_checked_raw_images(self):
        r = self.report['caller_coverage']
        self.assertEqual(r['parent_code_sha256'], '55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac')
        self.assertEqual(r['child_code_sha256'], '493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab')
        self.assertEqual([(e['pc'], e['target'], e['link'], e['rd'], e['width']) for e in r['edges']], [
            (0x8400ED8E, 0x84009DA4, 0x8400ED92, 1, 4),
            (0x8400EDD8, 0x84009DA4, 0x8400EDDC, 1, 4),
        ])
        p = self.inputs['parent_code']
        c = self.inputs['child_code']
        self.assertEqual(p[0xec48:0xee0a], c[0xec48:0xee0a])
        self.assertEqual(r['worker_window_sha256'], hashlib.sha256(p[0xec48:0xee0a]).hexdigest())
        for e in r['edges']:
            self.assertEqual(set(e['arguments']), {'a0', 'a1'})
            defs = [d for a in e['arguments'].values() for d in a['definitions']]
            for d in [e] + defs:
                offset = d['pc'] - 0x84000000
                self.assertEqual(p[offset:offset+d['width']], bytes.fromhex(d['encoding']))
                self.assertEqual(c[offset:offset+d['width']], bytes.fromhex(d['encoding']))
            for a in e['arguments'].values():
                # No guessed constants: a known value must have byte evidence;
                # other values must include an explicit unresolved input.
                self.assertTrue(a['definitions'] if a['value'] is not None else a['unresolved'])

    def test_cold_is_nonentry_not_a_worker_trace(self):
        cold = self.report['cold_coverage']
        self.assertEqual(set(cold['w24']), {'parent', 'child'})
        self.assertEqual(len(cold['w23']), 3)
        for cohort in (*cold['w24'].values(), *cold['w23'].values()):
            self.assertGreater(cohort['positive_startup_counts']['worker'], 0)
            self.assertEqual(cohort['watched_zero_counts']['rx_service'], 0)
            self.assertFalse(cohort['public_entry_observed'])
        for cohort in cold['w24'].values():
            self.assertEqual(cohort['watched_zero_counts']['outer_dispatch'], 0)
            self.assertEqual(cohort['watched_zero_counts']['outer_c'], 0)
        self.assertIsNone(cold['worker_callsite_counts'])
        self.assertFalse(cold['worker_public_edges_observed'])

    def test_callable_service_uses_wrapper_and_real_helper_links(self):
        s = self.report['selected_integrated_coverage']
        self.assertEqual(s['routes'], {'parent': [0x84009DA4], 'child': [0x84009DA4, 0x84058800, 0x84058814]})
        self.assertEqual(s['selectors_observed'], [0, 1])
        wrapper = s['wrapper']
        self.assertEqual([(e['pc'], e['target'], e['rd'], e['link'])
                          for e in wrapper['normal_no_link_transfers']], [
            (0x84009DA4, 0x84058800, 0, None), (0x84058808, 0x84058814, 0, None),
        ])
        self.assertEqual(wrapper['fallback_no_link_transfer']['target'], 0x84009DA8)
        self.assertTrue({
            ('forward', 0x84058902, 0x84057400, 0x84058906),
            ('publish', 0x84058966, 0x84057200, 0x8405896A),
            ('publish', 0x840589D2, 0x84057200, 0x840589D6),
            ('pop', 0x840588B8, 0x84004C16, 0x840588BC),
            ('empty-delay', 0x840589A4, 0x8400BAD6, 0x840589A8),
        }.issubset({(h['helper'], h['pc'], h['target'], h['link']) for h in s['helpers']['child']}))
        self.assertEqual(wrapper['sections']['.outer_text']['sha256'],
                         'a0565088b5f472e26240f389f9d5e76a59e6c0873a03c7a2f45733be92075690')
        standalone = self.report['standalone_coverage']
        self.assertEqual(standalone['proposal_text_sha256'],
                         '1466d84dac4c7f9b9fd49d94064d5b255285fcaeb762eadf956a8f4668ac33db')
        self.assertFalse(standalone['linked_into_candidate'])
        self.assertTrue(s['ordinary_fixture_caller'])
        self.assertFalse(s['production_selected'])
        self.assertFalse(self.report['natural_selection_observed'])

    def test_swap_actual_code_is_rejected(self):
        data = dict(self.inputs, parent_code=self.inputs['child_code'], child_code=self.inputs['parent_code'])
        with self.assertRaises(EvidenceError):
            join(data)

    def test_transplant_actual_parent_helper_edge_to_child_is_rejected(self):
        data = copy.deepcopy(self.inputs)
        case = next(c for c in data['service']['cases'].values() if c['calls']['child'] and c['calls']['parent'])
        case['calls']['child'][0] = case['calls']['parent'][0].copy()
        data['receipt_bytes']['service'] = (json.dumps(data['service'], sort_keys=True) + '\n').encode()
        with self.assertRaises(EvidenceError):
            join(data)


if __name__ == '__main__':
    unittest.main()
