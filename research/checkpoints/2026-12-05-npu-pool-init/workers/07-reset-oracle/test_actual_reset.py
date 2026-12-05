"""Standalone adapter tests, with an explicitly gated canonical-input check."""

import os
import unittest
from unittest.mock import patch

import actual_reset as actual
import w26_reset as w


class AdapterTests(unittest.TestCase):
    def test_import_needs_no_runner_and_call_requires_opt_in(self):
        with patch.dict(os.environ, {'W26_ACTUAL': '0'}):
            with self.assertRaisesRegex(w.Mismatch, 'W26_ACTUAL=1'):
                actual.actual_inputs()

    def test_bounded_linked_store_decoder_with_scripted_instructions(self):
        base = 0x84059080
        code = bytes.fromhex('0100 2310f700 8280')  # c.nop, sh, c.jr
        symbol = {'pc': base, 'bytes': len(code)}
        self.assertEqual(actual._linked_store(code, base, symbol), base + 2)
        with self.assertRaisesRegex(w.Mismatch, 'instruction size'):
            actual._linked_store(code, base, dict(symbol, bytes=4))
        with self.assertRaisesRegex(w.Mismatch, 'single SH'):
            actual._linked_store(code[:6] + code[2:6], base, dict(symbol, bytes=10))

    def test_projection_preserves_order_and_does_not_hide_extra_body_accesses(self):
        # Scripted inputs only: not evidence from the public image runner.
        scratch, table, regular = 0x1000, 0x3000, 0x4000
        marks = [['acquire-A', w.ACQUIRE, 0x84004e2c], ['acquire-B', w.ACQUIRE, 0x84004e38]]
        read = ['r', 0x2000, 4, table]
        store = ['w', table, 2, 0]
        same_value_regular_store = ['w', regular, 2, 0]
        access = [['r', w.A, 4, 29], ['w', scratch, 4, 0], ['r', scratch+4, 4, 1],
                  ['r', w.B, 4, 28], ['w', scratch+8, 4, 0], ['r', scratch+12, 4, 1],
                  read, store, same_value_regular_store]
        want = [('call', w.ACQUIRE, w.A, 0x84004e2c), ('call', w.ACQUIRE, w.B, 0x84004e38),
                read, store, same_value_regular_store]
        self.assertEqual(list(actual._body_events(iter(access), marks, scratch, 16)), want)
        with self.assertRaisesRegex(w.Mismatch, 'helper access envelope'):
            list(actual._body_events(access[:1] + [store] + access[1:], marks, scratch, 16))
        with self.assertRaisesRegex(w.Mismatch, 'without descriptor read'):
            list(actual._body_events(access[:3], marks, scratch, 16))

    def test_expanded_boot_evidence_requires_complete_counts(self):
        reads = [[0x84004f0a, False], [0x84004f16, True]]
        loops = {k: {'ordered': k} for k in actual._BOOT_LOOPS}
        sequence = ([['store', name, *fields] for name, fields in actual._BOOT_FIELDS.items()]
                    + [['getter', *g] for g in actual._BOOT_GETTERS]
                    + [['fill', k, n, k] for k, (n, _) in actual._BOOT_LOOPS.items()]
                    + [['resident', *r] for r in reads] + [['wait', 100, 0x84004f16]])
        record = dict(sequence=sequence, loops=loops, wait_entries=1, resident_reads=reads,
                      pointer_publications_match=True)
        actual._check_sequence(record)
        with self.assertRaisesRegex(w.Mismatch, 'fixed-field store count'):
            actual._check_sequence(dict(record, sequence=sequence[1:]))
        with self.assertRaisesRegex(w.Mismatch, 'pointer publication'):
            actual._check_sequence(dict(record, pointer_publications_match=False))


@unittest.skipUnless(os.environ.get('W26_ACTUAL') == '1', 'requires scoped optional W26 actual inputs')
class ActualResetTests(unittest.TestCase):
    def test_pinned_public_reinit_in_both_placements(self):
        report = actual.actual_inputs()
        self.assertEqual(report['limits'], dict(physical=False, handoff=False, fixture_outstanding=0))
        self.assertEqual(len(report['pair_sha256']), 64)
        reset = report['public_reset']
        self.assertEqual(reset['hart'], 0)
        self.assertEqual(reset['prior_halfwords_verified_per_case'], 0x4000)
        self.assertEqual(reset['regular_halfwords_unchanged_per_case'], 0x7000)
        self.assertIs(reset['full_guards_unchanged'], True)
        self.assertEqual(reset['guard_bytes_per_region'], [256, 3840])
        want = {
            'table-first': (0, 3, 7, [71, 94], False),
            'table-middle': (8192, 8195, 8199, [71, 94], False),
            'table-last': (16383, 16386, 16390, [71, 94], False),
            'clear-consumer': (16384, 16387, 16391, [71, 94], False),
            'clear-producer': (16384, 16388, 16392, [0, 94], False),
            'caller': (16384, 16391, 16397, [0, 0], True),
        }
        self.assertEqual(set(reset['cases']), {'normal', 'swapped'})
        for name, cases in reset['cases'].items():
            self.assertEqual(set(cases), set(want))
            for stop, expected in want.items():
                with self.subTest(placement=name, stop=stop):
                    seen = cases[stop]
                    self.assertEqual(tuple(seen[k] for k in ('index_stores_verified', 'body_events',
                                                            'raw_events', 'cursors', 'returned')), expected)
        boot = report['recorded_boot']
        self.assertEqual(len(boot['record_sha256']), 64)
        self.assertEqual(boot['getter_calls_per_side'], 3)
        self.assertEqual(boot['fill_halfwords'], {'small': 16384, 'regular': 28672, 'zero': 28672})
        self.assertEqual(boot['fixed_stores_per_side'], 15 if boot['expanded_sequence'] else None)


if __name__ == '__main__':
    unittest.main()
