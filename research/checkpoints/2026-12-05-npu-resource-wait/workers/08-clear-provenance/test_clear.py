"""Tests over the reduced evidence in s2/s3; no generated guest I/O."""

import copy
import unittest

from clear import EvidenceError, audit_history, verify_clear_walk


STORED = 'dc37ea2681293c2e9781da8029a9c2777c59f29f8028d48d5a2244ba26c66853'
INCOMING = '225eb5b49d2541a70fa53812547a634a908181ae1cc092f89a0d7d5f9fe94f4a'


def historical():
    # Only fields used by the checker. s2 reports this same sequence in each
    # cohort; each gets its own independent copy for inert metadata controls.
    row = {
        'before': [['store', 2214592662, 'zero'], ['builder-read', 2214612746, 'zero']],
        'events': [
            ['submit', 32, 3],
            ['store', 2214650656, STORED],
            ['guest-reply', 32, 2214873022],
            ['mailbox-return', 32, 7],
            ['wait', 2214609418, 100],
            ['builder-read', 2214612758, STORED],
            ['reply', 32, 3],
        ],
        'setter_input': INCOMING,
        'resident_value': STORED,
        'clear_halfwords': 28672,
    }
    resources = {
        'exercised': ['parent', 'child'],
        'native': {'txcheck': {
            'operation': 32, 'entry': 2214650638, 'store_pc': 2214650656,
            'same_word': False, 'incoming': INCOMING, 'stored': STORED,
        }},
    }
    return {'cohorts': {'parent': copy.deepcopy(row), 'child': row}}, resources


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.wait, self.resources = historical()
        self.child = self.wait['cohorts']['child']

    def test_agreeing_reductions_are_not_current_or_device_proof(self):
        report = audit_history(self.wait, self.resources)
        for name in ('parent', 'child'):
            self.assertTrue(report['historical'][name]['ordered_reduced_chain_matches'])
            self.assertEqual(report['historical'][name]['historically_reported_clear_halfwords'], 28672)
        self.assertFalse(report['current_generation_verified'])
        self.assertEqual(report['cpu_clear'], 'not established by reduced summaries')
        self.assertEqual(report['device_ownership'], 'not established')
        self.assertEqual(report['device_readiness'], 'not established')

    def test_no_borrowing_initial_read_from_other_cohort(self):
        self.child['before'].pop()
        with self.assertRaisesRegex(EvidenceError, r'child\.before'):
            audit_history(self.wait, self.resources)

    def test_original_zero_is_required(self):
        self.child['before'][1][-1] = STORED
        with self.assertRaisesRegex(EvidenceError, r'child\.before'):
            audit_history(self.wait, self.resources)

    def test_reread_must_match_published_value_not_incoming(self):
        self.child['events'][5][-1] = INCOMING
        with self.assertRaisesRegex(EvidenceError, r'child\.events'):
            audit_history(self.wait, self.resources)

    def test_callback_pc_comes_from_native_summary(self):
        self.resources['native']['txcheck']['store_pc'] = self.resources['native']['txcheck']['entry']
        with self.assertRaisesRegex(EvidenceError, 'store_pc'):
            audit_history(self.wait, self.resources)

    def test_distinct_reply_and_delay_order(self):
        for first, second in ((2, 6), (3, 6), (4, 5)):
            with self.subTest(swapped=(first, second)):
                wait = copy.deepcopy(self.wait)
                events = wait['cohorts']['child']['events']
                events[first], events[second] = events[second], events[first]
                with self.assertRaisesRegex(EvidenceError, r'child\.events'):
                    audit_history(wait, self.resources)

    def test_numeric_equality_does_not_hide_wrong_type(self):
        self.child['events'][4][-1] = 100.0
        with self.assertRaisesRegex(EvidenceError, r'child\.events'):
            audit_history(self.wait, self.resources)

    def test_count_cannot_supply_missing_bounds_or_steps(self):
        # There are no real bounds or store-step records in s2/s3. Do not
        # manufacture them just to build a positive walk fixture.
        with self.assertRaisesRegex(EvidenceError, 'bounds'):
            verify_clear_walk(start=None, stop=None, regular_halfwords=28672,
                              retry_step=None, enter_step=None, exit_step=None, stores=())


if __name__ == '__main__':
    unittest.main()
