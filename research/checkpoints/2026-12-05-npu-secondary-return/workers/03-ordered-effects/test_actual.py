"""Qualification tests; the controls mutate only in-memory copies of real detail."""

from copy import deepcopy
import json
import os
import unittest

import actual


@unittest.skipUnless('W27_REPLAY' in os.environ, 'requires the local qualification captures')
class ActualReturns(unittest.TestCase):
    def test_complete_public_singles(self):
        report = actual.check()
        self.assertEqual(report['cases_checked'], 24)
        self.assertEqual(report['image_histories_checked'], 48)
        self.assertIs(report['physical'], False)
        self.assertEqual(report['device_owned_ids'], 0)
        self.assertLess(len(json.dumps(report).encode('utf-8')), 12 * 1024)
        rows = report['cases']
        self.assertEqual(rows['h0:empty']['secondary_after'], [34, 42, 0, 19])
        self.assertEqual(rows['h0:empty']['events_each'], 12)
        self.assertEqual(rows['h0:last']['secondary_after'][0], 0)
        self.assertEqual(rows['h2:middle']['secondary_after'], [17, 0, 257, 0])
        self.assertEqual(rows['h2:middle']['events_each'], 14)
        self.assertEqual(rows['h7:last-room']['secondary_after'], [16383, 0, 16382, 0xffffffff])

    def test_reject_reordered_disjoint_writes_with_same_final_photo(self):
        e = actual._load()
        name = 'h2:middle'
        original = e.rows[name]
        edited = deepcopy(original)
        detail = edited['raw']['child']['detail']
        target = edited['small'] + 2 * edited['slot']
        i = next(i for i, event in enumerate(detail) if event[1:4] == ['w', target, 2])
        self.assertEqual(detail[i + 1][1:4], ['w', actual.TOTAL, 4])
        detail[i], detail[i + 1] = detail[i + 1], detail[i]
        # These writes are to disjoint mappings, with no intervening read.
        # The same actions and photos do not suffice if their order differs.
        old = original['raw']['child']
        self.assertCountEqual(map(tuple, detail), map(tuple, old['detail']))
        self.assertEqual(edited['raw']['child']['after'], old['after'])
        self.assertEqual(edited['raw']['child']['stages'], old['stages'])
        with self.assertRaisesRegex(actual.VerificationError, 'child: ordered functional access'):
            actual._check_case(e, name, edited)

    def test_reject_cursor_publication_at_wrong_pc(self):
        e = actual._load()
        name = 'h0:last'
        edited = deepcopy(e.rows[name])
        detail = edited['raw']['parent']['detail']
        store = next(event for event in detail if event[1:4] == ['w', actual.CURSOR, 2])
        self.assertEqual(store[0], actual.CURSOR_SH)
        store[0] += 2  # Same functional tuple, but not the recorded native SH.
        with self.assertRaisesRegex(actual.VerificationError, 'parent: cursor store is not at native SH'):
            actual._check_case(e, name, edited)


if __name__ == '__main__':
    unittest.main()
