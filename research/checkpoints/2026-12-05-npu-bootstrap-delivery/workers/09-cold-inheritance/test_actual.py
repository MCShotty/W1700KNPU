"""Offline integration check; missing or incompatible mounted inputs fail."""

import copy
import json
import unittest

from actual import EvidenceError, _compare_cohorts, check


class ActualTests(unittest.TestCase):
    def test_local_captures(self):
        summary = check()
        self.assertIsInstance(summary, dict)
        self.assertTrue(summary)
        self.assertEqual(json.loads(json.dumps(summary, allow_nan=False)), summary)


class PairedProjectionTests(unittest.TestCase):
    def test_only_the_intended_differences(self):
        # Small pure control: no mounted files or generated requests.
        expected = {
            "descriptor_events": 8, "workers": "a" * 64, "terminal": {"3": 20},
            "samples": [{"admission": 0, "parked": [1]} for _ in range(2)],
        }
        pair = {
            "parent": {**copy.deepcopy(expected), "pre": {"image": "parent"}, "source": []},
            "child": {**copy.deepcopy(expected), "pre": {"image": "child"}, "source": [
                [0, "w29_read_byte"], [0, "w29_read_word"], [0, "w29_read_word"],
                [0, "w29_read_word"], [0, "w29_read_word"], [0, "w29_read_byte"],
            ]},
        }
        self.assertEqual(_compare_cohorts(pair, expected), expected)

        for key, value in (("descriptor_events", 9), ("workers", "b" * 64),
                           ("terminal", {"3": 22})):
            with self.subTest(key=key):
                bad = copy.deepcopy(pair)
                bad["child"][key] = value
                with self.assertRaisesRegex(EvidenceError, rf"child\.{key}"):
                    _compare_cohorts(bad, expected)

        bad = copy.deepcopy(pair)
        visits = bad["child"]["source"]
        visits[0], visits[1] = visits[1], visits[0]  # Same counts, wrong order.
        with self.assertRaisesRegex(EvidenceError, r"child\.source"):
            _compare_cohorts(bad, expected)

        bad = copy.deepcopy(pair)
        for row in bad.values():
            row["samples"][1]["admission"] = 1  # Matching images are not sufficient.
        with self.assertRaisesRegex(EvidenceError, r"parent\.samples\[1\]\.admission"):
            _compare_cohorts(bad, expected)


if __name__ == "__main__":
    unittest.main()
