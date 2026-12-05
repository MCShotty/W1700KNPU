"""Host-sandbox tests; missing measured receipts are failures, never skips."""

from copy import deepcopy
import json
import unittest

import actual


class ActualTest(unittest.TestCase):
    def test_measured(self):
        summary = actual.check()
        self.assertEqual(json.loads(json.dumps(summary)), summary)
        self.assertTrue(summary["altered_read_metadata_rejected"])
        for side, calls in (
            ("parent", {"band_line": 0, "flag_store": 0, "flag_read": 0}),
            ("child", {"band_line": 1, "flag_store": 1, "flag_read": 3}),
        ):
            with self.subTest(side=side):
                provider = summary["provider"][side]
                self.assertEqual(provider["completed_sets"], 6)
                self.assertIs(provider["init_memory_resumed"], True)
                self.assertIs(provider["primary_returned"], False)
                self.assertIs(provider["stable_captured_zero"], True)
                self.assertEqual((provider["flag_writes"], provider["flag_reads"]), (1, 3))
                self.assertEqual(provider["direct_c_calls"], calls)
                separate = summary["standalone_boolean"][side]
                self.assertEqual(separate["completed_programs"], 3)
                self.assertEqual(separate["completed_calls"], 18)
                self.assertEqual((separate["flag_writes"], separate["flag_reads"]), (12, 36))
                self.assertEqual(separate["force_one_calls"], 6)
                self.assertGreaterEqual(separate["unchanged_force_calls"], 3)

    def test_unchanged_one_still_requires_the_middle_read(self):
        pair, _, _, cases = actual._load_bundle()
        pcs, _ = actual._layout(pair)
        actual._standalone(cases, pcs)
        altered = deepcopy(cases)
        for side in ("parent", "child"):
            force = altered["cohorts"][side][0]["rows"][4]
            self.assertEqual((force["function"], force["before"], force["value"], force["after"]),
                             ("force", 1, 1, 1))
            self.assertEqual(force["accesses"][2]["op"], "read")
            # Keep both images in agreement and leave their final bytes unchanged.
            del force["accesses"][2]
        with self.assertRaisesRegex(actual.EvidenceError,
                                    r"SCALAR_CASES\.parent\.program\[0\]\.call\[4\]"
                                    r"\.accesses: expected 4 recorded rows"):
            actual._standalone(altered, pcs)


if __name__ == "__main__":
    unittest.main()
