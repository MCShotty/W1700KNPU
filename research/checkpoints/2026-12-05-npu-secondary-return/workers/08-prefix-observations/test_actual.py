"""Offline tests; the integration case uses hosted evidence when supplied."""

import json
import os
import unittest

import actual


class CutTests(unittest.TestCase):
    def test_same_access_without_same_pc_is_not_an_exact_prefix(self):
        full = [[0x2000, "r", 0x1000, 4, 9], [0x2004, "w", 0x1004, 4, 2]]
        actual._compare_cut(full[:1], 0x2004, full, 1, "control")
        changed_pc = [[0x2002, *full[0][1:]]]
        self.assertEqual(changed_pc[0][1:], full[0][1:])
        with self.assertRaisesRegex(actual.EvidenceError, "exact PC-bearing prefix"):
            actual._compare_cut(changed_pc, 0x2004, full, 1, "changed PC")
        with self.assertRaisesRegex(actual.EvidenceError, "next unexecuted"):
            actual._compare_cut(full[:1], 0x2000, full, 1, "wrong halt")

    def test_different_before_cannot_be_used_as_exact_control(self):
        before = {"0x1000": actual._sha(b"fixture A")}
        other = {"0x1000": actual._sha(b"fixture B")}
        actual._same_before(before, dict(before), dict(before), "same before")
        with self.assertRaisesRegex(actual.EvidenceError, "before hashes differ"):
            actual._same_before(before, before, other, "wrong before")

    def test_equal_photos_do_not_prove_noop_store_was_skipped(self):
        before = {0x1000: bytes(4)}
        full = [[0x2000, "w", 0x1000, 4, 0]]
        self.assertEqual(actual._apply(before, full, "executed"), before)
        actual._compare_cut([], 0x2000, full, 0, "stopped")
        with self.assertRaisesRegex(actual.EvidenceError, "wrong event count"):
            actual._compare_cut(full, 0x2000, full, 0, "not stopped")


@unittest.skipUnless(os.environ.get("W27_HERE") and os.environ.get("W27_REPLAY"),
                     "hosted checkpoint and replay not supplied")
class HostedTests(unittest.TestCase):
    def test_all_actual_cuts_and_completed_controls(self):
        report = actual.check()
        expected = {
            "status": (2, "0x840064f4", "0x840064f4"),
            "table": (7, "0x84004d44", "0x8405983a"),
            "total": (8, "0x84004d4c", "0x8405983e"),
            "stat": (10, "0x84004d58", "0x84059848"),
            "cursor": (11, "0x84004d6e", "0x84004d6e"),
            "release": (13, "0x84006554", "0x84006554"),
        }
        self.assertLess(len(json.dumps(report).encode("utf-8")), 12 * 1024)
        self.assertEqual(report["checked_cases"], 12)
        self.assertEqual(report["controls"], ["h0", "h7"])
        cases = report["cases"]
        self.assertEqual(set(cases), {f"h{hart}:{phase}" for hart in (0, 7) for phase in expected})
        for hart in (0, 7):
            for phase, (count, parent, child) in expected.items():
                key = f"h{hart}:{phase}"
                with self.subTest(case=key):
                    row = cases[key]
                    self.assertEqual(row["control"], f"h{hart}")
                    self.assertEqual(row["events_per_side"], count)
                    self.assertEqual(row["halt_pc"], {"parent": parent, "child": child})
                    self.assertIs(row["status_read"], phase != "status")
                    self.assertIs(row["release_helper_entered"], phase == "release")
                    self.assertIs(row["release_write_observed"], False)
                    self.assertIs(row["caller_returned"], False)
        # h0's zero release store in the completed run changes no bytes.
        # The PC-bearing trace, not the final photograph, proves the cut.
        self.assertIs(cases["h0:release"]["photos_equal_completed"], True)
        self.assertIs(cases["h7:release"]["photos_equal_completed"], False)


if __name__ == "__main__":
    unittest.main()
