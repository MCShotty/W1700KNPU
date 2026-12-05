"""Mandatory mounted-input test and small pure controls for the byte checks."""

import json
import unittest

from actual import VerificationError, _changes_only, _match_original, check


class ActualTests(unittest.TestCase):
    def test_mounted_artifacts(self):
        result = check()
        self.assertEqual(result["wrappers"], {
            "band0": "0x8400ff88", "txcheck": "0x8400fb84", "pkt": "0x8400febe",
            "txpkt": "0x8400fb2e", "ba": "0x8400feac", "force": "0x8400ff0c",
        })
        self.assertEqual(result["wrapper_bytes"], 142)
        self.assertEqual(result["changed_wrapper_bytes"], 25)
        self.assertEqual(result["changed_code_bytes"], 147)
        self.assertEqual(json.loads(json.dumps(result)), result)

    def test_no_original_witness_can_disagree(self):
        pc = 0x1000
        good = b"ab"
        witnesses = dict(stock=good, parent=good, shipping=good)
        _match_original(good, pc, **witnesses)
        for role, label in (("stock", "stock ELF"), ("parent", "parent CODE"),
                            ("shipping", "shipping CODE")):
            with self.subTest(role=role):
                with self.assertRaisesRegex(VerificationError, label + ": byte mismatch at 0x00001001"):
                    _match_original(good, pc, **{**witnesses, role: b"ax"})

    def test_same_number_of_edits_cannot_spill_into_gap(self):
        base = 0x1000
        before = bytes(10)
        allowed = [(base + 1, base + 3), (base + 6, base + 8)]
        good = bytes((0, 1, 2, 0, 0, 0, 3, 4, 0, 0))
        self.assertEqual(_changes_only(before, good, allowed, base=base), 4)
        bad = bytearray(good)
        bad[2], bad[3] = 0, 2  # Same change count, but at the first forbidden byte.
        with self.assertRaisesRegex(VerificationError, "outside allowed spans: byte mismatch at 0x00001003"):
            _changes_only(before, bad, allowed, base=base)


if __name__ == "__main__":
    unittest.main()
