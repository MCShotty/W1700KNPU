"""Regression for the RX ordering subspan and the full receipt body (s5)."""
import hashlib
import unittest
from copy import deepcopy

import actual as a


class TestArtifactRoles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, _, _, cls.ordering, _, _ = a._receipts()
        cls.snapshots, _ = a._snapshots()
        cls.first_pc = cls.ordering["first_fence"]
        cls.first_offset = cls.first_pc - a.p.BASE

    def test_report_keeps_the_two_spans_separate(self):
        report = a._verify_ordering(self.snapshots, self.ordering)
        body = report["fence_body"]
        self.assertEqual(report["bytes"], 10)
        self.assertEqual((body["pc"], body["bytes"]), (self.first_pc - 2, 16))
        self.assertEqual(set(body["sha256_by_side"]), set(a.SIDES))
        for side in a.SIDES:
            with self.subTest(side=side):
                code = self.snapshots[side].code
                offset = self.first_offset
                subspan_sha = hashlib.sha256(code[offset:offset + 10]).hexdigest()
                body_start = offset - 2
                body_sha = hashlib.sha256(code[body_start:body_start + 16]).hexdigest()
                self.assertEqual(report["sha256"], subspan_sha)
                self.assertEqual(body["sha256_by_side"][side], body_sha)
                self.assertEqual(body_sha, self.ordering["cohorts"][side]["fence_body"])
                self.assertNotEqual(subspan_sha, body_sha)

    def test_subspan_digest_cannot_substitute_for_receipt_digest(self):
        for side in a.SIDES:
            with self.subTest(side=side):
                offset = self.first_offset
                code = self.snapshots[side].code
                # Substitute only in a copy of the receipt; all snapshots are unchanged.
                wrong = deepcopy(self.ordering)
                wrong["cohorts"][side]["fence_body"] = hashlib.sha256(code[offset:offset + 10]).hexdigest()
                with self.assertRaisesRegex(a.VerificationError, f"^{side} RX fence body: SHA-256 mismatch$"):
                    a._verify_ordering(self.snapshots, wrong)


if __name__ == "__main__":
    unittest.main()
