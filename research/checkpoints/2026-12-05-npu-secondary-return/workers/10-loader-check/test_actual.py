"""Focused tests for the role-10 actual-input adapter."""

import json
import os
from pathlib import Path
import unittest
from unittest import mock

import actual


class OfflineControls(unittest.TestCase):
    def test_no_receipt_only_mode(self):
        with mock.patch.dict(os.environ, {"W27_HERE": "not-read"}, clear=True):
            with self.assertRaisesRegex(actual.EvidenceError, r"W27_CAPTURE.*no digest-only mode"):
                actual.check()

    def test_damage_counts_bits_not_changed_bytes(self):
        clean = b"\x00\x00\xa5"
        self.assertEqual(actual._payload_damage(clean, b"\x00\x04\xa5", 2), {
            "bits": 1, "byte_offset": 1, "xor_mask": 4, "descriptor_offset": 2,
        })
        with self.assertRaisesRegex(actual.EvidenceError, "found 2"):
            actual._payload_damage(clean, b"\x00\x05\xa5", 2)
        with self.assertRaisesRegex(actual.EvidenceError, "not in payload"):
            actual._payload_damage(clean, b"\x00\x00\xa4", 2)

    def test_each_rejected_destination_is_compared_as_bytes(self):
        capture = {"copied": b"code seed", "before_code": b"code seed",
                   "published_data": b"data seed", "before_data": b"data seed"}
        self.assertEqual(actual._destinations(capture, False, "control"),
                         {"code_unchanged": True, "data_unchanged": True})
        for field, region in (("copied", "CODE"), ("published_data", "DATA")):
            with self.subTest(region=region):
                changed = dict(capture)
                changed[field] = b"changed!!"
                with self.assertRaisesRegex(actual.EvidenceError, f"changed {region} destination"):
                    actual._destinations(changed, False, "control")


@unittest.skipUnless("W27_CAPTURE" in os.environ, "local qualification captures not supplied")
class Qualification(unittest.TestCase):
    def test_actual_captures(self):
        report = actual.check()
        self.assertEqual(report["mode"], "actual-captures")
        self.assertEqual(report["capture_files_checked"], 48)
        self.assertEqual(report["row_files_checked"], 8)
        self.assertIs(report["physical"], False)
        self.assertIs(report["production_selected"], False)
        cases = report["cases"]
        rejected = {name for name, case in cases.items() if case["measurements"]["result"] == -22}
        self.assertEqual(rejected, {"corrupt-data-payload", "mixed-code", "mixed-data",
                                    "new-code-parent-data", "parent-code-new-data"})
        for name in rejected:
            with self.subTest(case=name):
                self.assertIs(cases[name]["code_unchanged"], True)
                self.assertIs(cases[name]["data_unchanged"], True)
        self.assertEqual({name for name, case in cases.items() if case["measurements"]["result"] == 0},
                         {"candidate", "previous", "repeated"})
        self.assertEqual(cases["previous"]["code_cohort"], "W26")
        self.assertEqual(cases["mixed-code"]["data_cohort"], "legacy-selected")
        self.assertEqual(cases["new-code-parent-data"]["data_cohort"], "W26")
        self.assertEqual(report["one_bit_damage"]["bits"], 1)
        self.assertLess(report["one_bit_damage"]["byte_offset"], 25600)
        self.assertLess(len(json.dumps(report).encode("utf-8")), 12 * 1024)

    def test_cannot_replace_a_missing_capture_with_pins(self):
        # Withhold one read, without modifying host files or receipt evidence.
        withheld = Path(os.environ["W27_CAPTURE"]) / "candidate" / "DATA-published.bin"
        read_bytes = Path.read_bytes

        def read_without_one_capture(path):
            if path == withheld:
                raise FileNotFoundError(str(path))
            return read_bytes(path)

        with mock.patch.object(Path, "read_bytes", read_without_one_capture):
            with self.assertRaisesRegex(actual.EvidenceError, r"DATA-published\.bin: cannot read"):
                actual.check()


if __name__ == "__main__":
    unittest.main()
