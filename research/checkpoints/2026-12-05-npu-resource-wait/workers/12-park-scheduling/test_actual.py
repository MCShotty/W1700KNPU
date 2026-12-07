"""Actual mounted-input qualification tests for W31 role 12."""
import json
import os
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import actual
import parking as pk


class ActualParkSchedulingTests(unittest.TestCase):
    def test_missing_env_fails_closed(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(pk.EvidenceError):
                actual.check()

    def test_missing_receipts_fail_closed(self):
        with TemporaryDirectory() as empty:
            with patch.dict(os.environ, {"W31_HERE": empty, "W30_HERE": empty}, clear=True):
                with self.assertRaises(pk.EvidenceError):
                    actual.check()

    def test_measured_w31_park_scheduling(self):
        report = actual.check()
        self.assertEqual(report["scope"], "offline-w31-park-scheduling")
        self.assertFalse(report["physical"])
        self.assertTrue(report["historical_lineage_matches"])
        self.assertEqual(report["device_completion"], "not-established")
        self.assertEqual(report["device_retirement"], "not-established")
        for side in ("parent", "child"):
            t = report["plans"]["together"][side]
            s = report["plans"]["staggered"][side]
            self.assertEqual(t["status_masks"], [255])
            self.assertEqual(t["status_classifications"], ["full"])
            self.assertEqual(s["status_masks"], [1, 15, 255])
            self.assertEqual(s["status_classifications"], ["partial", "partial", "full"])
            self.assertEqual(t["park_write_count"], 8)
            self.assertEqual(s["park_write_count"], 8)
            self.assertEqual(t["admission"], 0)
            self.assertEqual(s["admission"], 0)
        self.assertEqual(json.loads(json.dumps(report)), report)


if __name__ == "__main__":
    unittest.main()
