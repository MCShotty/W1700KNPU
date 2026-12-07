"""Actual mounted-input qualification tests for W31 role 08."""
import json
import os
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import actual
import clear as cl


class ActualClearProvenanceTests(unittest.TestCase):
    def test_missing_env_fails_closed(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(cl.EvidenceError):
                actual.check()

    def test_missing_files_fail_closed(self):
        with TemporaryDirectory() as empty:
            with patch.dict(os.environ, {
                "W31_HERE": empty, "W30_HERE": empty,
                "W31_TOGETHER_OBSERVATIONS": empty, "W31_STAGGERED_OBSERVATIONS": empty,
            }, clear=True):
                with self.assertRaises(cl.EvidenceError):
                    actual.check()

    def test_measured_w31_clear_provenance(self):
        report = actual.check()
        self.assertEqual(report["scope"], "offline-w31-clear-provenance")
        self.assertFalse(report["physical"])
        self.assertEqual(report["historical_cross_check"], "matched")
        self.assertEqual(report["device_ownership"], "not established")
        self.assertEqual(report["device_readiness"], "not established")
        for plan in ("together", "staggered"):
            for side in ("parent", "child"):
                row = report["plans"][plan][side]
                self.assertEqual(row["clear_halfwords"], 28672)
                self.assertEqual(row["clear_bytes"], 57344)
                self.assertTrue(row["clear_after_retry_and_inside_set32"])
                self.assertEqual(row["rx_l2_clear_words"], 65536)
                self.assertEqual(row["rx_ids_paired"], 2048)
                self.assertEqual(row["rx_descriptor_events"], 8192)
                self.assertTrue(row["rx_strictly_after_clear"])
        self.assertEqual(json.loads(json.dumps(report)), report)


if __name__ == "__main__":
    unittest.main()
