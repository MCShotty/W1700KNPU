"""Actual mounted-input qualification tests for W31 role 05."""
import json
import os
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import actual


class ActualControlContinuityTests(unittest.TestCase):
    def test_missing_env_fails_closed(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(actual.ContinuityError):
                actual.check()

    def test_missing_files_fail_closed(self):
        with TemporaryDirectory() as empty:
            with patch.dict(os.environ, {
                "W31_HERE": empty, "W30_HERE": empty, "W31_HOST_ELFS": empty
            }, clear=True):
                with self.assertRaises((actual.ContinuityError, OSError)):
                    actual.check()

    def test_measured_w31_control_continuity(self):
        report = actual.check()
        self.assertEqual(report["scope"], "offline-w31-control-continuity")
        self.assertFalse(report["physical"])
        self.assertEqual(report["historical_baseline"], "verified")
        self.assertEqual(report["plans"]["together"]["verified_control_prefix"], 3)
        self.assertEqual(report["plans"]["together"]["verified_status_polls"], 1)
        self.assertEqual(report["plans"]["staggered"]["verified_control_prefix"], 5)
        self.assertEqual(report["plans"]["staggered"]["verified_status_polls"], 3)
        for plan in ("together", "staggered"):
            self.assertEqual(report["plans"][plan]["state"], "verified")
            self.assertTrue(report["plans"][plan]["same_verified_control_path"])
            self.assertTrue(report["plans"][plan]["control_bind_entry_observed"])
            self.assertFalse(report["plans"][plan]["pci_endpoint_entered"])
            self.assertTrue(report["plans"][plan]["provider_returned"])
        self.assertEqual(json.loads(json.dumps(report)), report)


if __name__ == "__main__":
    unittest.main()
