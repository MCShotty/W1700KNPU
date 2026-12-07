"""Actual mounted-input qualification tests for W31 role 04."""
import json
import os
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import actual
import session as s


class ActualSessionReturnTests(unittest.TestCase):
    def test_missing_env_fails_closed(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(s.MissingEvidence):
                actual.check()

    def test_missing_elf_dir_fails_closed(self):
        with TemporaryDirectory() as empty:
            with patch.dict(os.environ, {
                "W31_HERE": empty, "W30_HERE": empty, "W31_HOST_ELFS": empty
            }, clear=True):
                with self.assertRaises(s.MissingEvidence):
                    actual.check()

    def test_measured_w31_public_return(self):
        report = actual.check()
        self.assertEqual(report["scope"], "offline-w31-public-session-return")
        self.assertFalse(report["physical"])
        self.assertFalse(report["endpoint_entered"])
        self.assertFalse(report["primary_returned"])
        self.assertEqual(report["elf_pins_verified"], 4)
        self.assertEqual(report["static_call_sites_verified"], len(s.CALLS))
        self.assertEqual(set(report["plans"]), {"together", "staggered"})
        for plan, expected_n in (("together", 4), ("staggered", 6)):
            for side in ("parent", "child"):
                row = report["plans"][plan][side]
                self.assertEqual(row["caller"], "mt76_npu_init")
                self.assertEqual(row["caller_resume"], 285274604)
                self.assertEqual(row["ret"], 302005324)
                self.assertEqual(row["result"], 0)
                self.assertEqual(row["completed_controls"], expected_n)
                self.assertFalse(row["endpoint_entered"])
        self.assertEqual(json.loads(json.dumps(report)), report)


if __name__ == "__main__":
    unittest.main()
