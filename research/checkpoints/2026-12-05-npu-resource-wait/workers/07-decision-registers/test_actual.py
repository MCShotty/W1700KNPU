"""Actual mounted-input qualification tests for W31 role 07."""
import json
import os
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import actual
import decision as dec


class ActualDecisionRegistersTests(unittest.TestCase):
    def test_missing_env_fails_closed(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(dec.MissingEvidence):
                actual.check()

    def test_missing_registers_fail_closed(self):
        with TemporaryDirectory() as empty:
            with patch.dict(os.environ, {
                "W31_HERE": empty,
                "W31_TOGETHER_REGISTERS": empty,
                "W31_STAGGERED_REGISTERS": empty,
            }, clear=True):
                with self.assertRaises(dec.MissingEvidence):
                    actual.check()

    def test_measured_w31_decision_registers(self):
        report = actual.check()
        self.assertEqual(report["scope"], "offline-w31-decision-registers")
        self.assertFalse(report["physical"])
        for plan in ("together", "staggered"):
            row = report["plans"][plan]
            self.assertEqual(row["decisions"], {"first": "wait", "retry": "span"})
            self.assertEqual(row["gprs_per_cutpoint"], 32)
            self.assertEqual(row["matched_cutpoints"], 4)
            self.assertEqual(row["child_reader_entries"], 2)
            self.assertEqual(row["native_delays_checked"], 2)
        self.assertEqual(report["isolated_cases"]["total_calls_verified"], 24)
        self.assertEqual(json.loads(json.dumps(report)), report)


if __name__ == "__main__":
    unittest.main()
