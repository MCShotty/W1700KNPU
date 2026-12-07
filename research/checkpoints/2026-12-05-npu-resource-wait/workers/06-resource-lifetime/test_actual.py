"""Actual mounted-input qualification tests for W31 role 06."""
import json
import os
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import actual


class ActualResourceLifetimeTests(unittest.TestCase):
    def test_missing_env_fails_closed(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(actual.LifetimeError):
                actual.check()

    def test_missing_observations_fail_closed(self):
        with TemporaryDirectory() as empty:
            with patch.dict(os.environ, {
                "W31_HERE": empty, "W30_HERE": empty,
                "W31_TOGETHER_OBSERVATIONS": empty, "W31_STAGGERED_OBSERVATIONS": empty,
            }, clear=True):
                with self.assertRaises(actual.LifetimeError):
                    actual.check()

    def test_measured_w31_resource_lifetimes(self):
        report = actual.check()
        self.assertEqual(report["scope"], "offline-w31-resource-lifetime")
        self.assertFalse(report["physical"])
        self.assertEqual(report["bootstrap_reference"], "reference_checked")
        self.assertEqual(report["physical_ownership"], "not_established")
        for plan in ("together", "staggered"):
            p = report["plans"][plan]["parent"]
            c = report["plans"][plan]["child"]
            self.assertEqual(p["txcheck_read_pcs"], [0x84004F0A, 0x84004F16])
            self.assertEqual(c["txcheck_read_pcs"], [0x8405D030])
            for row in (p, c):
                self.assertEqual(row["counts"], {"pkt": 2, "ba": 2, "txpkt": 2051, "txcheck": 4})
                self.assertEqual(row["txpkt_read_count"], 2049)
                self.assertEqual(row["pkt_read_count"], 0)
                self.assertEqual(row["ba_read_count"], 0)
                self.assertEqual(row["decisions_checked"], 2)
        self.assertEqual(json.loads(json.dumps(report)), report)


if __name__ == "__main__":
    unittest.main()
