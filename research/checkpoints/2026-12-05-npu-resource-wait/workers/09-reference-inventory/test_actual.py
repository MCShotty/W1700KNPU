"""Actual mounted-input qualification tests for W31 role 09."""
import json
import os
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import actual
import inventory as inv


class ActualReferenceInventoryTests(unittest.TestCase):
    def test_missing_env_fails_closed(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(inv.EvidenceError):
                actual.check()

    def test_missing_files_fail_closed(self):
        with TemporaryDirectory() as empty:
            with patch.dict(os.environ, {
                "W31_HERE": empty,
                "W31_TOGETHER_OBSERVATIONS": empty,
                "W31_STAGGERED_OBSERVATIONS": empty,
            }, clear=True):
                with self.assertRaises(inv.EvidenceError):
                    actual.check()

    def test_measured_w31_reference_inventory(self):
        report = actual.check()
        self.assertEqual(report["scope"], "offline-w31-reference-inventory")
        self.assertFalse(report["physical"])
        self.assertEqual(report["reference_counts"], {"ba": 6, "pkt": 13, "txcheck": 3, "txpkt": 5})
        self.assertEqual(report["distinct_original_functions"], 26)
        for plan in ("together", "staggered"):
            p = report["plans"][plan]["parent"]
            c = report["plans"][plan]["child"]
            self.assertEqual(p["txcheck_read_mapped_entries"], [0x84004E76])
            self.assertEqual(p["txcheck_read_unmapped_pcs"], [])
            self.assertEqual(c["txcheck_read_mapped_entries"], [])
            self.assertEqual(c["txcheck_read_unmapped_pcs"], [0x8405D030])
            self.assertEqual(c["txpkt_read_unmapped_pcs"], [0x84055BC6, 0x84055C3C])
            self.assertEqual(c["pkt_bounded_reads"], 0)
            self.assertEqual(c["ba_bounded_reads"], 0)
        self.assertEqual(json.loads(json.dumps(report)), report)


if __name__ == "__main__":
    unittest.main()
