"""Qualification regression for the measurement-only capture sidecar."""

import json
import os
from pathlib import Path
import unittest
from unittest import mock

import actual


@unittest.skipUnless("W27_CAPTURE" in os.environ, "local qualification captures not supplied")
class SidecarPairing(unittest.TestCase):
    def test_mismatched_sidecar_counter_is_rejected(self):
        target = Path(os.environ["W27_CAPTURE"]) / "candidate" / "row.json"
        read_bytes = Path.read_bytes

        def read_with_changed_counter(path):
            data = read_bytes(path)
            if path != target:
                return data
            counters = json.loads(data)
            counters["requests"] += 1
            return json.dumps(counters).encode("utf-8")

        # Change only the returned sidecar counter; all receipts and files stay intact.
        with mock.patch.object(Path, "read_bytes", read_with_changed_counter):
            with self.assertRaisesRegex(
                actual.EvidenceError, r"^candidate/row\.json vs measured counters: mismatch$"
            ):
                actual.check()


if __name__ == "__main__":
    unittest.main()
