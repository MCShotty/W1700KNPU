"""Exercise the board-side collector on synthetic debugfs files."""

from pathlib import Path
import subprocess
import tempfile
import unittest

SNAPSHOT = Path(__file__).resolve().parents[1] / "tools/tx8_counter_snapshot.sh"


class SnapshotTests(unittest.TestCase):
    def test_reports_only_counter_fields_and_preserves_large_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            radio = Path(tmp) / "ieee80211/phy0/mt76"
            radio.mkdir(parents=True)
            (radio / "npu_state").write_text(
                "other: private\ntx8_dual: 1\ntx8_mib1: tx_success=9000000001\n"
                "tx8_ac1: mac_ac=2 tx_us=400 address=192.0.2.1\n"
            )
            ppe = Path(tmp) / "ppe"
            ppe.mkdir()
            (ppe / "accounting").write_text(
                "lan=1 wan=0 active=1 retired=0 full=0 errors=0 invalid=0\n"
            )
            (ppe / "bind").write_text(
                "000ab BND IPv4 5T orig=192.0.2.1:22 eth=ab:ab:ab:ab:ab:ab "
                "packets=0 bytes=18446744073709551614 source=qdma\n"
                "000cd BND L2B packets=n/a bytes=n/a source=unavailable\n"
                "000ff BND IPv6 3T packets=7 bytes=other source=qdma\n"
            )
            output = subprocess.check_output(["sh", SNAPSHOT, tmp], text=True)
            self.assertEqual(
                output.splitlines(),
                [
                    "tx8_dual: 1",
                    "tx8_mib1: tx_success=9000000001",
                    "tx8_ac1: mac_ac=2 tx_us=400",
                    "ppe lan=1 wan=0 active=1 retired=0 full=0 errors=0 invalid=0",
                    "ppe_slot=000ab packets=0 bytes=18446744073709551614 source=qdma",
                    "ppe_bound=3 qdma_measured=1 unavailable=2",
                ],
            )

    def test_absent_debugfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["sh", SNAPSHOT, tmp], capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(result.stdout)
