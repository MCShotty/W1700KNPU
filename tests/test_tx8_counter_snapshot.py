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
                "tx8_probe2: trials=3 confirmed=2 matched=9 wrong_band=1 failed=0 stale=0 addr=hidden\n"
                "tx8_latency: tids=249 load_moves=3 blocked_moves=1 signal_veto=4 restored=1 fade_moves=2 addr=hidden\n"
                "tx8_probe3: trials=4\n"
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
                    "tx8_probe2: trials=3 confirmed=2 matched=9 wrong_band=1 failed=0 stale=0",
                    "tx8_latency: tids=249 load_moves=3 blocked_moves=1 signal_veto=4 restored=1 fade_moves=2",
                    "ppe lan=1 wan=0 active=1 retired=0 full=0 errors=0 invalid=0",
                    "ppe_slot=000ab packets=0 bytes=18446744073709551614 source=qdma",
                    "ppe_bound=3 qdma_measured=1 unavailable=2",
                ],
            )

    def test_mlo_choices_commits_and_channel_survey_are_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            radio = Path(tmp) / "ieee80211/phy0/mt76"
            radio.mkdir(parents=True)
            ppe = Path(tmp) / "ppe"
            ppe.mkdir()
            picks = "tx8_ppe_mlo: enabled=1 preferred=80 alternate=25"
            survey = "tx8_survey2: busy_pct=100 age_ticks=14"
            commits = "mlo_binds=101 mlo_rejected=8 band0=31 band1=35 band2=35"
            (radio / "npu_state").write_text(
                f"{picks}\n{picks} address=private\n{survey}\n"
                "tx8_survey2: busy_pct=101 age_ticks=40\n"
                "tx8_survey3: busy_pct=99 age_ticks=21\n"
            )
            (ppe / "accounting").write_text(f"{commits}\n{commits} ip=private\n")
            lines = subprocess.check_output(["sh", SNAPSHOT, tmp], text=True).splitlines()
            self.assertEqual(lines, [picks, survey, "ppe " + commits])

    def test_live_radio_labels_do_not_require_an_accounting_slot(self):
        with tempfile.TemporaryDirectory() as tmp:
            ppe = Path(tmp) / "ppe"
            ppe.mkdir()
            rows = "".join(
                f"{i:05x} BND IPv4 5T eth=private mlo_band={i % 3} "
                "packets=n/a bytes=n/a source=unavailable\n"
                for i in range(513)
            )

            def collect(extra):
                (ppe / "bind").write_text(rows + extra)
                data = subprocess.check_output(["sh", SNAPSHOT, tmp], text=True)
                self.assertNotIn("private", data)
                return data.splitlines()[0]

            self.assertEqual(
                collect("00201 BND IPv4 5T eth=private\n"),
                "ppe_mlo_active=513 band0=171 band1=171 band2=171",
            )
            for extra in (
                "0000A BND IPv4 mlo_band=1",
                "08000 BND IPv6 mlo_band=0",
                "00201 BND IPv4 mlo_band=3",
                "00201 BND IPv4 mlo_band=private",
                "00201 BND IPv4 mlo_band=2 mlo_band=2",
            ):
                self.assertEqual(collect(extra + "\n"), "ppe_mlo_active=invalid")

    def test_wifi_probes_stay_separate_from_confirmed_egress_totals(self):
        with tempfile.TemporaryDirectory() as tmp:
            ppe = Path(tmp) / "ppe"
            ppe.mkdir()
            level = "lan_slots=2 wan_slots=3 lan_capacity=91 wan_capacity=91 wifi=1 wifi_in=1 paired=2 probe_limit=2 probe_full=3 ambiguous=0 migrated=0"
            (ppe / "accounting").write_text(level + "\n")
            (ppe / "bind").write_text(
                "00001 BND IPv4 5T orig=192.0.2.1:22 path=wifi-in bank=wan family=1 id=3 packets=5 bytes=800 source=qdma\n"
                "00002 BND IPv4 5T orig=192.0.2.1:22 path=wifi-out bank=lan family=0 id=2 packets=4 bytes=500 source=qdma-probe\n"
                "00003 BND IPv6 5T path=wifi-out bank=pending family=1 id=22 packets=n/a bytes=n/a source=unavailable\n"
                "00004 BND IPv6 5T path=wifi-out bank=private family=1 id=22 packets=1 bytes=1 source=qdma-probe\n"
                "00005 BND\n"
            )
            output = subprocess.check_output(["sh", SNAPSHOT, tmp], text=True)
            self.assertEqual(
                output.splitlines(),
                [
                    "ppe " + level,
                    "ppe_slot=00001 path=wifi-in bank=wan family=1 id=3 packets=5 bytes=800 source=qdma",
                    "ppe_slot=00002 path=wifi-out bank=lan family=0 id=2 packets=4 bytes=500 source=qdma-probe",
                    "ppe_slot=00003 path=wifi-out bank=pending family=1 id=22 source=unavailable",
                    "ppe_bound=5 qdma_measured=1 unavailable=3 qdma_probes=1",
                ],
            )

    def test_paired_g2_output_is_separate_redacted_and_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            ppe = Path(tmp) / "ppe"
            ppe.mkdir()
            cfg = "g2_limit=62 g2_first=0 g2_lan=2 g2_wan=1 g2_lan_capacity=62 g2_wan_capacity=62 g2_ambiguous=0 policy_changes=0"
            (ppe / "accounting").write_text(cfg + "\n")
            row = "BND IPv4 5T orig=192.0.2.42:1234 path=wired bank=lan family=2 "
            sample = "packets=1 bytes=18446744073709551614 source=qdma-g2-probe"
            (ppe / "bind").write_text(
                f"00001 {row}id=65 observed=low {sample}\n"
                f"00002 {row}id=126 observed=high {sample}\n"
                f"00003 {row}id=122 observed=pending packets=n/a bytes=n/a source=unavailable\n"
                f"00004 {row}id=127 observed=high {sample}\n"
                f"00005 {row}id=66 observed=private {sample}\n"
                f"00006 {row}id=66 observed=ambiguous {sample}\n"
                f"00007 {row}id=70 observed=low packets=0 bytes=0 source=qdma-g2-probe\n"
            )
            output = subprocess.check_output(["sh", SNAPSHOT, tmp], text=True)
            self.assertEqual(
                output.splitlines(),
                [
                    "ppe " + cfg,
                    f"ppe_slot=00001 path=wired bank=lan family=2 id=65 observed=low {sample}",
                    f"ppe_slot=00002 path=wired bank=lan family=2 id=126 observed=high {sample}",
                    "ppe_slot=00003 path=wired bank=lan family=2 id=122 observed=pending source=unavailable",
                    "ppe_bound=7 qdma_measured=0 unavailable=5 g2_probes=2",
                ],
            )

    def test_direct_counts_are_measured_once_and_checked_separately(self):
        with tempfile.TemporaryDirectory() as tmp:
            ppe = Path(tmp) / "ppe"
            ppe.mkdir()
            status = "g2_bank=wan state=ready reason=none tests=5 required=5 first_mask=31 live_mask=0 used=4 capacity=126 reserved=0 retired=0"
            failed = "g2_bank=lan state=failed reason=alias tests=1 required=5 first_mask=1 live_mask=3 used=0 capacity=0 reserved=3 retired=0"
            (ppe / "accounting").write_text(
                status + "\n" + failed + "\ng2_bank=lan state=private\n"
            )
            row = "BND IPv6 5T orig=private path=wired bank=wan family=2"
            count = "observed=direct packets=9 bytes=18446744073709551614 source=qdma-g2"
            ids = (1, 63, 64, 65, 126)
            (ppe / "bind").write_text(
                "".join(f"{i:05x} {row} id={n} {count}\n" for i, n in enumerate(ids))
                + f"00005 {row} id=0 {count}\n"
                + f"00006 {row} id=127 {count}\n"
                + f"00007 {row} id=2 observed=high packets=9 bytes=88 source=qdma-g2\n"
                + f"00008 {row} id=1 observed=low packets=9 bytes=88 source=qdma-g2-probe\n"
                + "00009 BND IPv4 5T orig=private g2_check=66 path=wired bank=lan family=0 id=2 packets=4 bytes=300 source=qdma\n"
            )
            output = subprocess.check_output(["sh", SNAPSHOT, tmp], text=True)
            self.assertEqual(
                output.splitlines(),
                [
                    "ppe " + status,
                    "ppe " + failed,
                    *(
                        f"ppe_slot={i:05x} path=wired bank=wan family=2 id={n} {count}"
                        for i, n in enumerate(ids)
                    ),
                    "ppe_slot=00009 g2_check=66 path=wired bank=lan family=0 id=2 packets=4 bytes=300 source=qdma",
                    "ppe_bound=10 qdma_measured=6 unavailable=4 g2_direct=5",
                ],
            )

    def test_cdm4_routed_bridge_and_pending_are_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            ppe = Path(tmp) / "ppe"
            ppe.mkdir()
            radio = Path(tmp) / "ieee80211/phy0/mt76"
            radio.mkdir(parents=True)
            (radio / "npu_state").write_text("tx8_air: third_tids=36 prepared=9 client=hidden\n")
            status = "cdm4=active mode=1 capacity=512 active=3 wifi=2 bridge=1 full=1 errors=0 rejects=2 retry=1"
            budget = "cdm4_limit=128 limited=3"
            events = "cdm4_seen=14 invalid=0 unmatched=3 changed=1 failed=0"
            (ppe / "accounting").write_text(status + "\n" + budget + "\n" + events + "\ncdm4=hidden\n")
            down = "path=wired-to-wifi kind=routed slot=511 lease=8"
            relay = "path=wifi-to-wifi kind=bridge slot=0 lease=90"
            pending = "path=wifi-to-wifi kind=routed slot=7 lease=12"
            credit = "packets=42 bytes=18446744073709551614 source=npu-cdm4"
            (ppe / "bind").write_text(
                f"00001 BND IPv4 5T orig=hidden {down} {credit}\n"
                f"00002 BND IPv6 5T eth=hidden {relay} {credit}\n"
                f"00003 BND IPv4 5T eth=hidden {pending} packets=n/a bytes=n/a source=unavailable\n"
                f"00004 BND IPv4 5T {down.replace('511', '512')} {credit}\n"
                f"00005 BND IPv4 5T {down} packets=0 bytes=12 source=npu-cdm4\n"
                f"00006 BND IPv4 5T {relay} packets=22 bytes=90 source=qdma-probe\n"
                f"00007 BND IPv4 5T {relay.replace('90', '91')} {credit}\n"
            )
            self.assertEqual(
                subprocess.check_output(["sh", SNAPSHOT, tmp], text=True).splitlines(),
                [
                    "tx8_air: third_tids=36 prepared=9",
                    "ppe " + status,
                    "ppe " + budget,
                    "ppe " + events,
                    "ppe_slot=00001 " + down + " " + credit,
                    "ppe_slot=00002 " + relay + " " + credit,
                    "ppe_slot=00003 " + pending + " source=unavailable",
                    "ppe_bound=7 qdma_measured=0 unavailable=5 wired_to_wifi=1 wifi_to_wifi=1",
                ],
            )

    def test_absent_debugfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(["sh", SNAPSHOT, tmp], capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(result.stdout)
