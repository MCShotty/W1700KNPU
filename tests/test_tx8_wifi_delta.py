"""Check actual redacted sample pairs without connecting to a router."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from tx8_wifi_delta import check, check_mlo_binds, check_pool

DOWN = "wired-to-wifi"
RELAY = "wifi-to-wifi"
BASE = 2**63 + 1


def sample(n):
    return (
        "ppe cdm4=active mode=1 capacity=128 active=2 wifi=1 bridge=1 full=0 errors=0 rejects=0 retry=0\n"
        f"ppe cdm4_seen={100 + n} invalid=0 unmatched=2 changed=0 failed=0\n"
        f"ppe_slot=00001 path={DOWN} kind=routed slot=4 lease=10 packets={90 + n} bytes={BASE + 700 * n} source=npu-cdm4\n"
        f"ppe_slot=00002 path={RELAY} kind=bridge slot=8 lease=11 packets=8 bytes=640 source=npu-cdm4\n"
        "ppe_slot=00003 path=wifi-out bank=pending family=0 id=2 packets=77 bytes=77 source=qdma-probe\n"
    )


class WifiDeltas(unittest.TestCase):
    def test_mlo_choice_and_commit_interval(self):
        def report(n):
            flags = "provider_attached: 1\nppe_attached: 1\ntx8_dual: 1\ntx8_shared_ppe: 1\n"
            picks = f"tx8_ppe_mlo: enabled=1 preferred={100 + 2 * n} alternate={12 + n}\n"
            commits = f"ppe mlo_binds={110 + 3 * n} mlo_rejected=2 band0={20 + n} band1={40 + n} band2={50 + n}\n"
            return flags + picks + picks + commits

        start, end = report(0), report(1)
        result = check_mlo_binds(start, end)
        self.assertEqual(result["new_mlo_binds"], 3)
        self.assertEqual(result["alternate_choices"], 1)
        self.assertEqual(result["requested_bands"], {"2.4GHz": 1, "5GHz": 1, "6GHz": 1})
        self.assertFalse(result["rf_verified"] or result["packet_counts_verified"])
        self.assertNotIn("observed_active_slots", result)
        active = check_mlo_binds(
            start + "ppe_mlo_active=50 band0=10 band1=20 band2=20\n",
            end + "ppe_mlo_active=12 band0=4 band1=3 band2=5\n",
        )
        self.assertEqual(active["new_mlo_binds"], 3)
        self.assertEqual(active["observed_active_slots"], {"2.4GHz": 4, "5GHz": 3, "6GHz": 5})
        for bad in (
            start,
            end + "ppe_mlo_active=invalid\n",
            end + "ppe_mlo_active=13 band0=4 band1=3 band2=5\n",
            end + "ppe_mlo_active=22 band0=22 band1=0 band2=0\n",
            end.replace("rejected=2", "rejected=3"),
            end.replace("enabled=1", "enabled=0"),
            end.replace("alternate=13", "alternate=12"),
            end.replace("band0=21", "band0=22"),
            end.replace("ppe_attached: 1", "ppe_attached: 0"),
            end.replace("preferred=102", "preferred=101", 1),
            end.replace("preferred=102", f"preferred={2**64}"),
            end.split("ppe mlo_binds")[0],
            report(-1),
        ):
            with self.assertRaises(ValueError):
                check_mlo_binds(start, bad)

    def test_full_pool_and_misleading_totals(self):
        def full(n):
            lines = [
                "ppe cdm4=active mode=1 capacity=512 active=512 wifi=256 bridge=128 full=0 errors=0 rejects=0 retry=0",
                "ppe cdm4_layout=3 alternate=128 spill=128 allow_spill=1 exclusive=32 index_first=0",
                "ppe cdm4_limit=512 limited=0",
                f"ppe cdm4_seen={512 * (1 + n)} invalid=0 unmatched=0 changed=0 failed=0",
            ]
            for slot in range(512):
                group, way = divmod(slot, 4)
                if slot < 256:
                    place, h = 0, (way << 7) | (group ^ (way >> 1))
                elif slot < 384:
                    place, h = 1, ((way + 4) << 7) | (group ^ 9)
                else:
                    place, h = 15, 0x4000 | slot
                path = RELAY if slot & 1 else DOWN
                kind = "routed" if way else "bridge"
                lines.append(
                    f"ppe_slot={h:05x} place={place} path={path} kind={kind} "
                    f"slot={slot} lease={slot + 1} packets={n + 1} bytes={BASE + n * (64 + slot)} source=npu-cdm4"
                )
            return "\n".join(lines)

        before, after = full(0), full(3)
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            a.write_text(before)
            b.write_text(after)
            result = json.loads(
                subprocess.check_output(
                    [sys.executable, ROOT / "tools/tx8_wifi_delta.py", a, b, "--all-active", "512"]
                )
            )
        self.assertTrue(result["all_advanced"])
        self.assertFalse(result["rf_verified"])
        self.assertEqual((result["packets"], result["bytes"]), (1536, 3 * sum(range(64, 576))))
        self.assertEqual((result["alternate"], result["spill"]), (128, 128))
        self.assertEqual((result["wired_to_wifi"], result["wifi_to_wifi"]), (256, 256))
        with self.assertRaises(ValueError):
            check_pool(before, after, 511)
        for invalid in (
            after.replace("seen=2048", "seen=2049"),
            after.replace("lease=512 ", "lease=513 "),
            after.replace("errors=0", "errors=1"),
            after.replace(str(BASE + 3 * 64), str(BASE + 41)),
            after.replace("packets=4", "packets=1", 1)
            .replace(str(BASE + 3 * 64), str(BASE), 1)
            .replace("seen=2048", "seen=2045"),
        ):
            with self.assertRaises(ValueError):
                check_pool(before, invalid, 512)

    def test_exact_delta(self):
        result = check(sample(0), sample(9), 1, DOWN, 9, 6300)
        self.assertEqual(result["stable_flows"], 2)
        self.assertTrue(result["isolated_match"])
        self.assertFalse(result["rf_verified"])

    def test_top_way_and_cross_version_rejection(self):
        def expanded(n):
            return (
                sample(n)
                .replace("capacity=128", "capacity=512")
                .replace("ppe_slot=00001", "ppe_slot=0007f")
                .replace("slot=4 ", "slot=511 ")
            )

        self.assertTrue(check(expanded(0), expanded(9), 127, DOWN, 9, 6300)["isolated_match"])
        with self.assertRaises(ValueError):
            check(
                expanded(0),
                expanded(9).replace("slot=511", "slot=512"),
                127,
                DOWN,
                9,
                6300,
            )
        with self.assertRaises(ValueError):
            check(
                sample(0),
                sample(9).replace("capacity=128", "capacity=512"),
                1,
                DOWN,
                9,
                6300,
            )

    def test_dynamic_placement_and_legacy_separation(self):
        def snapshot(n):
            return (
                sample(n)
                .replace("capacity=128", "capacity=512")
                .replace("00001 path=", "00001 place=1 path=")
                .replace("slot=4 ", "slot=32 ")
                .replace("00002 path=", "00002 place=15 path=")
                .replace("slot=8 ", "slot=511 ")
                + "ppe cdm4_limit=512 limited=0\n"
                + "ppe cdm4_layout=3 alternate=1 spill=1 allow_spill=1 exclusive=1 index_first=0\n"
            )

        first, last = snapshot(0), snapshot(9)
        self.assertTrue(check(first, last, 1, DOWN, 9, 6300)["isolated_match"])
        for old, new in (
            ("alternate=1", "alternate=2"),
            ("layout=3", "layout=5"),
            ("allow_spill=1", "allow_spill=0"),
            ("exclusive=1", "exclusive=2"),
            ("index_first=0", "index_first=1"),
            ("place=1 ", "place=2 "),
            ("place=15 ", ""),
            ("slot=511 ", "slot=512 "),
            ("slot=511 ", "slot=32 "),
            ("place=15 ", "place=16 "),
            ("slot=32 ", "slot=36 "),
            ("capacity=512", "capacity=128"),
            ("ppe cdm4_limit=512 limited=0\n", ""),
            ("ppe cdm4_layout=3 alternate=1 spill=1 allow_spill=1 exclusive=1 index_first=0\n", ""),
        ):
            with self.subTest(old=old), self.assertRaises(ValueError):
                check(first.replace(old, new), last.replace(old, new), 1, DOWN, 9, 6300)
        with self.assertRaises(ValueError):
            check(first, last.replace("slot=511", "slot=510"), 1, DOWN, 9, 6300)

    def test_v4_primary_and_alternate_require_the_high_bits(self):
        def inputs(n):
            # h=0x1265 maps to a different home and secondary set in v3.
            h = 0x1265
            home = 4 * ((h ^ (h >> 4) ^ (h >> 7)) & 127)
            second = 4 * (((h + 1) ^ ((h + 1) >> 8) ^ 13) & 127)
            return (
                sample(n)
                .replace("capacity=128", "capacity=512")
                .replace("00001 path=", "01265 place=0 path=")
                .replace("slot=4 ", f"slot={home} ")
                .replace("00002 path=", "01266 place=1 path=")
                .replace("slot=8 ", f"slot={second} ")
                + "ppe cdm4_limit=512 limited=0\n"
                + "ppe cdm4_layout=4 alternate=1 spill=0 allow_spill=1 exclusive=0 index_first=0\n"
            )

        self.assertTrue(check(inputs(0), inputs(2), 0x1265, DOWN, 2, 1400)["isolated_match"])
        for a, b in [("layout=4", "layout=3"), ("place=1", "place=2"), ("01265 ", "01264 ")]:
            with self.assertRaises(ValueError):
                check(inputs(0).replace(a, b), inputs(2).replace(a, b), 0x1265, DOWN, 2, 1400)

    def test_v4_independent_fallback_sets_for_one_residue(self):
        def pair(n, a, b):
            def group(h, selector):
                if selector > 11:
                    return (h ^ (9 * (selector - 11))) & 127
                return (h ^ (h >> 8) ^ (13 * selector)) & 127

            return (
                sample(n)
                .replace("capacity=128", "capacity=512")
                .replace("00001 path=", f"00001 place={a} path=")
                .replace("slot=4 ", f"slot={4 * group(1, a)} ")
                .replace("00002 path=", f"00081 place={b} path=")
                .replace("slot=8 ", f"slot={4 * group(129, b) + 1} ")
                + "ppe cdm4_limit=512 limited=0\n"
                + "ppe cdm4_layout=4 alternate=2 spill=0 allow_spill=1 exclusive=0 index_first=0\n"
            )

        for a, b in ((1, 12), (14, 11), (13, 13)):
            result = check(pair(0, a, b), pair(7, a, b), 1, DOWN, 7, 4900)
            self.assertTrue(result["isolated_match"])
        for a, b in ((1, 11), (12, 14)):
            with self.assertRaises(ValueError):
                check(pair(0, a, b), pair(7, a, b), 1, DOWN, 7, 4900)

    def test_dynamic_selectors_are_shared_per_residue(self):
        def shared(n):
            return (
                sample(n)
                .replace("capacity=128", "capacity=512")
                .replace("00001 path=", "00001 place=1 path=")
                .replace("slot=4 ", "slot=32 ")
                .replace("00002 path=", "00081 place=1 path=")
                .replace("slot=8 ", "slot=33 ")
                + "ppe cdm4_limit=512 limited=0\n"
                + "ppe cdm4_layout=3 alternate=2 spill=0 allow_spill=1 exclusive=0 index_first=0\n"
            )

        self.assertTrue(check(shared(0), shared(9), 1, DOWN, 9, 6300)["isolated_match"])

        def conflict(n):
            return shared(n).replace("00081 place=1", "00081 place=2").replace("slot=33", "slot=76")

        with self.assertRaises(ValueError):
            check(conflict(0), conflict(9), 1, DOWN, 9, 6300)

    def test_budget_must_be_stable(self):
        before = (
            sample(0).replace("capacity=128", "capacity=512") + "ppe cdm4_limit=128 limited=3\n"
        )
        after = sample(9).replace("capacity=128", "capacity=512") + "ppe cdm4_limit=128 limited=3\n"
        self.assertTrue(check(before, after, 1, DOWN, 9, 6300)["isolated_match"])
        for changed in (
            "limit=512 limited=3",
            "limit=128 limited=4",
            "limit=1 limited=3",
        ):
            with self.assertRaises(ValueError):
                check(
                    before,
                    after.replace("limit=128 limited=3", changed),
                    1,
                    DOWN,
                    9,
                    6300,
                )

    def test_refuses_changed_or_unreliable_measurements(self):
        for old, new in (
            ("lease=10", "lease=12"),
            ("slot=4", "slot=5"),
            ("slot=4", "slot=8"),
            ("packets=99", "packets=20"),
            ("packets=8 ", "packets=9 "),
            ("source=npu-cdm4", "source=unavailable"),
            ("mode=1", "mode=2"),
            ("seen=109", "seen=110"),
            ("unmatched=2", "unmatched=3"),
            ("errors=0", "errors=1"),
            ("active=2", "active=3"),
            ("cdm4=active", "cdm4=abi"),
            ("failed=0", "failed=1"),
            ("lease=11", "lease=10"),
            (str(BASE + 6300), str(2**64)),
            ("packets=99", "packets=98"),
        ):
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                check(sample(0), sample(9).replace(old, new), 1, DOWN, 9, 6300)

    def test_bridge_cli_from_actual_snapshot_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ppe = root / "ppe"
            ppe.mkdir()
            files = []
            for n in (0, 9):
                lines = sample(n).splitlines()
                (ppe / "accounting").write_text("\n".join(row[4:] for row in lines[:2]) + "\n")
                raw = (
                    lines[2]
                    .replace("ppe_slot=", "")
                    .replace(" path=", " BND IPv4 5T eth=hidden path=")
                )
                relay = (
                    lines[3]
                    .replace("ppe_slot=", "")
                    .replace(" path=", " BND IPv6 5T eth=hidden path=")
                )
                (ppe / "bind").write_text(
                    raw.replace(f"packets={90 + n}", "packets=90").replace(
                        str(BASE + 700 * n), str(BASE)
                    )
                    + "\n"
                    + relay.replace("packets=8", f"packets={8 + n}").replace(
                        "bytes=640", f"bytes={640 + n * 800}"
                    )
                    + "\n"
                )
                out = root / f"{n}.txt"
                out.write_bytes(
                    subprocess.check_output(["sh", ROOT / "tools/tx8_counter_snapshot.sh", root])
                )
                files.append(out)
            result = json.loads(
                subprocess.check_output(
                    [
                        sys.executable,
                        ROOT / "tools/tx8_wifi_delta.py",
                        *files,
                        "--flow",
                        "00002",
                        "--direction",
                        RELAY,
                        "--packets",
                        "9",
                        "--bytes",
                        "7200",
                    ]
                )
            )
            self.assertEqual((result["kind"], result["bytes"]), ("bridge", 7200))
