"""Read-only station dump collector using captured nl80211 call shapes."""

import json
import shutil
import subprocess
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "tools/tx8_mlo_stats.uc"


def peer(station, link, **counters):
    return {"mac": station, "mlo_links": [{"link_id": link, "sta_info": counters}]}


@unittest.skipUnless(shutil.which("ucode"), "requires OpenWrt ucode")
class StationCounters(unittest.TestCase):
    def setUp(self):
        self.iface = {
            "wdev": 42,
            "mlo_links": [
                {"link_id": 12, "wiphy_freq": 5975},
                {"link_id": 7, "wiphy_freq": 2412},
                {"link_id": 2, "wiphy_freq": 5180},
            ],
        }
        self.client = "02:11:22:33:44:55"
        self.row = peer(self.client, 12, tx_bytes64=5000000000, rx_packets=7)

    def sample(
        self,
        rows,
        *,
        start=None,
        end=None,
        reject=False,
        name="ap-mld0",
        second=None,
        later=None,
        interval=None,
    ):
        replies = [
            self.iface if start is None else start,
            rows,
            self.iface if end is None else end,
        ]
        if second is not None:
            iface = self.iface if later is None else later
            replies.extend([iface, second, iface])
            interval = "1" if interval is None else interval
        # Replace the entire nl80211 import. No real sockets in the test.
        stub = """
let replies = @DATA@;
let nl = {
    const: { NL80211_CMD_GET_INTERFACE: 1, NL80211_CMD_GET_STATION: 2, NLM_F_DUMP: 4 },
    request: function(cmd, flags, opts) {
        let station = length(replies) % 3 == 2;
        if (cmd != (station ? 2 : 1) || flags != (station ? 4 : 0) ||
            opts.dev != "ap-mld0" || !!opts.sta_dump_link_stats != station)
            die("unexpected request");
        return shift(replies);
    }
};
""".replace("@DATA@", json.dumps(replies))
        script = SCRIPT.read_text()
        include = "import * as nl from 'nl80211';"
        self.assertEqual(script.count(include), 1)
        run = subprocess.run(
            ["ucode", "-", name] + ([] if interval is None else [interval]),
            input=script.replace(include, stub),
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
        self.assertNotIn(self.client, run.stdout + run.stderr)
        self.assertNotIn(name, run.stdout + run.stderr)
        if reject:
            self.assertNotEqual(run.returncode, 0)
            self.assertTrue(run.stderr.startswith("tx8_mlo_stats:"), run.stderr)
            self.assertEqual(run.stdout, "")
            return []
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        lines = run.stdout.splitlines()
        prefix = "mlo_link " if second is None else "mlo_delta "
        self.assertTrue(lines and all(s.startswith(prefix) for s in lines))
        return [dict(x.split("=", 1) for x in s.split()[1:]) for s in lines]

    def test_sparse_ids_and_no_aggregate_duplication(self):
        rows = self.sample(
            [
                {"mac": self.client, "sta_info": {"tx_bytes64": 123456789}},
                self.row,
                peer(self.client, 7, tx_bytes64=18446744073709551614, rx_duration=23),
                peer(self.client, 2, tx_packets=19),
                peer("other", 12, tx_bytes64=500, rx_packets=8),
            ]
        )
        self.assertEqual(
            [(s["id"], s["mhz"]) for s in rows], [("2", "5180"), ("7", "2412"), ("12", "5975")]
        )
        self.assertEqual(rows[0]["tx_packets"], "19")
        self.assertEqual(rows[1]["tx_bytes64"], "18446744073709551614")
        self.assertEqual(rows[1]["rx_duration"], "23")
        self.assertEqual(rows[2]["tx_bytes64"], "5000000500")
        self.assertEqual(rows[2]["rx_packets"], "15")
        self.assertEqual(rows[2]["peers"], "2")

    def test_missing_fields_and_overflow(self):
        rows = self.sample(
            [
                self.row,
                peer("other", 12, tx_bytes64=18446744073709551614, tx_packets=12),
                peer("third", 12, tx_packets=22, rx_packets=0),
            ]
        )
        self.assertEqual(rows[0]["peers"], "3")
        for key in ("tx_bytes64", "tx_packets", "rx_packets", "rx_bytes64", "tx_duration"):
            self.assertEqual(rows[0][key], "n/a")

    def test_do_not_label_changed_or_replaced_interface(self):
        for end in (
            {"mlo_links": []},
            {"wdev": 43},
            {"mlo_links": [{"link_id": 12, "wiphy_freq": 5180}]},
        ):
            self.sample([self.row], end=self.iface | end, reject=True)
        self.sample([self.row], start={"wdev": 42}, reject=True)

    def test_interval_checked_before_summing_and_redacted(self):
        before = [
            self.row,
            peer(self.client, 2, tx_bytes64=18446744073709551610),
            peer("other", 12, tx_bytes64=150, rx_packets=15),
        ]
        after = [
            peer("other", 12, tx_bytes64=1100, rx_packets=22),
            peer(self.client, 2, tx_bytes64=18446744073709551614, rx_duration=200),
            peer(self.client, 12, tx_bytes64=8000000000, rx_packets=8),
        ]
        reversed_iface = self.iface | {"mlo_links": list(reversed(self.iface["mlo_links"]))}
        small, large = self.sample(before, second=after, later=reversed_iface)
        self.assertEqual(
            (small["id"], small["tx_bytes64"], small["rx_duration"]), ("2", "4", "n/a")
        )
        self.assertEqual((large["id"], large["peers"], large["rx_packets"]), ("12", "2", "8"))
        self.assertEqual(large["tx_bytes64"], "3000000950")
        self.assertGreaterEqual(int(large["elapsed_us"]), 1000)
        self.assertEqual(small["elapsed_us"], large["elapsed_us"])
        for change in (
            after[1:],
            [*after, peer("extra", 7)],
            [peer("replacement", 12, tx_bytes64=10000), *after[1:]],
            [peer("other", 12, tx_bytes64=149), *after[1:]],
            [after[0], peer(self.client, 2, tx_bytes64=1), after[2]],
        ):
            self.sample(before, second=change, reject=True)

    def test_interval_refuses_reassociation_and_channel_changes(self):
        def active(since, mac):
            row = peer(self.client, 12, tx_packets=20)
            row["mlo_links"][0]["mac"] = mac
            return [row, {"mac": self.client, "sta_info": {"assoc_at_boottime": since}}]

        current = active(100, "linkA")
        for changed in (active(100, "linkB"), active(101, "linkA"), current[:1]):
            self.sample(current, second=changed, reject=True)
        for change in (
            self.iface | {"wdev": 99},
            self.iface | {"mlo_links": [self.iface["mlo_links"][0]]},
            self.iface | {"mlo_links": [x | {"channel_width": 1} for x in self.iface["mlo_links"]]},
        ):
            self.sample(current, second=current, later=change, reject=True)
        self.sample([self.row | {"wdev": 99}], reject=True)
        for bad in ("-1", "0", "1s", "1.5", "000001", "1000000000"):
            self.sample(current, second=current, interval=bad, reject=True)

    def test_bad_rows_never_leave_partial_output(self):
        for bad in (
            self.row,
            peer("other", 0),
            peer("other", "12"),
            {"mlo_links": "bad"},
            {"mlo_links": [{"link_id": 12}]},
            None,
        ):
            self.sample([self.row, bad], reject=True)
        self.sample([], reject=True)
        self.sample([{"sta_info": {"tx_packets": 99}}], reject=True)
        self.sample(
            [self.row],
            start=self.iface
            | {
                "mlo_links": self.iface["mlo_links"] * 2,
            },
            reject=True,
        )
        self.sample([self.row], name="bad/name", reject=True)


if __name__ == "__main__":
    unittest.main()
