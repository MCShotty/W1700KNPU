"""Portable verification tests for W32 source-reconstructed bootstrap resource setters."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
Q = ROOT / "research/checkpoints/2026-12-07-npu-bootstrap-resources"
W31 = Q.with_name("2026-12-05-npu-resource-wait")
FW = ROOT / "firmware/npu/bootstrap-resources"


def get(k: str, d: Path = Q):
    return json.loads((d / f"{k}.json").read_bytes())


def sha(f: Path) -> str:
    return hashlib.sha256(f.read_bytes()).hexdigest()


class BootstrapResourcesW32Tests(unittest.TestCase):
    def test_pair_source_and_loader(self):
        pair = get("PAIR")
        b = pair["build"]
        src = get("SOURCE")
        self.assertFalse(pair["production_selected"] or pair["physical"])
        self.assertEqual(b["parent"], sha(W31 / "PAIR.json"))
        self.assertEqual(b["parent_code"], get("PAIR", W31)["build"]["code"])
        self.assertEqual(b["source"], {f.name: sha(f) for f in sorted(FW.iterdir()) if f.is_file()})
        self.assertEqual(
            {k: v["bytes"] for k, v in b["reference_sections"].items()},
            {".rs_pkt": 80, ".rs_ba": 80, ".rs_txpkt": 82, ".rs_txcheck": 34},
        )
        self.assertEqual(src["reference_total_bytes"], 276)
        self.assertEqual(len(src["hosted_c_cases"]), 7)
        self.assertEqual(len(set(b["redigested_refusals"])), 15)
        self.assertEqual(set(b["symbols"]), {
            "w32_pkt", "w32_ba", "w32_txpkt", "w32_txcheck",
            "w32_txcheck_route", "w32_pkt_route", "w32_ba_route", "w32_txpkt_route", "w32_txpkt_oob_route",
            "w32_store_txcheck", "w32_store_pkt", "w32_store_txpkt", "w32_store_ba",
        })
        rows = pair["loader"]["rows"]
        self.assertEqual(rows["candidate"]["result"], 0)
        self.assertEqual(rows["candidate"]["copied"], b["code"])
        self.assertEqual(rows["repeated"]["copied"], b["code"])
        for bad in ("wrong_magic", "bad_code_sha", "bad_data_sha", "bad_size", "bad_version"):
            if bad in rows:
                self.assertEqual(rows[bad]["result"], -22)

    def test_ordering_and_isolated_setter_cases(self):
        ord_doc = get("ORDERING")
        self.assertEqual(ord_doc["pair"], sha(Q / "PAIR.json"))
        self.assertEqual(ord_doc["previous"], sha(W31 / "ORDERING.json"))
        self.assertFalse(ord_doc["physical"])
        self.assertEqual(len({v["ordered_body"] for v in ord_doc["cohorts"].values()}), 1)
        self.assertIn(W31.name, ord_doc["cohorts"]["child"]["prior_sections"])

        cases = get("SETTER_CASES")
        self.assertEqual(cases["schema"], "w32-setter-cases/v1")
        self.assertEqual(cases["pair"], sha(Q / "PAIR.json"))
        self.assertFalse(cases["physical"] or cases["device"] or cases["mailbox"])
        self.assertEqual(cases["total_cases"], 16)
        for sname in ("pkt", "ba", "txpkt", "txcheck"):
            rows = cases["setters"][sname]
            self.assertEqual(len(rows), 4)
            for row in rows:
                self.assertTrue(row["diagnostics_equal"])
                self.assertNotEqual(row["parent_store_pc"], row["child_store_pc"])
                inp = int(row["input"], 16)
                stored = int(row["stored"], 16)
                want = ((inp & 0x3FFFFFFF) | 0x40000000) if sname == "txcheck" else inp
                self.assertEqual(stored, want)

    def test_rea_ghidra_linked_analysis_and_joined_session(self):
        linked = get("LINKED")
        b = get("PAIR")["build"]
        self.assertEqual(linked["schema"], "w32-linked-ghidra/v1")
        self.assertEqual((linked["pair"], linked["elf"]), (sha(Q / "PAIR.json"), b["elf"]))
        self.assertFalse(linked["physical"])
        for name in ("w32_store_txcheck", "w32_store_pkt", "w32_store_txpkt", "w32_store_ba",
                     "w32_txcheck_route", "w32_pkt_route", "w32_ba_route", "w32_txpkt_route", "w32_txpkt_oob_route"):
            row = linked["symbols"][name]
            self.assertEqual(row["pc"], b["symbols"][name]["pc"])
            self.assertGreater(row["insn_count"], 0)
            self.assertTrue(row["evidence_id"])

        sess = get("SESSION")
        self.assertEqual(sess["schema"], "w32-joined-session/v1")
        self.assertEqual(sess["pair"], sha(Q / "PAIR.json"))
        self.assertEqual(sess["previous_w31_together"], sha(W31 / "TOGETHER.json"))
        self.assertFalse(sess["physical"] or sess["endpoint_entered"] or sess["primary_returned"])
        self.assertEqual(
            [x["fn"] for x in sess["w32_c_store_calls"]],
            ["w32_store_txcheck", "w32_store_pkt", "w32_store_txpkt", "w32_store_ba"],
        )
        for cname in ("txcheck", "pkt", "txpkt", "ba"):
            self.assertTrue(sess["cells"][cname]["matches_w31_final"])
            self.assertEqual(sess["cells"][cname]["set_write_in_c_function"], "w32_store_" + cname)
        self.assertTrue(sess["clear"]["matches_w31"])
        self.assertEqual(sess["clear"]["halfwords"], 28672)
        self.assertTrue(sess["rx"]["matches_w31"])
        self.assertEqual((sess["rx"]["clear_words"], sess["rx"]["ids"], sess["rx"]["descriptor_events"]),
                         (65536, 2048, 8192))
        self.assertEqual(sess["terminal_mask"], {"epoch": 1, "mask": 255})
        self.assertEqual(sess["public_return"]["caller_resume"], 285274604)
        self.assertEqual(sess["public_return"]["result"], 0)


if __name__ == "__main__":
    unittest.main()
