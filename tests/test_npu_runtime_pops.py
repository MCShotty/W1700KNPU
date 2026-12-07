"""Portable verification tests for W34 source-reconstructed runtime RX ID pops."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
Q = ROOT / "research/checkpoints/2026-12-07-npu-runtime-pops"
W32 = Q.with_name("2026-12-07-npu-bootstrap-resources")
FW = ROOT / "firmware/npu/runtime-pops"


def get(k: str, d: Path = Q):
    return json.loads((d / f"{k}.json").read_bytes())


def sha(f: Path) -> str:
    return hashlib.sha256(f.read_bytes()).hexdigest()


class RuntimePopsW34Tests(unittest.TestCase):
    def test_pair_source_and_tx7_preservation(self):
        pair = get("PAIR")
        b = pair["build"]
        src = get("SOURCE")
        self.assertFalse(pair["production_selected"] or pair["physical"])
        self.assertEqual(b["parent"], sha(W32 / "PAIR.json"))
        self.assertEqual(b["parent_code"], get("PAIR", W32)["build"]["code"])
        self.assertEqual(b["source"], {f.name: sha(f) for f in sorted(FW.iterdir()) if f.is_file()})
        self.assertTrue(src["hosted_c_verified"])
        self.assertEqual(b["tx7_preserved_hooks"]["secondary_hook1"]["pc"], 0x84004D80)
        self.assertEqual(b["tx7_preserved_hooks"]["secondary_hook2"]["pc"], 0x84004D92)
        self.assertEqual(len(set(b["redigested_refusals"])), 13)
        rows = pair["loader"]["rows"]
        self.assertEqual(rows["candidate"]["result"], 0)
        self.assertEqual(rows["candidate"]["copied"], b["code"])
        self.assertEqual(rows["repeated"]["copied"], b["code"])

    def test_ordering_and_isolated_pop_cases(self):
        ord_doc = get("ORDERING")
        self.assertEqual(ord_doc["pair"], sha(Q / "PAIR.json"))
        self.assertEqual(ord_doc["previous"], sha(W32 / "ORDERING.json"))
        self.assertEqual(len({v["ordered_body"] for v in ord_doc["cohorts"].values()}), 1)
        self.assertIn(W32.name, ord_doc["cohorts"]["child"]["prior_sections"])

        cases = get("POP_CASES")
        self.assertEqual(cases["schema"], "w34-pop-cases/v1")
        self.assertFalse(cases["physical"])
        self.assertEqual(len(cases["isolated_cases"]), 6)
        for row in cases["isolated_cases"]:
            self.assertTrue(row["matches_parent_bit_for_bit"])
        rts = cases["serialized_c_put_pop_roundtrips"]
        self.assertEqual(set(rts), {"primary_w25_put_w34_pop", "secondary_w27_put_w34_pop"})
        for row in rts.values():
            self.assertTrue(row["matches_parent_bit_for_bit"])
            self.assertEqual(row["final_empty_return"], -1)

    def test_rea_ghidra_w24_outer_rx_and_full_session(self):
        linked = get("LINKED")
        b = get("PAIR")["build"]
        self.assertEqual(linked["schema"], "w34-linked-ghidra/v1")
        self.assertEqual((linked["pair"], linked["elf"]), (sha(Q / "PAIR.json"), b["elf"]))
        self.assertEqual(set(linked["symbols"]), {"w34_secondary_route", "w34_primary_pop_c", "w34_secondary_pop_c"})
        for row in linked["symbols"].values():
            self.assertGreater(row["insn_count"], 0)
            self.assertTrue(row["evidence_id"])

        sess = get("SESSION")
        self.assertEqual(sess["schema"], "w34-outer-and-session/v1")
        self.assertEqual(sess["pair"], sha(Q / "PAIR.json"))
        self.assertEqual(sess["previous_w32_session"], sha(W32 / "SESSION.json"))
        self.assertFalse(sess["physical"])
        outer = sess["w24_outer_rx_service"]
        self.assertEqual(outer["case_count"], 29)
        self.assertEqual(outer["independent_oracle_cases"], 15)
        self.assertGreater(outer["total_w34_primary_pop_c_calls"], 500)
        self.assertTrue(outer["exact_ordered_event_and_memory_match"])
        for row in outer["cases"].values():
            self.assertTrue(row["matches_w32_exact_events_and_memory"])

        cold = sess["paired_cold_session"]
        self.assertEqual(cold["cold_path_runtime_pop_calls"], {"w34_primary_pop_c": 0, "w34_secondary_pop_c": 0})
        self.assertTrue(cold["rx"]["matches_w32"] and cold["clear_matches_w32"])
        self.assertEqual((cold["rx"]["clear_words"], cold["rx"]["ids"], cold["rx"]["descriptor_events"]),
                         (65536, 2048, 8192))
        self.assertEqual(cold["terminal_mask"], {"epoch": 1, "mask": 255})
        self.assertEqual(cold["public_return"]["result"], 0)


if __name__ == "__main__":
    unittest.main()
