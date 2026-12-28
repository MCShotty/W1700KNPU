"""Portable verification tests for Wave 0 reconciliation and Wave 1 (W35) RV32 hardware primitives."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
Q = ROOT / "research/checkpoints/2026-12-07-npu-hw-primitives"
W34 = Q.with_name("2026-12-07-npu-runtime-pops")
FW = ROOT / "firmware/npu/hw-primitives"


def get(k: str, d: Path = Q):
    return json.loads((d / f"{k}.json").read_bytes())


def sha(f: Path) -> str:
    raw = f.read_bytes().replace(b"\r\n", b"\n").rstrip(b"\n") + b"\n"
    return hashlib.sha256(raw).hexdigest()


class HwPrimitivesW35Tests(unittest.TestCase):
    def test_pair_wave0_reconciliation_and_loader_rejection(self):
        pair = get("PAIR")
        b = pair["build"]
        src = get("SOURCE")
        for evidence in ("SOURCE", "LINKED", "ORDERING", "CASES"):
            with self.subTest(evidence=evidence):
                self.assertEqual(get(evidence)["pair"], sha(Q / "PAIR.json"))
        for section in b["wave0_reconciled_in_linear_parent"].values():
            self.assertRegex(section["body_prefix_sha256"], r"^[0-9a-f]{64}$")
        self.assertFalse(pair["production_selected"] or pair["physical"])
        self.assertEqual(b["parent"], sha(W34 / "PAIR.json"))
        self.assertEqual(b["parent_code"], get("PAIR", W34)["build"]["code"])
        self.assertEqual(b["source"], {f.name: sha(f) for f in sorted(FW.iterdir()) if f.is_file()})
        self.assertTrue(src["hosted_c_verified"])
        self.assertEqual(b["wave1_reconstructed_functions"], 12)
        self.assertEqual(b["total_linear_reconstructed_functions"], 43)
        self.assertEqual(
            set(b["wave0_reconciled_in_linear_parent"]),
            {"rx-ring", "rx-staging", "rx-reader", "rx-consumer", "rx-primary"},
        )
        self.assertEqual(len(set(b["redigested_refusals"])), 17)
        rows = pair["loader"]["rows"]
        self.assertEqual(rows["candidate"]["result"], 0)
        self.assertEqual(rows["candidate"]["copied"], b["code"])
        self.assertEqual(rows["repeated"]["copied"], b["code"])
        self.assertEqual(rows["mixed-code"]["result"], -22)
        self.assertEqual(rows["mixed-data"]["result"], -22)

    def test_ordering_linked_disasm_and_differential_emulation(self):
        ord_doc = get("ORDERING")
        self.assertEqual(ord_doc["pair"], sha(Q / "PAIR.json"))
        self.assertEqual(ord_doc["previous"], sha(W34 / "ORDERING.json"))
        self.assertEqual(len({v["ordered_body"] for v in ord_doc["cohorts"].values()}), 1)
        self.assertIn(W34.name, ord_doc["cohorts"]["child"]["prior_sections"])

        linked = get("LINKED")
        self.assertEqual(linked["pair"], sha(Q / "PAIR.json"))
        self.assertEqual(len(linked["symbols"]), 12)
        for row in linked["symbols"].values():
            self.assertEqual(row["elf_bytes"], row["decoded_bytes"])
            self.assertGreater(row["insn_count"], 0)

        cases = get("CASES")
        self.assertFalse(cases["physical"])
        s = cases["summary"]
        self.assertEqual(s["core_and_csr_traces"], 28)
        self.assertEqual(s["spinlock_differential_traces"], 1512)
        self.assertEqual(s["host_ring_waiter_cases"], 2)
        self.assertEqual(s["mbox_bitmap_cases"], 9)
        cross = s["cross_layer_integrations"]
        self.assertTrue(cross["w27_put_w34_pop_with_w35_c_spinlocks"]["matches_w34_bit_for_bit"])
        self.assertTrue(cross["wave0_w13_rx_staging_with_w35_c_spinlocks"]["matches_w34_bit_for_bit"])


if __name__ == "__main__":
    unittest.main()
