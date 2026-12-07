"""Portable W31 resource-wait and public provider session return evidence tests."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
Q = ROOT / "research/checkpoints/2026-12-05-npu-resource-wait"
W30 = Q.with_name("2026-12-05-npu-bootstrap-scalars")
W28 = Q.with_name("2026-12-05-npu-pool-setup")
FW = ROOT / "firmware/npu/resource-wait"
CODE = "49403bd9b23398b805f1df16989d86c2c2c69cbeb954b12dd0c7bfd953decb26"


def get(k: str, d: Path = Q):
    return json.loads((d / f"{k}.json").read_bytes())


def sha(f: Path) -> str:
    return hashlib.sha256(f.read_bytes()).hexdigest()


def norm(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class ResourceWaitTests(unittest.TestCase):
    def test_stationary_pair_and_source(self):
        pair = get("PAIR")
        b = pair["build"]
        src = get("SOURCE")
        self.assertEqual(b["parent"], sha(W30 / "PAIR.json"))
        self.assertEqual((b["code"], b["parent_code"]), (CODE, get("PAIR", W30)["build"]["code"]))
        self.assertFalse(pair["production_selected"] or pair["physical"])
        self.assertEqual(b["source"], {f.name: sha(f) for f in FW.iterdir() if f.is_file()})
        self.assertEqual(
            {n: v["bytes"] for n, v in b["sections"].items()},
            {".rw_first": 4, ".rw_retry": 4, ".rw_route": 44, ".rw_text": 10},
        )
        self.assertEqual((len(set(b["redigested_refusals"])), len(b["symbols"]), b["different_code_bytes"]), (17, 4, 54))
        self.assertEqual(b["superseded"]["generation"], W28.name)
        self.assertEqual((b["superseded"]["changed"], b["superseded"]["unchanged_outside"]), (8, 204))
        self.assertEqual((src["pair"], src["candidate_elf"], src["reference_elf"]),
                         (sha(Q / "PAIR.json"), b["elf"], b["reference_elf"]))
        self.assertNotEqual(src["independent_elf"], src["reference_elf"])
        self.assertEqual(src["delay"]["argument"], 100)

    def test_linked_ghidra_and_isolated_cases(self):
        linked = get("LINKED")
        b = get("PAIR")["build"]
        self.assertEqual((linked["pair"], linked["elf"]), (sha(Q / "PAIR.json"), b["elf"]))
        self.assertEqual(set(linked["symbols"]), set(b["symbols"]))
        for name, row in linked["symbols"].items():
            self.assertEqual((row["pc"], row["elf_bytes"], row["analyzed_bytes"]),
                             (b["symbols"][name]["pc"], b["symbols"][name]["bytes"], b["symbols"][name]["bytes"]))
            self.assertTrue(row["evidence"])

        cases = get("CASES")
        self.assertEqual(cases["schema"], "w31-opaque-predicate/v1")
        self.assertEqual(cases["pair"], sha(Q / "PAIR.json"))
        self.assertFalse(cases["physical"] or cases["device"] or cases["mailbox"])
        self.assertTrue(cases["stopped_before_continuation"] and cases["declaration_read_only_during_execution"])
        self.assertEqual((cases["programs"], cases["calls_per_program"]), (3, 4))
        for side in ("parent", "child"):
            self.assertEqual(len(cases["cohorts"][side]), 3)
            for prog in cases["cohorts"][side]:
                self.assertEqual(len(prog), 4)
                for row in prog:
                    self.assertEqual(row["join"], 0x84004F1A if row["nonzero"] else 0x84004F0E)
                    want_read = row["start"] if side == "parent" else 0x8405D030
                    self.assertEqual(row["reads"], [want_read])

    def test_loader_ordering_inventory_and_production(self):
        obs = get("LOADER_OBS")
        ldr = get("LOADER")
        self.assertEqual(len(obs["cases"]), 8)
        self.assertEqual(set(obs["cases"]), set(ldr["cases"]))
        for name, row in obs["cases"].items():
            m = row["measurements"]
            if name in ("previous", "candidate", "repeated"):
                want_code = get("PAIR", W30)["build"]["code"] if name == "previous" else CODE
                self.assertEqual((m["result"], m["copies"], m["published"], row["copied"]), (0, 2, True, want_code))
            else:
                self.assertEqual((m["result"], m["copies"], m["published"], m["exposed"], m["io_writes"]),
                                 (-22, 0, False, False, 0))
                self.assertEqual((row["copied"], row["published_data"]), (row["before_code"], row["before_data"]))
        self.assertFalse(obs["physical"] or obs["production_selected"])

        ordering = get("ORDERING")
        self.assertEqual(ordering["pair"], sha(Q / "PAIR.json"))
        self.assertEqual(ordering["previous"], sha(W30 / "ORDERING.json"))
        self.assertEqual(len({v["ordered_body"] for v in ordering["cohorts"].values()}), 1)
        self.assertEqual(ordering["superseded"]["changed"], 8)

        inv = get("INVENTORY")
        self.assertEqual(inv["pair"], sha(Q / "PAIR.json"))
        self.assertEqual(inv["reference_counts"], {"ba": 6, "pkt": 13, "txcheck": 3, "txpkt": 5})
        self.assertEqual(inv["unique_procedures"], 26)
        self.assertFalse(inv["physical"])

        prod = get("PRODUCTION")
        self.assertEqual((prod["lock"], prod["components"], prod["linked_tests"]),
                         (sha(ROOT / "firmware/source-lock.json"), 23, 25))
        self.assertFalse(prod["production_selected"] or prod["physical"])

    def test_joined_together_and_staggered_sessions(self):
        prior_pci_child = norm(get("PCI", W30)["cohorts"]["child"])
        for plan, expected_masks, expected_ops in (
            ("together", [255], ["DISCOVER", "BIND", "STOP", "STATUS"]),
            ("staggered", [1, 15, 255], ["DISCOVER", "BIND", "STOP", "STATUS", "STATUS", "STATUS"]),
        ):
            doc = get(plan.upper())
            self.assertEqual(doc["schema"], "w31-joined-session/v1")
            self.assertEqual(doc["plan"], plan)
            self.assertEqual(doc["pair"], sha(Q / "PAIR.json"))
            self.assertFalse(doc["physical"] or doc["observer_state_writes"])
            for side in ("parent", "child"):
                c = doc["cohorts"][side]
                self.assertEqual(c["prior_host"], prior_pci_child)
                pr = c["public_return"]
                self.assertEqual((pr["caller"], pr["caller_resume"], pr["ret"], pr["result"]),
                                 ("mt76_npu_init", 285274604, 302005324, 0))
                self.assertTrue(pr["sp_restored"] and pr["outer_locks_restored"])
                self.assertFalse(pr["endpoint_entered"] or pr["primary_returned"])
                self.assertEqual([x["operation"] for x in c["controls"]], expected_ops)
                statuses = [x["parked"] for x in c["controls"] if x["operation"] == "STATUS"]
                self.assertEqual(statuses, expected_masks)
                self.assertEqual(c["admission"], 0)
                self.assertEqual(c["terminal_mask"], {"epoch": 1, "mask": 255})
                self.assertEqual(c["resources"]["clear"]["halfwords"], 28672)
                self.assertEqual((c["rx"]["clear_words"], c["rx"]["ids"], c["rx"]["descriptor_events"]),
                                 (65536, 2048, 8192))
                self.assertEqual(len(c["resources"]["park_writes"]), 8)
                tx_pcs = sorted({g["event"]["pc"] for g in c["resources"]["cells"]["txcheck"]["groups"] if g["event"]["kind"] == "read"})
                self.assertEqual(tx_pcs, [0x84004F0A, 0x84004F16] if side == "parent" else [0x8405D030])

    def test_all_twelve_qualified_workers(self):
        qual = get("QUALIFIED")
        chk = get("CHECKS")
        self.assertEqual(len(qual), 12)
        self.assertEqual(set(qual), set(chk))
        for name in sorted(qual):
            d = Q / "workers" / name
            self.assertTrue((d / "actual.py").is_file(), f"missing actual.py in {name}")
            self.assertTrue((d / "test_actual.py").is_file(), f"missing test_actual.py in {name}")
            self.assertEqual(qual[name]["skipped"], 0)
            self.assertGreater(qual[name]["tests"], 0)
            self.assertTrue(chk[name]["qualified"])
            self.assertEqual(chk[name]["actual_check"], sha(d / "actual.py"))


if __name__ == "__main__":
    unittest.main()
