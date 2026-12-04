"""Check the reconstructed RX startup against loader, reset and native evidence."""
import hashlib
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
D = ROOT / "research/checkpoints/2026-12-05-npu-rx-startup-integration"
FW = ROOT / "firmware/npu/rx-startup"


def receipt(name):
    return json.loads((D / (name + ".json")).read_bytes())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RxStartupIntegration(unittest.TestCase):
    def test_linked_source_and_checked_caller_identity(self):
        pair = receipt("PAIR")
        build = pair["build"]
        self.assertEqual(pair["previous"], digest(D.with_name("2026-12-05-cold-init-leaves") / "PAIR.json"))
        self.assertEqual(build["code"], "9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e")
        self.assertEqual(build["anchor_source"], digest(FW / "checked_anchors.S"))
        self.assertTrue(build["anchor_c_reference_only"])
        for name, source in build["source"].items():
            self.assertEqual(source["implementation"], digest(FW / (name + ".c")))
            self.assertEqual(source["header"], digest(FW / (name + ".h")))
        self.assertEqual(build["sections"][".rx_startup"]["bytes"], 696)
        calls = build["calls"]
        self.assertEqual([c["symbol"] for c in calls if c["new"] == c["old"]], ["w19_b928", "w19_baae"])
        self.assertEqual(sum(c["new"] != c["old"] for c in calls), 5)
        ghidra = receipt("GHIDRA")
        self.assertEqual(ghidra["elf"], build["elf"])
        self.assertEqual(ghidra["boot"], digest(D / "BOOT.json"))
        for name, pc, size, jal in (("w19_b928", 0x8400b928, 38, 0x8400b92e),
                                    ("w19_baae", 0x8400baae, 40, 0x8400bab4)):
            p = ghidra["procedures"][name]
            self.assertEqual((p["pc"], p["bytes"], p["getter_jal"], p["checked_return"]), (pc, size, jal, jal + 4))
        rx = ghidra["procedures"]["w19_rx_setup_9fc8"]
        self.assertEqual((rx["pc"], rx["bytes"]), (0x84055b46, 416))
        self.assertFalse(pair["physical"] or pair["production_selected"])

    def test_loader_refuses_before_copy_or_io(self):
        pair = receipt("PAIR")
        rows = pair["loader"]["rows"]
        for key in ("candidate", "repeated"):
            self.assertTrue(rows[key]["published"] and rows[key]["checked_pair"])
            self.assertEqual((rows[key]["result"], rows[key]["copied"]), (0, pair["build"]["code"]))
        bad = {k: rows[k] for k in ("corrupt-data-payload", "mixed-code", "mixed-data")}
        bad.update(pair["wrong_parent"])
        self.assertEqual(len(bad), 5)
        for key, row in bad.items():
            with self.subTest(pair=key):
                self.assertEqual(row["result"], -22)
                self.assertFalse(any(row[k] for k in ("published", "exposed", "copies", "io_reads", "io_writes", "module_pins")))
        self.assertEqual(len(set(pair["build"]["redigested_refusals"])), 8)
        audit = receipt("ARTIFACT_AUDIT")
        self.assertEqual(audit["pair"], digest(D / "PAIR.json"))
        self.assertEqual(len(set(audit["wrong_inputs"])), 5)
        self.assertEqual(len(audit["raw_link"]["stationary_calls"]), 2)
        self.assertEqual(audit["raw_link"]["raw_data_code_digest_offsets"], [0x6440, 0x6460])
        self.assertEqual(audit["raw_link"]["promotion"], "not performed")

    def test_draft_passes_loader_but_loses_natural_checked_return(self):
        d = receipt("DRAFT_PAIR")
        self.assertEqual(d["build"]["sections"][".rx_startup"]["bytes"], 808)
        for k in ("candidate", "repeated"):
            self.assertTrue(d["loader"]["rows"][k]["published"])
        v = receipt("DRAFT_BOOT")["views"]
        good, bad = v["prior"]["cut"], v["startup"]["cut"]
        self.assertEqual((good["id"], good["ra"], good["actual_route"]), (1, 0x8400b932, "checked"))
        self.assertEqual((bad["id"], bad["pc"], bad["actual_route"]), (1, 0x84005204, "fallback"))
        self.assertNotEqual(bad["ra"], good["ra"])

    def test_reset_uses_real_getters_and_preserves_exact_rx_order(self):
        views = receipt("BOOT")["views"]
        for v in views.values():
            self.assertEqual([r["role"] for r in v["source_calls"]], ["fill", "anchors", "strided", "lookup", "lookup", "ids", "rx"])
            self.assertEqual([r["args"][-1] for r in v["source_calls"] if r["role"] == "lookup"], [3, 4])
            self.assertEqual([g["id"] for g in v["getters"]], [1, 0xb, 0x19, 0x109, 0x106, 0x181, 0x182])
            self.assertEqual([g["decisions"][-1]["route"] for g in v["getters"]], ["checked"] * 3 + ["fallback"] * 4)
            self.assertEqual([g["ra"] for g in v["getters"][:3]], [0x8400b932, 0x8400a376, 0x8400bab8])
            self.assertEqual([(s["label"], s["a0"]) for s in v["stats"]], [("mode", 2)])
            self.assertEqual((v["clear_words"], v["ids_constructed"], v["pops"], v["descriptor_event_count"]), (65536, 8192, 2048, 8192))
            self.assertEqual(v["footprint"]["l2_sha256"], "76717ae9c218b9c0624320319f811670abe6e3961c3ee8021383fe5c384c6757")
            self.assertEqual([p[0] for p in v["publication"]], [1024, 1024, 2048, 2048])
            self.assertEqual((v["gate"][-1]["pc"], v["gate"][-1]["ra"]), (0x84047000, 0x8400e37e))
            self.assertTrue(v["closed_samples"])
            for sample in v["closed_samples"]:
                self.assertEqual(sample, {"admission": 0, "parked": [1] * 8})
            self.assertFalse(v["physical"] or v["observer_writes"])
        for key in ("descriptor_events_sha256", "popped_ids_sha256", "footprint", "publication"):
            self.assertEqual(views["prior"][key], views["startup"][key])

    def test_isolated_dirty_and_refused_rings(self):
        rx = receipt("ACTUAL_RX")
        self.assertEqual(rx["pair"], digest(D / "PAIR.json"))
        self.assertEqual(len(rx["cases"]), 10)
        for key, case in rx["cases"].items():
            with self.subTest(schedule=key):
                self.assertTrue(case["same_order"] and case["guards"])
                self.assertEqual(case["parent"]["event_digest"], case["source"]["event_digest"])
                self.assertEqual(case["source"]["allocation_calls"], 2048)
                self.assertEqual(case["source"]["issued"] + len(case["source"]["refused"]), 2048)
        self.assertEqual(rx["cases"]["all-refused"]["source"]["issued"], 0)
        self.assertEqual(rx["cases"]["second-ring-refused"]["source"]["refused"], list(range(1024, 2048)))
        self.assertGreater(rx["cases"]["delayed-pool-and-wrap"]["inputs"]["delays"], 0)
        self.assertFalse(rx["physical"] or rx["release"])
        aux = receipt("ACTUAL_AUX")
        self.assertEqual(aux["pair"], rx["pair"])
        self.assertEqual(aux["results"]["selected"]["cases"], aux["results"]["startup"]["cases"])
        self.assertEqual(len(aux["results"]["selected"]["cases"]), 6)
        self.assertFalse(aux["hardware_irq"] or aux["physical"])

    def test_empty_id_pop_is_not_an_occupied_ffff_slot(self):
        d = receipt("ID_POP")
        self.assertEqual(len(d["cases"]), 40)
        empty = d["cases"]["empty:0:0:0"]
        valid = d["cases"]["valid-ffff:0:0:0"]
        self.assertEqual((empty["returned"], valid["returned"]), (0xffffffff, 0xffffffff))
        self.assertEqual((empty["empty"], valid["empty"]), (True, False))
        self.assertEqual((empty["cursor_after"], valid["cursor_after"]), (3, 8))
        self.assertFalse(d["integrated"] or d["physical"])
