"""Optional read-only checks of existing checkpoint JSON; no producer is imported."""
import json
import os
import unittest

import reset_compare as cmp


@unittest.skipUnless(os.environ.get("W24_ROOT"), "set W24_ROOT to enable existing-checkpoint tests")
class CheckedCheckpointTests(unittest.TestCase):
    def setUp(self):
        # W23_HERE and W24_HERE take precedence over derived paths under W24_ROOT.
        self.w23, self.w24 = cmp.checkpoint_dirs()

    def baseline_bytes(self):
        return dict(w23_boot=(self.w23 / "BOOT.json").read_bytes(),
                    w23_full_pair=(self.w23 / "FULL_PAIR.json").read_bytes(),
                    w24_pair=(self.w24 / "PAIR.json").read_bytes())

    def test_parse_checked_pair_with_actual_w23_predecessor(self):
        raw = self.baseline_bytes()
        base = cmp.validate_baseline(**raw)
        self.assertEqual(base.predecessor.code, "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac")
        self.assertEqual(base.predecessor.runtime_data,
                         "a8ef028d1b41ed7a722d2bc8eaf95f5646c0fccc38904dd60503c2d45cf1ed15")
        self.assertEqual(base.candidate.code, "493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab")
        self.assertEqual(base.candidate.runtime_data,
                         "47d0b4887816d3ab0ff1fe851749c667f1dc133ab19f9852b905610182181cbd")
        selected = json.loads(raw["w24_pair"])["loader"]["rows"]["parent"]
        self.assertNotEqual(base.predecessor.code, selected["copied"])
        self.assertNotEqual(base.predecessor.runtime_data, selected["runtime_data"])

    def test_compare_existing_w24_boot_if_present(self):
        boot = self.w24 / "BOOT.json"
        if not boot.is_file():
            self.skipTest("no existing W24 BOOT.json; this test does not generate a receipt")
        publisher = self.w23 / "PAIR.json"
        report = cmp.compare_receipts(**self.baseline_bytes(), w24_boot=boot.read_bytes(),
                                      w23_publisher_pair=publisher.read_bytes() if publisher.is_file() else None)
        self.assertEqual(report["status"], "match")
        obs = report["equal_observations"]
        self.assertEqual((obs["allocated_id_count"], obs["descriptor_count"]), (2048, 8192))
        self.assertEqual(obs["descriptor_events"], "9477b5f7c46bb12bab59103ebc0d88f10748e583a55657bea52dfef5e2935c4b")
        self.assertEqual(obs["l2"], "76717ae9c218b9c0624320319f811670abe6e3961c3ee8021383fe5c384c6757")
        self.assertEqual(obs["pop_port_trace"], "70ecf9bb93b688f5cc3aee1d3391b340b90f8d0a9bd4d170c26facb85d94a632")
        self.assertEqual(obs["parked_samples"], [{"admission": 0, "parked": [1] * 8} for _ in range(5)])
        self.assertEqual(obs["terminal_pcs"]["2"], 0x840400B2)
        self.assertEqual([entry[1] for entry in obs["first_site_per_hart"]],
                         ["hart2_entry", "worker", "gate_core2_startup_site", "gate_core2_startup"])
        for label in ("parent", "child"):
            self.assertEqual(report["added_entry_counts"][label], {"outer_dispatch": 0, "outer_c": 0})


if __name__ == "__main__":
    unittest.main()
