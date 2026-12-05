"""Qualification tests and small offline controls for actual.check()."""

import copy
import json
import os
import unittest
from unittest.mock import patch

import actual


class Controls(unittest.TestCase):
    def test_jal_decodes_negative_offset_and_no_link(self):
        self.assertEqual(actual._jal(bytes.fromhex("ef80fffd"), 0x8400BDA2), (1, 0x84004D80))
        self.assertEqual(actual._jal(bytes.fromhex("6f901fcd"), 0x8400B03E), (0, 0x84004D0E))
        with self.assertRaisesRegex(ValueError, "not JAL"):
            actual._jal(bytes.fromhex("13000000"), 0x8400BDA2)

    def test_capacity_rejects_one_missing_read_even_with_four_equal_samples(self):
        row = {"reads": [{"count": 2048, "hart": 0, "pc": 0x8405703A, "value": 0x7000}],
               "samples": dict.fromkeys(("published", "builder_entry", "builder_return", "parked"), 0x7000)}
        record = {
            "boot": actual.W26_BOOT_SHA, "pair": actual.W26_PAIR_SHA, "cell": 0x3E900BC0,
            "physical": False,
            "scope": "Observed software limit on these checked-loader resets only; the fill-loop bound is independent.",
            "cohorts": {"parent": row, "child": copy.deepcopy(row)},
        }
        self.assertEqual(actual._capacity(record)["w26_cohorts"]["child"]["read_count"], 2048)
        record["cohorts"]["child"]["reads"][0]["count"] -= 1
        with self.assertRaisesRegex(ValueError, "capacity samples/read group: child"):
            actual._capacity(record)


class Qualification(unittest.TestCase):
    def setUp(self):
        required = ("W26_HERE", "W27_HERE", "W27_PARENT_CODE", "W27_CHILD_CODE")
        if not any(os.environ.get(key) for key in required):
            self.skipTest("qualification sandbox inputs not supplied")

    def test_actual(self):
        report = actual.check()
        self.assertLess(len(json.dumps(report).encode("utf-8")), 12 * 1024)
        self.assertEqual(set(report["w26"]["normalized"]), {"builder", "inherited_cohort", "capacity"})
        self.assertEqual(report["pair"]["different_code_bytes"], 82)
        for side in ("parent", "child"):
            capacity = report["w26"]["capacity"]["w26_cohorts"][side]
            self.assertEqual(len(capacity["samples"]), 4)
            self.assertEqual(set(capacity["samples"].values()), {28672})
            self.assertEqual(capacity["read_count"], 2048)
            cold = report["cold"][side]
            self.assertEqual(cold["park"], {"admission": 0, "parked": [1] * 8})
            self.assertEqual([(r[0], r[2]) for r in cold["enclosing_firsts_hart_label_pc_link"]],
                             [(3, 0x8400E3FC), (5, 0x8400CB0E)])
            self.assertEqual(cold["listed_edge_visits"], 0)
            self.assertEqual(cold["secondary_site_visits"],
                             dict.fromkeys(("secondary_put", "secondary_pop", "secondary_select", "secondary_C"), 0))
            self.assertEqual(report["callers"]["loaded_edges_per_image"][side], 19)
        arrivals = report["callers"]["separate_public_arrivals"]
        self.assertEqual(arrivals["cases_per_image_in_shared_receipt"], 6)
        self.assertEqual((arrivals["stop_pc"], arrivals["public_instructions_executed"], arrivals["issued_ids"]),
                         (0x84004D80, 0, 0))
        expected_images = {"parent", "child"}
        if os.environ.get("W27_SELECTED_CODE"):
            expected_images.add("selected")
        self.assertEqual(set(report["callers"]["loaded_edges_per_image"]), expected_images)

    def test_actual_rejects_claimed_cold_secondary_visit(self):
        read_record = actual._record

        def with_false_visit(directory, name, pin=None):
            obj, digest = read_record(directory, name, pin)
            if name == "BOOT.json" and pin is None:  # only the W27 cold record
                obj["cohorts"]["child"]["visits"]["secondary_pop"] = 1
            return obj, digest

        with patch.object(actual, "_record", side_effect=with_false_visit):
            with self.assertRaisesRegex(ValueError, "W27 cold cohort: child"):
                actual.check()


if __name__ == "__main__":
    unittest.main()
