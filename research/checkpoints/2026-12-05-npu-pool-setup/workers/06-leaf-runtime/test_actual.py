"""Qualification on the supplied read-only receipts, with in-memory controls."""

from copy import deepcopy
from dataclasses import replace
import json
import unittest

import actual
from leaf_runtime import LeafError


class ActualLeafTests(unittest.TestCase):
    def test_real_receipts(self):
        out = actual.check()
        self.assertLess(len(json.dumps(out).encode("utf-8")), 12 * 1024)
        self.assertIs(out["physical"], False)
        self.assertEqual(out["modeled_callees"], [])
        stand = out["standalone"]
        self.assertEqual((stand["sram_bytes"], stand["case_count"], stand["prefix_count"],
                          stand["public_returns_per_image"], stand["stores_per_image"]),
                         (0x3000, 4, 16, 6, 48))
        cases = stand["cases"]
        eq = cases["11:equal:2"]
        self.assertEqual(eq["before"], eq["after"])
        self.assertEqual(eq["after"], "ba5664d8b5046dbed4db9351627f4ee067a3038509233fa854d5b37124d7815d")
        self.assertEqual(eq["stores_per_image"], 16)  # idempotent stores are still observed
        self.assertEqual(eq["words"], [28, 0, 29, 0, 19, 0, 20, 0])
        self.assertNotEqual(cases["23:dirty:2"]["before"], cases["23:dirty:2"]["after"])
        cuts = stand["prefixes"]
        self.assertEqual(cuts["1:dirty:1/0"]["after"], cases["1:dirty:1"]["before"])
        self.assertEqual(cuts["1:dirty:1/0"]["stop_pcs"], {"parent": 0x84004CDE, "child": 2214966206})
        self.assertEqual(cuts["4:mixed:1/7"]["stop_pcs"], {"parent": 0x84004D08, "child": 2214966240})
        self.assertEqual(cuts["4:mixed:1/0"]["after"], cuts["4:mixed:1/1"]["after"])
        self.assertNotEqual(cuts["4:mixed:1/0"]["stop_pcs"], cuts["4:mixed:1/1"]["stop_pcs"])
        sites = stand["store_sites"]
        self.assertTrue(any(s["instruction_bytes"] == 2 for s in sites["parent"]))
        self.assertEqual([s["mnemonic"] for s in sites["child"]], ["sw"] * 8)
        self.assertEqual(out["cold"]["standalone_visits"], {"parent": 0, "child": 0})
        self.assertEqual(out["cold"]["descriptor_store_pcs"]["child"], [s["pc"] for s in sites["child"]])
        self.assertNotEqual(out["cold"]["child_descriptor_call"]["link"], stand["child_descriptor_call"]["link"])

    def test_wrong_measured_stop_with_unchanged_sram(self):
        actual_inputs = actual._read_inputs()
        changed = deepcopy(actual_inputs.leaf)
        cuts = changed["prefixes"]
        first, second = (cuts[f"4:mixed:1/{i}"]["child"] for i in (0, 1))
        self.assertEqual(first["after"], second["after"])
        first["halt"] = second["halt"]  # same bytes, different real pre-store PC
        with self.assertRaisesRegex(LeafError, r"LEAF\.prefixes\.4:mixed:1/0\.child\.halt"):
            actual._verify(replace(actual_inputs, leaf=changed))

    def test_equal_image_does_not_excuse_reordered_stores(self):
        actual_inputs = actual._read_inputs()
        changed = deepcopy(actual_inputs.leaf)
        events = changed["cases"]["11:equal:2"]["child"]["events"]
        events[0], events[1] = events[1], events[0]
        with self.assertRaisesRegex(LeafError, r"LEAF\.cases\.11:equal:2\.child\.events"):
            actual._verify(replace(actual_inputs, leaf=changed))

    def test_whole_slab_and_per_return_hashes_are_checked(self):
        actual_inputs = actual._read_inputs()
        for field in ("after", "returns"):
            with self.subTest(field=field):
                changed = deepcopy(actual_inputs.leaf)
                case = changed["cases"]["23:dirty:2"]["parent"]
                self.assertNotEqual(case["before"], case["after"])
                if field == "returns":
                    case["returns"][1]["ram"] = case["before"]
                else:
                    case["after"] = case["before"]
                with self.assertRaisesRegex(LeafError, rf"LEAF\.cases\.23:dirty:2\.parent\.{field}"):
                    actual._verify(replace(actual_inputs, leaf=changed))

    def test_shared_wrong_entry_is_not_a_public_contract(self):
        actual_inputs = actual._read_inputs()
        changed = deepcopy(actual_inputs.leaf)
        for row in changed["cases"]["11:equal:2"].values():
            row["entries"][0][10] ^= 1  # a0: matched on both sides but not caller's value
        with self.assertRaisesRegex(LeafError, r"LEAF\.cases\.11:equal:2\.parent\.entries"):
            actual._verify(replace(actual_inputs, leaf=changed))

    def test_source_link_must_match_the_linked_instruction(self):
        actual_inputs = actual._read_inputs()
        changed = deepcopy(actual_inputs.leaf)
        changed["cases"]["1:dirty:1"]["child"]["source"][0][1] += 2
        with self.assertRaisesRegex(LeafError, r"LEAF\.cases\.1:dirty:1\.child\.source"):
            actual._verify(replace(actual_inputs, leaf=changed))

    def test_public_reach_does_not_get_credited_to_cold(self):
        actual_inputs = actual._read_inputs()
        changed = deepcopy(actual_inputs.boot)
        changed["phases"]["child"]["standalone"] = 1
        with self.assertRaisesRegex(LeafError, r"BOOT\.phases\.child\.standalone"):
            actual._verify(replace(actual_inputs, boot=changed))


if __name__ == "__main__":
    unittest.main()
