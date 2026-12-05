"""Exercise the ACTUAL.md interface; controls only change in-memory evidence copies."""

from copy import deepcopy
from dataclasses import replace
import json
import unittest

import actual as a
import cohorts as c


class ActualReceipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = a.read_inputs()
        cls.builder, _ = a.reconcile(cls.inputs)
        cls.images, cls.routes, _ = a.check_code(cls.inputs)

    def test_check_reconciles_supplied_inputs(self):
        r = a.check()
        self.assertLess(len(json.dumps(r).encode("utf-8")), 12 * 1024)
        self.assertIs(r["physical"], False)
        self.assertEqual(r["code"]["different_bytes"], 998)
        self.assertEqual(r["code"]["stationary_different_bytes"], 24)
        h, cold, leaf = (r[k] for k in ("history", "cold", "standalone"))
        self.assertEqual([h["allocated_ids_per_reset"], h["descriptor_effects_per_reset"]], [2048, 8192])
        self.assertEqual(h["park"], {"admission": 0, "parked": [1] * 8})
        self.assertEqual(h["capacity"]["reads"], [{"count": 2048, "hart": 0, "pc": 2214948922, "value": 28672}])
        self.assertEqual(h["named_secondary_noncaller_visits"], 0)
        self.assertNotEqual(h["loader"]["direct_cold_parent_code"], h["loader"]["loader_reference_code"])
        self.assertEqual(cold["pool_data_stores_per_reset_from_observations"], 73743)
        self.assertEqual({k: v["halfwords"] for k, v in cold["fills"].items()},
                         {"small": 16384, "regular": 28672, "zero": 28672})
        self.assertEqual(cold["cohorts"]["child"], {"fixed_stores": 15, "C_calls": 5,
                         "cold_descriptor_helper_visits": 1, "standalone_entries": 0})
        boot, stand = (r["descriptor_contexts"][k] for k in ("boot", "stand"))
        self.assertEqual(boot["c_entry"], stand["c_entry"])
        self.assertNotEqual(boot["c_link"], stand["c_link"])
        self.assertNotEqual(boot["native_join"], stand["native_join"])
        self.assertEqual([leaf["independent_fixtures"], leaf["public_returns_per_image"], leaf["proper_prefixes"]], [4, 6, 16])
        for side in c.SIDES:
            for hart, w in r["workers"][side].items():
                with self.subTest(side=side, hart=hart):
                    self.assertEqual([w["owner_entries"], w["tail_arrivals"], w["original_caller_link_visits"]], [1, 1, 0])
                    self.assertEqual(w["first_terminal_park_pc"], h["terminal_pcs"][hart])
                    self.assertNotEqual(w["tail_target"], w["first_terminal_park_pc"])
                    self.assertEqual([w["registration"], w["external_delivery"]], ["not observed"] * 2)

    def test_same_capacity_value_is_not_same_read_coverage(self):
        obj = deepcopy(self.inputs.boot28.obj)
        obj["cohorts"]["child"]["limit"]["reads"][0]["hart"] = 2
        with self.assertRaisesRegex(c.Invalid, "capacity reads and samples"):
            a.reconcile(replace(self.inputs, boot28=c.Document.parse(c.canon(obj))))

    def test_equal_store_total_does_not_prove_order_or_code_word(self):
        obj = deepcopy(self.inputs.boot28.obj)
        stores = obj["phases"]["child"]["stores"]
        stores[0], stores[1] = stores[1], stores[0]
        with self.assertRaisesRegex(c.Invalid, "ordered cell/width/value"):
            a.cold(self.builder, obj, self.inputs.registers, self.routes, self.images)
        stores[0], stores[1] = stores[1], stores[0]
        stores[0]["instruction"] ^= 0x1000
        with self.assertRaisesRegex(c.Invalid, "actual instruction encoding"):
            a.cold(self.builder, obj, self.inputs.registers, self.routes, self.images)

    def test_outgoing_fetch_without_target_arrival_is_not_proof(self):
        obj = deepcopy(self.inputs.boot28.obj)
        obj["workers"]["child"]["3"]["outgoing"][0]["arrivals"] = 0
        with self.assertRaisesRegex(c.Invalid, "confirmed target arrival"):
            a.workers(obj, self.inputs.boot27.obj, self.images)

    def test_optional_nested_park_entry_must_bind_to_an_issue(self):
        obj = deepcopy(self.inputs.boot28.obj)
        row = obj["workers"]["child"]["3"]
        if "park_entry" not in row:
            self.skipTest("supplied BOOT has no separate nested park arrays")
        row["park_entry"][0][-1] = len(row["park_call"]) + 1
        with self.assertRaisesRegex(c.Invalid, "park arrival-to-issue binding"):
            a.workers(obj, self.inputs.boot27.obj, self.images)

    def test_standalone_cannot_borrow_the_cold_source_link(self):
        obj = deepcopy(self.inputs.leaf.obj)
        obj["cases"]["1:dirty:1"]["child"]["source"][0][1] = self.routes["boot"].link
        with self.assertRaisesRegex(c.Invalid, "actual standalone C call link"):
            a.leaf_cases(obj, self.routes["stand"], self.images)

    def test_prefix_halt_is_the_next_store_not_the_last_executed(self):
        obj = deepcopy(self.inputs.leaf.obj)
        cut = obj["prefixes"]["4:mixed:1/1"]["child"]
        cut["halt"] = cut["events"][-1][:3]
        with self.assertRaisesRegex(c.Invalid, "proper same-input pre-store prefix"):
            a.leaf_cases(obj, self.routes["stand"], self.images)


if __name__ == "__main__":
    unittest.main()
