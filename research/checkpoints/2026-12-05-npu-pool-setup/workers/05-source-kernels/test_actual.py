"""Host-side role 05 qualification. Real inputs are required, not skipped."""
import copy
import json
import unittest

import actual
from kernels import Image, Mismatch, verify


class ActualTests(unittest.TestCase):
    def test_both_hosted_libraries_and_separate_cold_receipts(self):
        result = actual.check()
        self.assertLess(len(json.dumps(result).encode("utf-8")), 12 * 1024)
        hosted = result["hosted"]
        self.assertEqual(hosted["libraries"], ["W28_HOSTED_LIB", "W28_FIRMWARE_LIB"])
        self.assertFalse(hosted["target_isa_executed"])
        self.assertTrue(hosted["matched_ordered_stores_and_images"])
        self.assertEqual(hosted["cases"], 11)
        self.assertEqual(hosted["distinct_gp"], 11)
        self.assertEqual(hosted["stores_per_library"], 98)
        self.assertEqual(hosted["fully_equal_cases"], ["equal-cold", "equal-stand"])
        self.assertGreaterEqual(hosted["unchanged_value_stores_per_library"], 36)
        self.assertGreaterEqual(hosted["equal_store_bytes_per_library"], 134)
        self.assertGreater(hosted["guard_bytes_each_edge"], 0)

        cold = result["cold"]
        self.assertFalse(cold["physical"])
        self.assertFalse(cold["target_executed_by_check"])
        for side, calls in (("parent", 0), ("child", 5)):
            with self.subTest(side=side):
                count = cold["sides"][side]
                self.assertEqual((count["calls"], count["stores"], count["standalone"]), (calls, 15, 0))
                self.assertEqual((count["word_stores"], count["halfword_stores"]), (11, 4))
                self.assertEqual(count["stores_by_phase"], dict(
                    boot=8, small_ptr=1, small_clear=2, regular_ptr=1, finish=3))
        self.assertEqual(cold["c_extents"], {
            "w28_descriptors": dict(pc=2214966200, bytes=46, static_stores=8),
            "w28_pointer": dict(pc=2214966246, bytes=4, static_stores=1),
            "w28_clear_small": dict(pc=2214966250, bytes=14, static_stores=2),
            "w28_finish": dict(pc=2214966264, bytes=18, static_stores=3),
        })
        self.assertEqual(cold["sections"][".setup_leaf"]["bytes"], 66)
        self.assertEqual(cold["sections"][".setup_builder"]["bytes"], 212)
        a, b = (cold["phases"][p] for p in ("small_ptr", "regular_ptr"))
        self.assertEqual(a["entry"], b["entry"])
        self.assertNotEqual(a["return_link"], b["return_link"])

    def test_controls_on_copied_firmware_observations(self):
        firmware = actual._Hosted(actual._path("W28_FIRMWARE_LIB"), firmware=True)
        cases = dict(actual._cases())
        case = cases["equal-cold"]
        original = firmware.observe(case)
        report = verify(case, original)
        self.assertEqual(report["net_changed_bytes"], [])
        self.assertEqual([len(s.writes) for s in original], [8, 1, 2, 1, 3])

        # Drop an equal-valued store but keep its exact after-image.
        no_write = original[:1] + (original[1]._replace(writes=()),) + original[2:]
        with self.assertRaisesRegex(Mismatch, "small_ptr write count"):
            verify(case, no_write)

        # Change a byte immediately above the halfword, preserving the store trace.
        clear = original[2]
        guard = bytearray(clear.after.fixed)
        self.assertNotEqual(guard[14], 0)
        guard[14] ^= 0x80
        bad_image = clear._replace(after=Image(bytes(guard), clear.after.relative))
        with self.assertRaisesRegex(Mismatch, "small_clear SRAM byte 0x3e901ba6"):
            verify(case, original[:2] + (bad_image,) + original[3:])

        partial = cases["partial-cold"]
        stages = verify(partial, firmware.observe(partial))["stages"]
        self.assertEqual([len(s["changed_bytes"]) for s in stages], [0, 1, 1, 0, 0])

    def test_receipt_link_control_does_not_run_target_code(self):
        pair, boot, parent, child = actual._load_cold()
        wrong = copy.deepcopy(boot)
        wrong["phases"]["child"]["calls"][1][3] += 2
        with self.assertRaisesRegex(actual.EvidenceError, "small_ptr: no matching C call JAL"):
            actual._verify_cold(pair, wrong, parent, child)


if __name__ == "__main__":
    unittest.main()
