"""Specification checks and opt-in tests of pinned, local original CODE."""
from dataclasses import replace
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

import buffer_init_diff as c


class SpecTests(unittest.TestCase):
    def setUp(self):
        self.scene = c.SCENES["resident"]
        self.before = c.seed(self.scene)
        self.golden = c.oracle(c.INIT, self.scene, self.before)

    def test_leaf_is_eight_word_stores_only(self):
        leaf = c.oracle(c.SELECT, self.scene, self.before)
        self.assertEqual(leaf.events, [
            ("w", 0x3E901B9C, 4, 0x1C), ("w", 0x3E901BA0, 4, 0),
            ("w", 0x3E901BA8, 4, 0x1D), ("w", 0x3E901BAC, 4, 0),
            ("w", 0x3E901BB8, 4, 0x13), ("w", 0x3E901BBC, 4, 0),
            ("w", 0x3E901BC4, 4, 0x14), ("w", 0x3E901BC8, 4, 0),
        ])
        self.assertIsNone(leaf.returned)
        for name in leaf.data.keys() - {"globals"}:
            self.assertEqual(leaf.data[name], self.before[name])
        self.assertEqual(leaf.events, self.golden.events[:8])

    def test_model_checkpoints_and_every_payload_byte(self):
        s, r = self.scene, self.golden
        summary = c.normalize(r, s)
        self.assertEqual((summary["events"], summary["writes"], r.returned), (73747, 73743, 0))
        self.assertEqual(summary["getter_clock_id_result"],
                         [(8, 0x8A, s.first), (16396, 0x12, s.second), (73743, 0x1D, s.last)])
        self.assertEqual(summary["pointer_write_clock_addr_width_value"],
                         [(9, 0x3E901B88, 4, s.first), (16397, 0x3E901B84, 4, s.second),
                          (73744, 0x3E901BC0, 4, s.last)])
        self.assertEqual(summary["pool_read_clock_addr_value"], [(45070, 0x3E90469C, s.pool)])
        self.assertEqual(summary["cursor_halfwords"], dict.fromkeys(
            ("0x3e901ba4", "0x3e901b80", "0x3e901bb4", "0x3e901b94"), 0))
        self.assertEqual(c.cut(r.data, "table_8a", s.first, 32768), struct.pack("<16384H", *range(16384)))
        self.assertEqual(c.cut(r.data, "table_12", s.second, 57344), struct.pack("<28672H", *range(28672)))
        self.assertEqual(c.cut(r.data, "pool", s.pool, 57344), bytes(57344))
        self.assertEqual(r.data["pointee_1d"], self.before["pointee_1d"])

    def test_order_and_getter_id_cannot_be_hidden_by_equal_poststate(self):
        model = self.golden
        events = model.events.copy()
        events[0], events[1] = events[1], events[0]
        moved = replace(model, events=events)
        with self.assertRaisesRegex(c.CheckError, r"effect #0:"):
            c.compare(moved, model, self.scene)
        n, r = c.normalize(moved, self.scene), c.normalize(model, self.scene)
        self.assertEqual(n["nonstack_state_sha256"], r["nonstack_state_sha256"])
        self.assertNotEqual(n["effect_sha256"], r["effect_sha256"])
        events = model.events.copy()
        events[8] = ("call", c.GETTER, 0x1D, self.scene.first)
        with self.assertRaisesRegex(c.CheckError, r"effect #8:"):
            c.compare(replace(model, events=events), model, self.scene)

    def test_detect_interior_and_both_canaries_with_equal_trace(self):
        for name, start, size in self.scene.windows():
            for addr, diagnostic in ((start - 1, "start canary"), (start + size//2, "full payload"),
                                     (start + size, "end canary")):
                with self.subTest(region=name, addr=hex(addr)):
                    data = self.golden.data.copy()
                    base, blob = data[name]
                    changed = bytearray(blob)
                    changed[addr - base] ^= 1
                    data[name] = (base, bytes(changed))
                    with self.assertRaisesRegex(c.CheckError, diagnostic):
                        c.compare(replace(self.golden, data=data), self.golden, self.scene)

    def test_wrong_raw_file_rejected_before_unicorn_is_needed(self):
        with TemporaryDirectory() as tmp:
            f = Path(tmp) / "not-code"
            f.write_bytes(b"fixture text, not an original image")
            for role in ("production", "w20", "retail"):
                with self.subTest(role=role), self.assertRaisesRegex(c.CheckError, "raw CODE SHA-256"):
                    c.Image.read(role, f)


class RawCodeTests(unittest.TestCase):
    def verify_role(self, role):
        path = os.environ.get(c.ENV[role])
        if not path:
            self.skipTest(f"no local {c.ENV[role]} raw CODE path configured")
        image = c.Image.read(role, path)
        report = c.matrix([image])
        self.assertFalse(report["physical_lifecycle_verified"])
        rows = report["images"][role]
        self.assertEqual(rows["code_sha256"], c.PINS[role])
        for case, s in c.SCENES.items():
            with self.subTest(case=case):
                leaf, dual = (rows["cases"][case][pc] for pc in ("84004ccc", "84004e76"))
                for row in (leaf, dual):
                    self.assertEqual(row["native"], row["reference"])
                    self.assertEqual(len(row["native"]["effect_sha256"]), 64)
                    self.assertEqual(row["native_abi"]["return_pc"], 0x46510000)
                self.assertEqual(leaf["native"]["writes"], 8)
                self.assertIsNone(leaf["native"]["return_a0"])
                self.assertEqual(leaf["native_abi"]["stack_clock_pc_op_addr_width_value_sp"], [])
                self.assertEqual(dual["native"]["writes"], 73743)
                self.assertEqual(dual["native"]["return_a0"], 0)
                self.assertEqual(dual["native_abi"]["getter_links_caller_ra_sp"],
                                 [(0x84004EC8, 0x84004ECA, 0x46400FB0),
                                  (0x84004EEC, 0x84004EEE, 0x46400FB0),
                                  (0x84004F2A, 0x84004F2C, 0x46400FB0)])
                self.assertEqual(dual["native_abi"]["loop_exit_name_clock_cursor_limit"],
                                 [("table_8a", 16394, s.first + 32768, 16384),
                                  ("table_12", 45070, s.second + 57344, 28672),
                                  ("pool", 73743, s.pool + 57344, s.pool + 57344)])

    def test_production_raw_code(self):
        self.verify_role("production")

    def test_corrected_w20_raw_code(self):
        self.verify_role("w20")

    def test_optional_retail_raw_code(self):
        self.verify_role("retail")


if __name__ == "__main__":
    unittest.main()
