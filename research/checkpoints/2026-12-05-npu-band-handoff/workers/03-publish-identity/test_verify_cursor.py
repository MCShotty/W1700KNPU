import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cursor_oracle import Access, Prediction, U16, U32, predict
from verify_cursor import PINS, Snapshot, VerificationError, verify


class Reads:
    def __init__(self, words, halves):
        self.words, self.halves = words, halves
        self.log = []

    def read_u32(self, address: int) -> U32:
        self.log.append((address, 4))
        return U32(self.words[address])

    def read_u16(self, address: int) -> U16:
        self.log.append((address, 2))
        return U16(self.halves[address])


class OracleTests(unittest.TestCase):
    def test_both_banks_and_ordered_widths(self):
        ptr0, cur0 = 0x3E904700, 0x3E903978
        ptr1, cur1 = 0x3E9046FC, 0x3E9021F4
        bus = Reads({ptr0: 0x41000400, ptr1: 0x41001640}, {cur0: 0x8001, cur1: 0xFFFF})
        for band, slot, cursor_cell, base, cursor in (
            (0, ptr0, cur0, 0x41000400, 0x8001), (1, ptr1, cur1, 0x41001640, 0xFFFF),
        ):
            for a1 in (0, 8, 0xFFFFFFFF):
                with self.subTest(band=band, a1=a1):
                    bus.log.clear()
                    self.assertEqual(predict(bus, U32(band), U32(a1)), Prediction(U32(band), (
                        Access("read", slot, 4, base),
                        Access("read", cursor_cell, 2, cursor),
                        Access("write", base + 8, 4, cursor),
                    )))
                    self.assertEqual(bus.log, [(slot, 4), (cursor_cell, 2)])

    def test_ordinary_and_full_word_unsupported_never_read(self):
        bus = Reads({}, {})
        for band in (2, 3, 0xFF, 0x100, 0x101, 0x10001, 0x80000001, 0xFFFFFFFF):
            with self.subTest(band=band):
                self.assertEqual(predict(bus, U32(band), U32(8)), Prediction(U32(band), ()))
        self.assertEqual(bus.log, [])
        for not_a_word in (-1, 1 << 32):
            with self.assertRaises(ValueError):
                predict(bus, U32(not_a_word), U32(0))

    def test_pointer_reload_and_literal_wrap_values(self):
        bus = Reads({0x3E904700: 0x41000400}, {0x3E903978: 0xFFFF})
        self.assertEqual(predict(bus, U32(0), U32(3)).accesses[-1],
                         Access("write", 0x41000408, 4, 0xFFFF))
        bus.words[0x3E904700] = 0x41000500
        self.assertEqual(predict(bus, U32(0), U32(3)).accesses[-1],
                         Access("write", 0x41000508, 4, 0xFFFF))
        for v in (0, 0x3FF, 0, 0x400, 0x8000, 0xFFFF, 0):
            bus.halves[0x3E903978] = v
            self.assertEqual(predict(bus, U32(0), U32(3)).accesses[-1].value, v)

    def test_byte_oracle_clears_upper_halfword_and_preserves_guard(self):
        blob = b"\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\x34\x12\xfe\xdc\xc4\xc3\xc2\xc1"
        before = Snapshot({0x1000: blob})
        self.assertEqual(before.read_u16(0x1008), 0x1234)
        self.assertEqual(before.read_u32(0x1008), 0xDCFE1234)
        after = before.applying((Access("write", 0x1008, 4, 0xFFFF),))
        self.assertEqual(after[0x1000], blob[:8] + b"\xff\xff\x00\x00" + blob[12:])
        self.assertEqual(before.regions[0x1000], blob)


class NativeTests(unittest.TestCase):
    def test_missing_inputs_fail_closed(self):
        with self.assertRaisesRegex(VerificationError, "W23_PARENT is required"):
            verify({})

    def test_wrong_whole_file_does_not_get_to_layout_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            dummy = Path(directory) / "wrong.code"
            dummy.write_bytes(b"not a permitted CODE image")
            with patch("verify_cursor.audit_layout") as audit:
                with self.assertRaisesRegex(VerificationError, "W23_PARENT whole-file SHA-256 mismatch"):
                    verify({name: str(dummy) for name in PINS})
                audit.assert_not_called()

    def test_real_tx7_and_w22(self):
        if not any(name in os.environ for name in PINS):
            self.skipTest("paired native test requires the host's W23_PARENT and W23_TX7 inputs")
        receipt = verify()
        links = {"0x84009f58": "0x84009f5c", "0x84009f9e": "0x84009fa2"}
        for name, pin in PINS.items():
            self.assertEqual(receipt["images"][name]["whole_file_sha256"], pin)
            self.assertEqual(receipt["images"][name]["caller_links"], links)
        self.assertTrue(receipt["raw_leaf_equal"])
        self.assertTrue(receipt["native_observations_match"])
        self.assertEqual(receipt["valid_calls_per_image"], {"0": 44, "1": 44})
        self.assertEqual(receipt["unsupported_calls_per_image"], 24)
        self.assertEqual(receipt["cases_per_image"], 112)
        self.assertIn("0x80000001", receipt["native_a0_words"])


if __name__ == "__main__":
    unittest.main()
