"""Qualification tests and independent synthetic controls (not replay evidence)."""
import json
import os
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

import actual as a


def _endpoints(slot=0, count=1, stats=False):
    sb, rb = 0x46240000, 0x46280000
    small, regular = sb + a.PAD, rb + a.PAD
    row = dict(small=small, regular=regular, regular_slot=a.R - 1,
               slot=slot, occupied=count, held=0)
    consumer = (slot - count) % a.N
    ram = bytearray(0x5000)
    for addr, fmt, value in ((a.CURSOR, "H", slot), (a.CONSUMER, "H", consumer),
                             (a.TABLE, "I", small), (a.REGULAR_CURSOR, "H", a.R - 1),
                             (a.TOTAL, "I", 0xFFFFFFFF), (a.STAT, "I", 19),
                             (a.STATS_PTR, "I", a.STATS if stats else 0)):
        struct.pack_into("<" + fmt, ram, addr - a.RAM, value)
    sec = bytearray(b"\xff" * a.SMALL_MAP)
    sec[:a.PAD] = bytes(range(256))  # arbitrary padding, not a canary expectation
    for i in range(count):
        struct.pack_into("<H", sec, a.PAD + 2 * ((consumer + i) % a.N), i + 1)
    before = {a.RAM: ram, a.SEM: bytes(0x1000), sb: sec, rb: b"\xa1" * a.REGULAR_MAP}
    after = {base: bytearray(data) for base, data in before.items()}
    struct.pack_into("<H", after[sb], a.PAD + 2 * slot, row["held"])
    struct.pack_into("<H", after[a.RAM], a.CURSOR - a.RAM, (slot + 1) % a.N)
    struct.pack_into("<I", after[a.RAM], a.TOTAL - a.RAM, 0)
    if stats:
        struct.pack_into("<I", after[a.RAM], a.STAT - a.RAM, 20)
    return before, after, row


class OwnershipControls(unittest.TestCase):
    def test_only_held_back_slot_is_still_resident(self):
        before, after, row = _endpoints()
        base = row["small"] - a.PAD
        # In this one-resident arc the only resident is the held-back token.
        # Edit both photos: endpoint equality of the non-target words won't catch it.
        offset = a.PAD + 2 * (a.N - 1)
        for photo in (before, after):
            struct.pack_into("<H", photo[base], offset, row["held"])
        with self.assertRaisesRegex(ValueError, "held ID is already resident"):
            a._prove(before, after, row)

    def test_stale_copy_and_full_after_one_append(self):
        before, after, row = _endpoints(slot=a.N - 2, count=a.N - 1, stats=True)
        # A copy in the nonresident producer slot doesn't imply prior residence.
        struct.pack_into("<H", before[row["small"] - a.PAD], a.PAD + 2 * row["slot"], 0)
        result, _ = a._prove(before, after, row)
        self.assertEqual(result["resident_after"], a.N)
        self.assertEqual(result["new_slot"], result["consumer"])

    def test_guards_and_siblings(self):
        for region, offset, error in (("small", a.PAD - 1, "secondary guard"),
                                       ("small", a.SMALL_MAP - 1, "secondary guard"),
                                       ("regular", a.PAD, "regular table mapping"),
                                       ("regular", a.REGULAR_MAP - 1, "regular table mapping"),
                                       ("ram", a.STATS + 0x4C - a.RAM, "outside secondary fields")):
            with self.subTest(region=region, offset=offset):
                before, after, row = _endpoints()
                base = a.RAM if region == "ram" else row[region] - a.PAD
                after[base][offset] ^= 1
                with self.assertRaisesRegex(ValueError, error):
                    a._prove(before, after, row)


class CapturedSingles(unittest.TestCase):
    def setUp(self):
        if not any(k in os.environ for k in ("W27_HERE", "W27_REPLAY")):
            self.skipTest("local W27 checkpoint and replay photos not supplied")
        self.assertTrue(os.environ.get("W27_HERE") and os.environ.get("W27_REPLAY"),
                        "qualification requires both W27_HERE and W27_REPLAY")

    def test_check_actual(self):
        report = a.check()
        self.assertEqual(report["case_count"], 24)
        self.assertEqual(report["sides"], ["parent", "child"])
        self.assertLess(len(json.dumps(report).encode("utf-8")), 12 * 1024)
        cases = report["cases"]
        self.assertEqual(len(cases), 24)
        # "empty" is the receipt's case name, not zero resident tokens.
        self.assertEqual(cases["h0:empty"]["resident_before"], 1)
        self.assertEqual(cases["h0:empty"]["resident_after"], 2)
        self.assertEqual(cases["h0:last"]["new_slot"], 0)
        full = [c for c in cases.values() if c["resident_after"] == a.N]
        self.assertEqual(len(full), 6)
        for c in full:
            self.assertEqual(c["new_slot"], c["consumer"])

    def test_index_pin_rejects_in_memory_change(self):
        index_path = Path(os.environ["W27_REPLAY"]) / "index.json"
        read = Path.read_bytes

        def changed(path):
            data = read(path)
            return data + b"\n" if path == index_path else data

        with patch.object(Path, "read_bytes", changed):
            with self.assertRaisesRegex(ValueError, "index SHA-256 mismatch"):
                a.check()


if __name__ == "__main__":
    unittest.main()
