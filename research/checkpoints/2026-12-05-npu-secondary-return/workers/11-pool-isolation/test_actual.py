import json
import os
import struct
import unittest

import actual as a


class SnapshotIsolationTests(unittest.TestCase):
    """Synthetic byte and event controls; none of these are hosted observations."""

    def setUp(self):
        self.sb, self.rb = a.PLACEMENTS[1]
        slot, held, rslot = a.N - 1, 0x142, 42
        self.row = dict(small=self.sb + a.PAD, regular=self.rb + a.PAD,
                        slot=slot, occupied=2, held=held, regular_slot=rslot)
        self.offset = a.PAD + 2 * slot
        before = {
            a.RAM: bytearray(b"\x9b" * 0x5000), a.SEM: bytearray(0x1000),
            self.sb: bytearray(b"\x21\x9d\x38\xc2" * (a.SMALL_MAP // 4)),
            self.rb: bytearray(b"\x85\xa7\x17\xfe" * (a.REG_MAP // 4)),
        }
        ram = before[a.RAM]
        struct.pack_into("<H", ram, a.CURSOR - a.RAM, slot)
        struct.pack_into("<H", ram, a.CONSUMER - a.RAM, slot - 2)
        struct.pack_into("<H", ram, a.REG_CURSOR - a.RAM, rslot)
        struct.pack_into("<I", ram, a.TABLE - a.RAM, self.row["small"])
        struct.pack_into("<I", ram, a.STATS_PTR - a.RAM, a.STATS)
        struct.pack_into("<I", ram, a.TOTAL - a.RAM, 0xFFFFFFFF)
        struct.pack_into("<I", ram, a.SEC_STAT - a.RAM, 0xFFFFFFFF)
        struct.pack_into("<HH", before[self.sb], self.offset - 4, held + 1, held + 2)
        self.before = {k: bytes(v) for k, v in before.items()}
        self.expected = a._expect(self.before, self.row, True, True)

        # An independent positive postimage: last slot wraps, as do both counters.
        struct.pack_into("<H", before[self.sb], self.offset, held)
        struct.pack_into("<H", ram, a.CURSOR - a.RAM, 0)
        struct.pack_into("<I", ram, a.TOTAL - a.RAM, 0)
        struct.pack_into("<I", ram, a.SEC_STAT - a.RAM, 0)
        self.after = {k: bytes(v) for k, v in before.items()}
        self.target = self.sb + self.offset

    def detail(self, side):
        pc = 0x84004D40 if side == "parent" else 0x84059824
        return [[pc, "w", self.target, 2, self.row["held"]],
                [pc + 2, "w", a.TOTAL, 4, 0], [pc + 6, "w", a.SEC_STAT, 4, 0],
                [0x84004D6E, "w", a.CURSOR, 2, 0]]

    def test_wrapping_update_accepts_actual_preimage_canary_bytes(self):
        for side in ("parent", "child"):
            with self.subTest(side=side):
                a._check_image(side, self.before, self.after, self.expected, self.detail(side))
        self.assertEqual(self.expected.final_secondary, [0, 0, self.row["held"], 0])

    def test_rejects_corruption_of_whole_mapping_and_adjacent_values(self):
        corruptions = (
            (self.sb, 0, "leading guard"),
            (self.sb, self.offset + 2, "trailing guard"),  # immediately after the last slot
            (self.sb, a.SMALL_MAP - 1, "trailing guard"),  # far padding, not a sampled guard word
            (self.sb, self.offset - 1, "secondary payload"),
            (self.sb, self.offset, "secondary payload"),
            (self.rb, a.PAD + 2 * self.row["regular_slot"], "regular mapping"),
            (self.rb, a.REG_MAP - 1, "regular mapping"),
            (a.RAM, a.CURSOR - a.RAM + 2, "RAM differs"),
            (a.RAM, a.SEC_STAT - a.RAM + 4, "RAM differs"),
            (a.RAM, a.REG_STAT - a.RAM, "RAM differs"),
        )
        for side in ("parent", "child"):
            for base, offset, error in corruptions:
                with self.subTest(side=side, base=hex(base), offset=hex(offset)):
                    after = dict(self.after)
                    data = bytearray(after[base])
                    data[offset] ^= 1
                    after[base] = bytes(data)
                    with self.assertRaisesRegex(a.CheckError, error):
                        a._check_image(side, self.before, after, self.expected, self.detail(side))

    def test_rejects_wider_store_even_if_postimage_is_identical(self):
        detail = self.detail("child")
        detail[0][3] = 4
        detail[0][4] = int.from_bytes(self.after[self.sb][self.offset:self.offset + 4], "little")
        with self.assertRaisesRegex(a.CheckError, "unexpected non-semaphore write"):
            a._check_image("child", self.before, self.after, self.expected, detail)

    def test_rejects_aliased_or_truncated_mapping_even_before_return(self):
        with self.assertRaisesRegex(a.CheckError, "wrong table placements"):
            a._expect(self.before, dict(self.row, regular=self.row["small"]), True, True)
        before = dict(self.before)
        before[self.rb] = before[self.rb][:-1]
        with self.assertRaisesRegex(a.CheckError, "missing payload or guard/padding"):
            a._expect(before, self.row, True, True)


@unittest.skipUnless(os.environ.get("W27_HERE") and os.environ.get("W27_REPLAY"),
                     "qualification replay not supplied")
class HostedActualTests(unittest.TestCase):
    def test_check_all_hosted_single_returns(self):
        report = a.check()
        self.assertEqual(report["cases"], 24)
        self.assertEqual({side: info["cases"] for side, info in report["images"].items()},
                         {"parent": 24, "child": 24})
        self.assertEqual({(p["small"], p["regular"], p["cases"]) for p in report["placements"]},
                         {("0x46240100", "0x46280100", 12), ("0x46280100", "0x46240100", 12)})
        self.assertEqual(report["table_bytes"], {"secondary": 32768, "regular": 57344,
                         "leading_guard": 256, "trailing_guard_and_padding": 3840})
        self.assertIs(report["physical"], False)
        self.assertEqual(report["device_owned_ids"], 0)
        self.assertLess(len(json.dumps(report).encode("utf-8")), 12 * 1024)


if __name__ == "__main__":
    unittest.main()
