import unittest

from critical import GUARD_HI, GUARD_LO, reference

# Synthetic layout only; no images, device backend, or observed events.
GP = 0x10000
TABLE = 0x20000
STATS = 0x30000
GUARDED = (TABLE - 2, GUARD_LO + bytes(0x8000) + GUARD_HI)


def fields(cursor, total=7, stat=None):
    words = {
        GP + 0x7e0: (TABLE, 4),
        GP + 0x7d8: (cursor, 2),
        GP + 0x7e4: (total, 4),
        0x3e901f08: (0 if stat is None else STATS, 4),
    }
    if stat is not None:
        words[STATS + 0x18] = (stat, 4)
    return {addr: word.to_bytes(width, "little")
            for addr, (word, width) in words.items()}


class ReferenceTests(unittest.TestCase):
    def test_first_slot_with_high_raw_bits_and_no_stats(self):
        nxt, spec = reference(GP, fields(0), GUARDED, 0x89ab1234,
                              resident={0x3fff: 0})
        self.assertEqual(nxt, 1)
        self.assertEqual(spec, (
            ("R", GP + 0x7e0, 4, TABLE),
            ("R", GP + 0x7d8, 2, 0),
            ("R", GP + 0x7e4, 4, 7),
            ("R", 0x3e901f08, 4, 0),
            ("W", TABLE, 2, 0x1234),
            ("W", GP + 0x7e4, 4, 8),
        ))
        self.assertEqual(spec[4][1], GUARDED[0] + len(GUARD_LO))

    def test_last_slot_with_independent_rollover_and_wrap_left_pending(self):
        for total, stat, new_total, new_stat in (
            (0xffffffff, 0, 0, 1),
            (0x7fffffff, 0xffffffff, 0x80000000, 0),
        ):
            with self.subTest(total=total, stat=stat):
                nxt, spec = reference(GP, fields(0x3fff, total, stat), GUARDED,
                                      0xbeef3fff, resident={0x3ffe: 0})
                self.assertEqual(nxt, 0x4000)
                self.assertEqual(spec, (
                    ("R", GP + 0x7e0, 4, TABLE),
                    ("R", GP + 0x7d8, 2, 0x3fff),
                    ("R", GP + 0x7e4, 4, total),
                    ("R", 0x3e901f08, 4, STATS),
                    ("W", TABLE + 0x7ffe, 2, 0x3fff),
                    ("W", GP + 0x7e4, 4, new_total),
                    ("R", STATS + 0x18, 4, stat),
                    ("W", STATS + 0x18, 4, new_stat),
                ))
                _, addr, width, _ = spec[4]
                base, image = GUARDED
                self.assertEqual(addr + width, base + len(image) - len(GUARD_HI))
