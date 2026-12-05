"""Synthetic fixtures and candidate records only; no captured target events."""

import unittest

from secondary_return_oracle import predict_return, verify_return

GP, HELD = 0x1000, 0x23AB
TABLE, STATS, STATS_PTR = 0x20000, 0x50000, 0x3E901F08
REGULAR, CONSUMER = 0x60000, 0x60010
PROTECTED = ((0x1FFFE, 2), (0x28000, 2), (REGULAR, 8), (CONSUMER, 8))
OPTIONS = dict(resident_slots=(3,), protected=PROTECTED)

# Literal expected order from s2, with synthetic addresses and byte values.
NORMAL = (
    ("load", 0x17E0, 4, 0x20000),
    ("load", 0x17D8, 2, 0x0102),
    ("load", 0x17E4, 4, 0x010203FE),
    ("load", 0x3E901F08, 4, 0x50000),
    ("store", 0x20204, 2, 0x23AB),
    ("store", 0x17E4, 4, 0x010203FF),
    ("load", 0x50018, 4, 0x89ABCDEF),
    ("store", 0x50018, 4, 0x89ABCDF0),
    ("store", 0x17D8, 2, 0x0103),
)


def put(image, at, width, value):
    for i, byte in enumerate(value.to_bytes(width, "little")):
        image[at + i] = byte


def snapshot(cursor=0x0102, total=0x010203FE, stats_ptr=STATS, stat=0x89ABCDEF):
    image = {}
    for base, size in ((0x17D4, 24), (TABLE, 0x8000), (STATS_PTR - 4, 12),
                       (STATS, 0x20), *PROTECTED):
        image.update(dict.fromkeys(range(base, base + size), 0xA5))
    put(image, 0x17D8, 4, cursor)  # Aligned, zero-padded for the widened-load control.
    put(image, 0x17E0, 4, TABLE)
    put(image, 0x17E4, 4, total)
    put(image, STATS_PTR, 4, stats_ptr)
    put(image, STATS + 0x18, 4, stat)
    put(image, REGULAR, 4, total)  # Same-value alternate address for a control.
    put(image, TABLE + 6, 2, 0x1A2B)  # Resident, including if held back.
    put(image, TABLE + 10, 2, HELD)  # Stale bytes in a free slot, not a resident ID.
    return image


def normal_after(before):
    after = before.copy()
    for address, data in ((0x20204, b"\xab\x23"), (0x17E4, b"\xff\x03\x02\x01"),
                          (0x50018, b"\xf0\xcd\xab\x89"), (0x17D8, b"\x03\x01")):
        after.update(enumerate(data, address))
    return after


def verify(before, record, observed_after=None):
    return verify_return(before, GP, HELD, record, observed_after=observed_after, **OPTIONS)


class SecondaryReturnTests(unittest.TestCase):
    def test_exact_effects_and_entire_image(self):
        before = snapshot()
        original = before.copy()
        expected = normal_after(before)
        self.assertEqual(predict_return(before, GP, HELD, **OPTIONS), (NORMAL, expected))
        self.assertEqual(verify(before, NORMAL, expected), expected)
        self.assertEqual(before, original)

    def test_wrap_with_and_without_statistics(self):
        for ptr in (0, STATS):
            with self.subTest(stats_ptr=ptr):
                before = snapshot(0x3FFF, 0xFFFFFFFF, ptr, 0xFFFFFFFF)
                record = (
                    NORMAL[0], ("load", 0x17D8, 2, 0x3FFF),
                    ("load", 0x17E4, 4, 0xFFFFFFFF), ("load", 0x3E901F08, 4, ptr),
                    ("store", 0x27FFE, 2, 0x23AB), ("store", 0x17E4, 4, 0),
                )
                expected = before.copy()
                put(expected, 0x27FFE, 2, 0x23AB)
                put(expected, 0x17E4, 4, 0)
                if ptr:
                    record += (("load", 0x50018, 4, 0xFFFFFFFF), ("store", 0x50018, 4, 0))
                    put(expected, 0x50018, 4, 0)
                record += (("store", 0x17D8, 2, 0),)
                put(expected, 0x17D8, 2, 0)
                self.assertEqual(predict_return(before, GP, HELD, **OPTIONS), (record, expected))
                self.assertEqual(verify(before, record, expected), expected)

    def test_same_final_state_not_enough_for_order_width_or_address(self):
        before = snapshot()
        after = normal_after(before)
        shuffled = (NORMAL[2], NORMAL[1], NORMAL[0]) + NORMAL[3:]
        self.assertCountEqual(shuffled, NORMAL)
        self.assertEqual(shuffled[4:], NORMAL[4:])  # Only independent initial loads moved.
        cursor_early = NORMAL[:6] + NORMAL[8:] + NORMAL[6:8]
        self.assertCountEqual(cursor_early, NORMAL)  # Cursor and stat fields are disjoint.
        widened = NORMAL[:1] + (("load", 0x17D8, 4, 0x0102),) + NORMAL[2:]
        self.assertEqual(int.from_bytes(bytes(before[a] for a in range(0x17D8, 0x17DC)),
                                        "little"), NORMAL[1][3])
        redirected_read = NORMAL[:2] + (("load", REGULAR, 4, 0x010203FE),) + NORMAL[3:]
        self.assertEqual(int.from_bytes(bytes(before[REGULAR + i] for i in range(4)),
                                        "little"), NORMAL[2][3])
        for i, record in ((0, shuffled), (6, cursor_early), (1, widened), (2, redirected_read)):
            with self.subTest(effect=i), self.assertRaisesRegex(ValueError, f"effect {i}:"):
                verify(before, record, after)

    def test_mismatch_has_no_commit_and_snapshot_is_reusable(self):
        state = before = snapshot()
        original = before.copy()
        cases = (
            (8, NORMAL[:-1] + (("store", 0x17D8, 2, 0x0104),)),  # Late wrong value.
            (8, NORMAL[:-1]),
            (9, NORMAL + (NORMAL[-1],)),
            (8, NORMAL[:-1] + (("store", 0x17D8, 2.0, 0x0103),)),
            (6, NORMAL[:6] + (("load", 0x50018, 4, 0x89ABCDEE),) + NORMAL[7:]),
        )
        for i, record in cases:
            with self.subTest(record=record):
                with self.assertRaisesRegex(ValueError, f"effect {i}:"):
                    state = verify(state, record)
                self.assertIs(state, before)
                self.assertEqual(state, original)
        self.assertEqual(verify(state, NORMAL), normal_after(original))

    def test_final_image_rejects_untouched_changes_and_coverage_changes(self):
        before = snapshot()
        expected = normal_after(before)
        for address in (0x1FFFF, 0x28000, 0x20206, 0x17DA, 0x5001C, REGULAR, CONSUMER):
            with self.subTest(address=hex(address)):
                damaged = expected.copy()
                damaged[address] ^= 1
                with self.assertRaisesRegex(ValueError, "final snapshot"):
                    verify(before, NORMAL, damaged)
        missing, added = expected.copy(), expected.copy()
        del missing[0x28000]
        added[0x70000] = 0
        for damaged in (missing, added):
            with self.assertRaisesRegex(ValueError, "final snapshot"):
                verify(before, NORMAL, damaged)

    def test_fixture_preconditions(self):
        before = snapshot()
        with self.assertRaisesRegex(ValueError, "CPU-held ID"):
            predict_return(before, GP, 0x4000, **OPTIONS)
        with self.assertRaisesRegex(ValueError, "secondary cursor"):
            predict_return(snapshot(cursor=0x4000), GP, HELD, **OPTIONS)
        for index in (0x0102, 5):  # Full at cursor, or duplicate ID in a resident slot.
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "resident"):
                predict_return(before, GP, HELD, resident_slots=(3, index), protected=PROTECTED)
        for address in (0x1FFFF, TABLE, 0x28000):
            hole = before.copy()
            del hole[address]
            with self.subTest(missing=hex(address)), self.assertRaisesRegex(ValueError, "unmapped"):
                predict_return(hole, GP, HELD, **OPTIONS)
        with self.assertRaisesRegex(ValueError, "protected span"):
            predict_return(snapshot(stats_ptr=REGULAR - 0x18), GP, HELD, **OPTIONS)
        with self.assertRaisesRegex(ValueError, "aliased"):
            predict_return(snapshot(stats_ptr=0x17E4 - 0x18), GP, HELD, **OPTIONS)


if __name__ == "__main__":
    unittest.main()
