"""Unit tests with invented observation records; no guest or device is run."""

import unittest
from dataclasses import replace

from w25_prefix import Action, Fixture, PrefixError, Sample, verify_prefix

BASE = Fixture(hart=1, return_pc=0x84001002, a0=0xABCD0013, gp=0x10000000,
               table=0x20000000, limit=128, cursor=37, slot=0x55, total=10)
PRESENT = replace(BASE, stats_ctx=0x20010000, stats=0)
SLOT_ADDR = 0x2000004A
TOTAL_ADDR = 0x3E901BB0
CURSOR_ADDR = 0x100007EC
STATS_ADDR = 0x2001004C
ENTER = Action("caller_entry", (0x84004B96, 0x84001002, 1))
REQUEST = Action("acquire_request", (0x3E901BC4,))
NORMAL = Action("status_retired", (1, True))
STOP = Action("status_pending")
TABLE = Action("table_store", (SLOT_ADDR, 2, 0x13))
COUNT = Action("counter", (TOTAL_ADDR, 4, 11))
CURSOR = Action("cursor_store", (CURSOR_ADDR, 2, 38))
STATS = Action("stats", (STATS_ADDR, 4, 1))
RELEASE = Action("tail_release_store", (0x3E901BC4,))
RETURN = Action("caller_return", (0x84001002,))
HEAD = (ENTER, REQUEST, NORMAL)
BODY = (TABLE, COUNT, CURSOR)
TAIL = (RELEASE, RETURN)
WITHOUT_STATS = HEAD + BODY + TAIL
WITH_STATS = HEAD + BODY + (STATS,) + TAIL


def interleave(actions, samples):
    for cut in range(len(actions) + 1):
        yield from samples.get(cut, ())
        if cut < len(actions):
            yield actions[cut]


class PrefixTests(unittest.TestCase):
    def test_every_normal_cut_with_and_without_stats(self):
        for fixture, actions in ((BASE, WITHOUT_STATS), (PRESENT, WITH_STATS)):
            for cut in range(len(actions) + 1):
                with self.subTest(stats=fixture.stats_ctx != 0, cut=cut):
                    p = verify_prefix(fixture, actions[:cut])
                    self.assertEqual(p.actions, actions[:cut])
                    self.assertEqual(p.writes, actions[3:min(cut, len(actions) - 1)])
                    self.assertFalse(p.stopped_at_status)
                    self.assertEqual(p.returned, cut == len(actions))
                    self.assertEqual(p.next_label, actions[cut].label if cut < len(actions) else None)

    def test_pending_is_a_valueless_stop_not_a_truncated_open_prefix(self):
        open_records = (ENTER, Sample(TOTAL_ADDR, 4, 10), REQUEST, Sample(STATS_ADDR, 4, 0))
        frozen = open_records + (STOP, Sample(SLOT_ADDR, 2, 0x55), Sample(CURSOR_ADDR, 2, 37))
        p = verify_prefix(PRESENT, open_records)
        self.assertEqual(p.next_label, "status_retired")
        self.assertFalse(p.stopped_at_status)

        p = verify_prefix(PRESENT, frozen)
        self.assertTrue(p.stopped_at_status)
        self.assertFalse(p.returned)
        self.assertIsNone(p.next_label)
        self.assertEqual(p.actions, (ENTER, REQUEST, STOP))
        self.assertEqual(p.writes, ())
        for extra in (NORMAL, TABLE, RELEASE, RETURN, STOP, Sample(TOTAL_ADDR, 4, 11)):
            with self.subTest(extra=extra), self.assertRaises(PrefixError):
                verify_prefix(PRESENT, frozen + (extra,))
        for bad in ((ENTER, STOP), HEAD + (STOP,), HEAD[:2] + (Action("status_pending", (0,)),)):
            with self.subTest(bad=bad), self.assertRaises(PrefixError):
                verify_prefix(PRESENT, bad)

    def test_interleaved_readers_see_each_write_at_its_own_cut(self):
        f = replace(PRESENT, cursor=127, total=0xFFFFFFFF, stats=0xFFFFFFFF)
        last_slot = 0x200000FE
        actions = HEAD + (
            Action("table_store", (last_slot, 2, 0x13)),
            Action("counter", (TOTAL_ADDR, 4, 0)),
            Action("cursor_store", (CURSOR_ADDR, 2, 0)),
            Action("stats", (STATS_ADDR, 4, 0)),
        ) + TAIL
        # Slot/total and cursor/stats are sampled at different cuts. In
        # particular, observing the new cursor doesn't imply a new stat yet.
        samples = {
            0: (Sample(CURSOR_ADDR, 2, 127),),
            2: (Sample(last_slot, 2, 0x55), Sample(STATS_ADDR, 4, 0xFFFFFFFF)),
            3: (Sample(TOTAL_ADDR, 4, 0xFFFFFFFF),),
            4: (Sample(last_slot, 2, 0x13), Sample(TOTAL_ADDR, 4, 0xFFFFFFFF),
                Sample(CURSOR_ADDR, 2, 127)),
            5: (Sample(TOTAL_ADDR, 4, 0), Sample(CURSOR_ADDR, 2, 127)),
            6: (Sample(CURSOR_ADDR, 2, 0), Sample(STATS_ADDR, 4, 0xFFFFFFFF)),
            7: (Sample(STATS_ADDR, 4, 0),),
            8: (Sample(STATS_ADDR, 4, 0), Sample(last_slot, 2, 0x13)),
            9: (Sample(TOTAL_ADDR, 4, 0),),
        }
        p = verify_prefix(f, interleave(actions, samples))
        self.assertEqual(p.actions, actions)
        self.assertEqual(p.writes, actions[3:8])
        self.assertTrue(p.returned)
        for cut, sample in ((3, Sample(last_slot, 2, 0x13)),
                            (4, Sample(TOTAL_ADDR, 4, 0)),
                            (5, Sample(CURSOR_ADDR, 2, 0)),
                            (6, Sample(STATS_ADDR, 4, 0)),
                            (7, Sample(STATS_ADDR, 4, 0xFFFFFFFF))):
            bad = dict(samples)
            bad[cut] += (sample,)
            with self.subTest(cut=cut, sample=sample), self.assertRaises(PrefixError):
                verify_prefix(f, interleave(actions, bad))

    def test_same_value_table_write_is_distinct_from_an_unchanged_read(self):
        f = replace(BASE, slot=0x13)  # stale contents of the selected free slot
        same = Sample(SLOT_ADDR, 2, 0x13)
        before = (same, ENTER, REQUEST, Sample(TOTAL_ADDR, 4, 10), NORMAL, same)
        after = before + (TABLE, same)
        p0 = verify_prefix(f, before)
        p1 = verify_prefix(f, after)
        self.assertEqual(p0.writes, ())
        self.assertEqual(p1.writes, (TABLE,))
        self.assertEqual(p0.next_label, "table_store")
        self.assertEqual(p1.next_label, "counter")

        rest = (COUNT, Sample(TOTAL_ADDR, 4, 11), Sample(CURSOR_ADDR, 2, 37),
                CURSOR, Sample(CURSOR_ADDR, 2, 38), same, RELEASE, same)
        released = verify_prefix(f, after + rest)
        self.assertEqual(released.writes, BODY + (RELEASE,))
        self.assertFalse(released.returned)
        self.assertEqual(released.next_label, "caller_return")
        self.assertEqual(verify_prefix(f, after + rest + (RETURN, same)).actions, WITHOUT_STATS)
        with self.assertRaises(PrefixError):
            verify_prefix(f, before + rest + (RETURN, same))  # matching final slot isn't store evidence

    def test_rejects_deletions_swaps_and_duplicates_even_with_plausible_values(self):
        for i in range(len(WITH_STATS) - 1):  # truncating the last action is a valid prefix
            left, right = WITH_STATS[:i], WITH_STATS[i + 2:]
            bad_orders = (
                left + WITH_STATS[i + 1:],
                left + (WITH_STATS[i + 1], WITH_STATS[i]) + right,
                WITH_STATS[:i + 1] + WITH_STATS[i:],
            )
            for kind, bad in enumerate(bad_orders):
                with self.subTest(index=i, mutation=kind), self.assertRaises(PrefixError):
                    verify_prefix(PRESENT, bad)
        with self.assertRaises(PrefixError):
            verify_prefix(PRESENT, WITH_STATS + (RETURN,))
        with self.assertRaises(PrefixError):
            verify_prefix(BASE, WITH_STATS)  # impossible stats action with a null context

    def test_rejects_wrong_payload_or_boundary_labels(self):
        for i, bad in (
            (0, Action("caller_entry", (0x840064B4, 0x84001002, 1))),
            (1, Action("acquire_request", (0x3E901BC0,))),
            (2, Action("status_retired", (0, True))),
            (2, Action("status_retired", (1, False))),
            (2, Action("status_retired", (1, 1))),
            (3, Action("table_store", (SLOT_ADDR, 4, 0x13))),
            (3, Action("table_store", (SLOT_ADDR + 2, 2, 0x13))),
            (3, Action("table_store", (SLOT_ADDR, 2, 0xABCD0013))),
            (4, Action("counter", (TOTAL_ADDR, 4, 10))),
            (5, Action("cursor_store", (CURSOR_ADDR, 2, 37))),
            (6, Action("stats", (STATS_ADDR, 4, 0))),
            (7, Action("tail_release_entry", (0x8400651C,))),
            (8, Action("caller_return", (0x84004C04,))),
        ):
            with self.subTest(bad=bad), self.assertRaises(PrefixError):
                verify_prefix(PRESENT, WITH_STATS[:i] + (bad,))

    def test_rejects_untracked_samples_and_inconsistent_fixtures(self):
        for sample in (Sample(STATS_ADDR, 4, 0), Sample(SLOT_ADDR, 4, 0x55)):
            with self.subTest(sample=sample), self.assertRaises(PrefixError):
                verify_prefix(BASE, (sample,))
        for fixture in (replace(BASE, stats=0), replace(PRESENT, stats=None),
                        replace(PRESENT, stats_ctx=TOTAL_ADDR - 0x4C)):
            with self.subTest(fixture=fixture), self.assertRaises(PrefixError):
                verify_prefix(fixture, ())


if __name__ == "__main__":
    unittest.main()
