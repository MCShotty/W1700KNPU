"""Synthetic observation fixtures only; negative controls edit records, not firmware."""

import json
import unittest
from dataclasses import replace

from access import (
    AccessError, Branch, CLayout, Diagnostic, FlagAccess, Observation,
    PayloadRead, ScalarEntry, Span, Transfer, check,
)


ZERO_DIGEST = "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"


def flag(order, pc, kind="load"):
    return FlagAccess(order, pc, kind, 0x3E902A78, 1, 0)


# C link positions, logger return PC and event orders are fixture examples,
# not assertions about a build or an execution that was captured.
LINK = CLayout(Span(0x8405CC00, 16), Span(0x8405CC20, 16),
               0x8405C800, 0x8405C820, 0x8405C840, 0x8405C860)
NATIVE = (
    Transfer(10, 0x84044AAE, 0x8400FF0C),
    PayloadRead(11, 0x8405C088, 8, 1, ZERO_DIGEST),
    ScalarEntry(20, 0x8400DACE, 0, 0x8400FF18),
    flag(23, 0x8400DAD4, "store"),
    flag(26, 0x8400DAE0),
    Branch(29, 0x8400DAF4, "c.beqz", 0, 0, 0x8400DAFE),
    Transfer(35, 0x8400DB06, 0x840048F4),
    Diagnostic(43, 35, "isForceToCpu=false\n"),
    Transfer(50, 0x84004920, 0x8400DB0A),
    flag(51, 0x8400DB0A),
    flag(52, 0x8400DB0E),
    Branch(54, 0x8400DB14, "bltu", 1, 0, 0x8400DB18),
    Transfer(58, 0x8400DB1E, 0x8400FF18),
    Transfer(61, 0x8400FF1E, 0x84044AB0),
)
ROUTED = (
    Transfer(1, 0x84044AAE, 0x8400FF0C),
    PayloadRead(3, 0x8405C088, 8, 1, ZERO_DIGEST),
    ScalarEntry(8, 0x8400DACE, 0, 0x8400FF18),
    Transfer(11, 0x8400DAD4, 0x8405C800),
    flag(14, 0x8405CC04, "store"),
    Transfer(16, 0x8405C812, 0x8400DAD8),
    Transfer(20, 0x8400DAE0, 0x8405C820),
    flag(23, 0x8405CC24),
    Transfer(26, 0x8405C832, 0x8400DAE4),
    Branch(30, 0x8400DAF4, "c.beqz", 0, 0, 0x8400DAFE),
    Transfer(37, 0x8400DB06, 0x840048F4),
    Diagnostic(47, 37, "isForceToCpu=false\n"),
    Transfer(54, 0x84004920, 0x8400DB0A),
    Transfer(55, 0x8400DB0A, 0x8405C840),
    flag(59, 0x8405CC24),
    Transfer(62, 0x8405C852, 0x8400DB0E),
    Transfer(63, 0x8400DB0E, 0x8405C860),
    flag(67, 0x8405CC24),
    Transfer(70, 0x8405C872, 0x8400DB12),
    Branch(73, 0x8400DB14, "bltu", 1, 0, 0x8400DB18),
    Transfer(78, 0x8400DB1E, 0x8400FF18),
    Transfer(82, 0x8400FF1E, 0x84044AB0),
)


def edited(rows, index, **fields):
    return rows[:index] + (replace(rows[index], **fields),) + rows[index + 1:]


class AccessTests(unittest.TestCase):
    def test_nominal_event_positions(self):
        result = check(list(NATIVE), ROUTED, LINK)
        self.assertEqual(result["w29"], {"store_order": 23, "read_orders": [26, 51, 52], "log_order": 43})
        self.assertEqual(result["w30"], {"store_order": 14, "read_orders": [23, 59, 67], "log_order": 47})
        self.assertEqual(json.loads(json.dumps(result)), result)

    def test_each_native_memory_pc_is_pinned(self):
        for index in (3, 4, 9, 10):
            with self.subTest(index=index), self.assertRaisesRegex(AccessError, "unexpected pc"):
                check(edited(NATIVE, index, pc=NATIVE[index].pc + 2), ROUTED, LINK)

    def test_each_c_memory_pc_is_in_the_correct_helper(self):
        for index, pc in ((4, 0x8405CC24), (7, 0x8400DAE0),
                          (14, 0x8405C840), (17, 0x8405CC2E)):
            with self.subTest(index=index), self.assertRaisesRegex(AccessError, "linked C helper"):
                check(NATIVE, edited(ROUTED, index, pc=pc), LINK)
        with self.assertRaisesRegex(AccessError, "same C byte-load"):
            check(NATIVE, edited(ROUTED, 14, pc=0x8405CC28), LINK)

    def test_each_c_occurrence_has_its_route_and_continuation(self):
        for index in (3, 5, 6, 8, 13, 15, 16, 18):
            with self.subTest(index=index), self.assertRaisesRegex(AccessError, "unexpected next_pc"):
                check(NATIVE, edited(ROUTED, index, next_pc=ROUTED[index].next_pc + 2), LINK)
        with self.assertRaisesRegex(AccessError, "continuation did not come from injected code"):
            check(NATIVE, edited(ROUTED, 15, pc=0x8400DB0A), LINK)

    def test_late_reads_are_distinct_ordered_program_events(self):
        # Same zero throughout; missing, swapped, repeated or extra accesses
        # must not be excused by that fact.
        swapped = (NATIVE[:9] + (replace(NATIVE[10], order=51), replace(NATIVE[9], order=52))
                   + NATIVE[11:])
        for case, bad in (("missing second", NATIVE[:9] + NATIVE[10:]), ("swapped", swapped)):
            with self.subTest(case=case), self.assertRaises(AccessError):
                check(bad, ROUTED, LINK)
        for case, bad in (
            ("collapsed route", ROUTED[:13] + ROUTED[16:]),
            ("replayed occurrence", edited(ROUTED, 17, order=ROUTED[14].order)),
            ("extra read", ROUTED[:15] + (flag(60, 0x8405CC24),) + ROUTED[15:]),
            ("no program access", ROUTED[:14] + (Observation(59),) + ROUTED[15:]),
            ("trailing event", ROUTED + (flag(90, 0x8405CC24),)),
        ):
            with self.subTest(case=case), self.assertRaises(AccessError):
                check(NATIVE, bad, LINK)

    def test_memory_records_require_the_one_nominal_byte(self):
        for changes in ({"address": 0x3E902A79}, {"width": 2}, {"width": True}, {"value": 1}):
            with self.subTest(changes=changes), self.assertRaises(AccessError):
                check(edited(NATIVE, 3, **changes), ROUTED, LINK)
            with self.subTest(c_changes=changes), self.assertRaises(AccessError):
                check(NATIVE, edited(ROUTED, 14, **changes), LINK)
        with self.assertRaises(AccessError):
            check(NATIVE, edited(ROUTED, 14, kind="store"), LINK)

    def test_log_requires_call_output_and_return_between_reads(self):
        before_log = NATIVE[:6] + (replace(NATIVE[9], order=31),) + NATIVE[6:9] + NATIVE[10:]
        with self.assertRaises(AccessError):
            check(before_log, ROUTED, LINK)
        for case, bad in (
            ("call without output", ROUTED[:11] + ROUTED[12:]),
            ("another invocation's output", edited(ROUTED, 11, call_order=35)),
            ("different output", edited(ROUTED, 11, text="isForceToCpu=false")),
            ("incorrect resume", edited(ROUTED, 12, next_pc=0x8400DB0E)),
            ("extra output", ROUTED[:12] + (replace(ROUTED[11], order=48),) + ROUTED[12:]),
        ):
            with self.subTest(case=case), self.assertRaises(AccessError):
                check(NATIVE, bad, LINK)

    def test_agreeing_but_wrong_untouched_behavior_fails(self):
        for native_index, c_index, changes in (
            (1, 1, {"pc": 0x8400FF0C}),  # earlier ancestor, not W29 child
            (1, 1, {"offset": 9}),
            (1, 1, {"digest": "0" * 64}),
            (5, 9, {"next_pc": 0x8400DAF6}),  # wrong string-selection path
            (11, 19, {"next_pc": 0x8400DB20}),  # range-error path
            (11, 19, {"lhs": 0}),
            (12, 20, {"next_pc": 0x84044AB0}),  # skips the nested return
        ):
            with self.subTest(changes=changes), self.assertRaises(AccessError):
                check(edited(NATIVE, native_index, **changes), edited(ROUTED, c_index, **changes), LINK)

    def test_layout_rejects_aliasing_and_non_c_regions(self):
        for link in (
            replace(LINK, third_route=LINK.second_route),
            replace(LINK, flag_store=LINK.flag_read),
            replace(LINK, flag_read=Span(0x8400DAE0, 4)),
            replace(LINK, store_route=0x8405CC04),
        ):
            with self.subTest(link=link), self.assertRaises(AccessError):
                check(NATIVE, ROUTED, link)


if __name__ == "__main__":
    unittest.main()
