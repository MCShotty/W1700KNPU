import unittest
from dataclasses import replace
from struct import pack

from w25_state import Fixture, Layout, Ownership, Run, StateError, check


CONTROL, TABLE, CONTEXT = 0x1000, 0x2002, 0x40000
COUNTER = CONTEXT + 0x4C
L = Layout(CONTROL, CONTROL + 4, CONTROL + 8, CONTROL + 12, CONTROL + 16, CONTROL + 20)
RAW, TICKET = 0xA5C31234, 0x1234


def _capture(limit, producer, entries, total, context, stat):
    return {
        CONTROL: pack("<IIHHHHII", limit, TABLE, producer, 0xA55A, 1, 0xC31B, total, context),
        TABLE - 2: pack("<H", 0xBEEF) + entries + pack("<H", 0xCAFE),
        COUNTER: pack("<I", stat),
    }


def _fixture(old):
    return Fixture(L, RAW, Ownership(TICKET, old, "cpu", "Synthetic ledger: held ID and reserved slot"))


def _case(*, old=2, new=3, stats=True, stale_id=False):
    # Specify end snapshots and store logs separately, without using the checker.
    entries = [0x11, 0x22, 0x33, 0x44, 0x55]
    if stale_id:
        entries[old] = TICKET  # stale bytes in the reserved slot, not a queued ID
    context = CONTEXT if stats else 0
    before = _capture(5, old, pack("<5H", *entries), 0xFFFFFFFF, context, 0xFFFF)
    entries[old] = TICKET
    after = _capture(5, new, pack("<5H", *entries), 0, context, 0x10000 if stats else 0xFFFF)
    writes = (("w", TABLE + 2 * old, 2, TICKET), ("w", L.total, 4, 0), ("w", L.producer, 2, new))
    if stats:
        writes += (("w", COUNTER, 4, 0x10000),)
    return _fixture(old), Run(before, after, writes)


def _patch(image, address, replacement):
    for base, data in image.items():
        at = address - base
        end = at + len(replacement)
        if 0 <= at and end <= len(data):
            return {**image, base: data[:at] + replacement + data[end:]}
    raise AssertionError("bad test patch address")


class ReturnStateTests(unittest.TestCase):
    def test_nonwrap_with_decorated_id_total_wrap_and_stats_carry(self):
        fixture, parent = _case()
        candidate = Run(dict(parent.before), dict(parent.after), [list(e) for e in parent.writes])
        self.assertIsNone(check(fixture, parent, candidate))

    def test_wrap_at_limit_without_stats(self):
        fixture, run = _case(old=4, new=0, stats=False)
        check(fixture, run, run)  # includes an unchanged optional watch for the disabled counter
        minimal = replace(run, before={k: v for k, v in run.before.items() if k != COUNTER},
                          after={k: v for k, v in run.after.items() if k != COUNTER})
        check(fixture, minimal, minimal)
        extra = replace(run, writes=(*run.writes, ("w", COUNTER, 4, 0x10000)))
        with self.assertRaisesRegex(StateError, r"candidate\.writes: expected 3"):
            check(fixture, run, extra)

    def test_16_bit_rollover_and_stats_word_wrap(self):
        entries = b"\x87\x65" * 65536
        before = _capture(65536, 65535, entries, 0xFFFFFFFF, CONTEXT, 0xFFFFFFFF)
        after = _capture(65536, 0, entries[:-2] + pack("<H", TICKET), 0, CONTEXT, 0)
        run = Run(before, after, (
            ("w", TABLE + 0x1FFFE, 2, TICKET), ("w", L.total, 4, 0),
            ("w", L.producer, 2, 0), ("w", COUNTER, 4, 0),
        ))
        self.assertIsNone(check(_fixture(65535), run, run))

    def test_two_matching_wrong_slot_traces_with_consistent_end_memory(self):
        fixture, run = _case(old=4, new=0, stats=False)
        wrong_end = _patch(run.after, TABLE + 8, pack("<H", 0x55))
        wrong_end = _patch(wrong_end, TABLE, pack("<H", TICKET))
        wrong = Run(run.before, wrong_end, (("w", TABLE, 2, TICKET), *run.writes[1:]))
        with self.assertRaisesRegex(StateError, r"parent\.writes\[0\]"):
            check(fixture, wrong, wrong)

    def test_same_value_slot_store_cannot_be_omitted(self):
        fixture, run = _case(stale_id=True)
        check(fixture, run, run)
        missing = replace(run, writes=run.writes[1:])  # the correct end bytes do not change
        with self.assertRaisesRegex(StateError, r"candidate\.writes: expected 4"):
            check(fixture, run, missing)

    def test_one_changed_byte_still_requires_a_halfword_store(self):
        fixture, run = _case()
        slot = TABLE + 4
        # Low byte already matches. These two logs produce identical end memory.
        run = replace(run, before=_patch(run.before, slot, b"\x34\xab"))
        check(fixture, run, run)
        byte_log = (("w", slot + 1, 1, 0x12), *run.writes[1:])
        both_wrong = replace(run, writes=byte_log)
        with self.assertRaisesRegex(StateError, r"parent\.writes\[0\]"):
            check(fixture, both_wrong, both_wrong)

    def test_writes_must_have_exact_width_value_and_order(self):
        fixture, run = _case()
        slot, total, producer, stat = run.writes
        for log in (
            (("w", TABLE + 4, 2, RAW), total, producer, stat),
            (slot, ("w", L.total, 2, 0), producer, stat),
            (slot, total, ("w", L.producer, 4, 0xA55A0003), stat),  # same resulting bytes
            (slot, producer, total, stat),  # also produces the correct end bytes
            (slot, total, producer, stat, ("w", L.consumer, 2, 1)),  # extra no-op store
        ):
            with self.subTest(log=log), self.assertRaisesRegex(StateError, r"parent\.writes"):
                bad = replace(run, writes=log)
                check(fixture, bad, bad)

    def test_good_store_logs_cannot_excuse_forged_end_bytes(self):
        fixture, run = _case(stats=False)
        for address in (
            TABLE - 2, TABLE + 2, TABLE + 4, TABLE + 6, TABLE + 10,
            L.producer + 2, L.consumer, L.limit, L.table_ptr, L.total, L.stats_ptr, COUNTER,
        ):
            with self.subTest(address=address), self.assertRaisesRegex(StateError, r"candidate\.after: byte"):
                check(fixture, run, replace(run, after=_patch(run.after, address, b"\xEE")))
        both_forged = replace(run, after=run.before)
        with self.assertRaisesRegex(StateError, r"parent\.after: byte"):
            check(fixture, both_forged, both_forged)

    def test_stats_enabled_needs_counter_capture_and_store(self):
        fixture, run = _case()
        partial = replace(run, before={k: v for k, v in run.before.items() if k != COUNTER})
        with self.assertRaisesRegex(StateError, r"before\.stats_counter"):
            check(fixture, partial, partial)
        with self.assertRaisesRegex(StateError, r"parent\.writes: expected 4"):
            check(fixture, replace(run, writes=run.writes[:-1]), run)
        forged = replace(run, after=_patch(run.after, COUNTER + 2, b"\x00"))
        with self.assertRaisesRegex(StateError, r"candidate\.after: byte"):
            check(fixture, run, forged)

    def test_matching_starts_and_complete_fixed_coverage(self):
        fixture, run = _case()
        different = replace(run, before=_patch(run.before, L.consumer, b"\x02"))
        with self.assertRaisesRegex(StateError, r"candidate\.before: byte"):
            check(fixture, run, different)
        shortened = {**run.before, TABLE - 2: run.before[TABLE - 2][:-2]}
        with self.assertRaisesRegex(StateError, r"before\.guarded_table"):
            incomplete = replace(run, before=shortened)
            check(fixture, incomplete, incomplete)
        end = {**run.after, TABLE - 2: run.after[TABLE - 2][:-2]}
        with self.assertRaisesRegex(StateError, r"candidate\.after: snapshot span length"):
            check(fixture, run, replace(run, after=end))

    def test_ownership_is_positive_and_bound_to_id_and_slot(self):
        fixture, run = _case()
        for proof in (
            None,
            replace(fixture.ownership, owner="unknown"),
            replace(fixture.ownership, evidence=" "),
            replace(fixture.ownership, ticket=TICKET + 1),
            replace(fixture.ownership, reserved_slot=3),
        ):
            with self.subTest(proof=proof), self.assertRaisesRegex(StateError, "ownership"):
                check(replace(fixture, ownership=proof), run, run)

    def test_rejects_out_of_range_producer_and_aliased_fields(self):
        fixture, run = _case()
        bad = replace(run, before=_patch(run.before, L.producer, pack("<H", 5)))
        with self.assertRaisesRegex(StateError, "in-range old producer"):
            check(fixture, bad, bad)
        aliased = replace(fixture, layout=replace(L, consumer=L.producer + 2))
        with self.assertRaisesRegex(StateError, r"layout: overlapping spans"):
            check(aliased, run, run)


if __name__ == "__main__":
    unittest.main()
