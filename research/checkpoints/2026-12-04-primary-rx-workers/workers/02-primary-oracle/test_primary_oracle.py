"""Synthetic selected-TX7 leaf vectors; run python3 -m unittest -v test_primary_oracle."""

import struct
import unittest
from dataclasses import replace

from primary_oracle import Scenario, Trace, TraceMismatch, predict, validate

# Golden literals come from the RV32 projection and selected tail, not oracle constants.
F0, S0 = 0x00100000, 0x00200000
F1, S1 = 0x00110000, 0x00210000
C0, FP0, SP0 = 0x3E902CEC, 0x3E902AA8, 0x3E901F04
C1, FP1, SP1 = 0x3E902AAC, 0x3E901F48, 0x3E901F18
MAX = 0xFFFFFFFF
REFUSAL = 0x80000000
CLEARED = b"\xff\xff\xff\xff" + bytes(8)


def rec(ident, meta4, length, meta8, flags, tag):
    return struct.pack("<IHHHBB", ident, meta4, length, meta8, flags, tag)


def image(slots):
    out = bytearray(6144)
    for i, record in slots.items():
        out[i * 12:(i + 1) * 12] = record
    return bytes(out)


def counters(values):
    out = [0] * 28
    for offset, value in values.items():
        out[offset // 4] = value
    return tuple(out)


def r(at, width, value):
    return ("r", at, width, value)


def w(at, width, value):
    return ("w", at, width, value)


def rmw(at, old, new):
    return (r(at, 4, old), w(at, 4, new))


def clear(at):
    return (w(at, 4, MAX), w(at + 4, 4, 0), w(at + 8, 2, 0),
            w(at + 11, 1, 0), w(at + 10, 1, 0))


def lane0_slot1_offer(old_seen, new_seen):
    at = 0x0010000C
    return (
        r(FP0, 4, F0), r(at + 10, 1, 0xA5), r(SP0, 4, S0), r(at, 4, 1),
        *rmw(S0 + 0x24, old_seen, new_seen), r(at + 6, 2, 3), r(0x3E90396C, 4, 0xC0123000),
        r(at + 10, 1, 0xA5), r(0x40123800, 4, 0x13579BDF),
        r(at + 8, 2, 4), r(at + 11, 1, 5), r(at + 4, 2, 2),
        ("publish", 0x8400F8BE, 1, (0x80123880, 3, 0, 2, 5, 0x29, 4, 0, 0x13579BDF)),
    )


def lane0_vectors():
    # Three retire across the wrap (one accepted by publish), then the fourth is offered.
    neg = rec(0x80000005, 0x3011, 0x9001, 0x3456, 3, 0x7F)
    zero = rec(0x234, 0xF005, 0, 0xC121, 0x81, 0xAA)
    good = rec(3, 0xACE1, 0xFEDC, 0xDEAD, 1, 0xE7)
    retained = rec(1, 2, 3, 4, 0xA5, 5)
    unowned = rec(5, 6, 7, 8, 0xFE, 9)
    case = Scenario(
        0, 510, F0, S0, image({510: neg, 511: zero, 0: good, 1: retained, 2: unowned}),
        stats=counters({0: 73, 0x14: 0xFFFFFFFE, 0x24: MAX, 0x28: MAX,
                        0x2C: MAX, 0x30: MAX, 0x6C: MAX}),
        pool=0xC0123000,
        headers=((0x40124800, 0x89ABCDEF), (0x40123800, 0x13579BDF)),
        returns=(0, REFUSAL),
        flags=(3, 0x81, 1, 0xDF, 0xA5, 0xA5),
        id_reloads=(0xBEEF,),
    )
    a, b, c = 0x001017E8, 0x001017F4, 0x00100000
    through_second_entry = (
        r(C0, 2, 510),
        # Negative signed word: no +6 read and no free, despite ownership.
        r(FP0, 4, F0), r(a + 10, 1, 3), r(SP0, 4, S0), r(a, 4, 0x80000005),
        *rmw(S0 + 0x24, MAX, 0), r(SP0, 4, S0), *rmw(S0 + 0x28, MAX, 0),
        *clear(a), r(SP0, 4, S0), w(C0, 2, 511), *rmw(S0 + 0x14, 0xFFFFFFFE, MAX),
        # Zero length: still retire and wrap, no publish or free.
        r(FP0, 4, F0), r(b + 10, 1, 0x81), r(SP0, 4, S0), r(b, 4, 0x234),
        *rmw(S0 + 0x24, 0, 1), r(b + 6, 2, 0), r(SP0, 4, S0), *rmw(S0 + 0x2C, MAX, 0),
        *clear(b), r(SP0, 4, S0), w(C0, 2, 0), *rmw(S0 + 0x14, MAX, 0),
        # Success: the second flags sample feeds the ABI; the free ID is reloaded.
        r(FP0, 4, F0), r(c + 10, 1, 1), r(SP0, 4, S0), r(c, 4, 3),
        *rmw(S0 + 0x24, 1, 2), r(c + 6, 2, 0xFEDC), r(0x3E90396C, 4, 0xC0123000),
        r(c + 10, 1, 0xDF), r(0x40124800, 4, 0x89ABCDEF),
        r(c + 8, 2, 0xDEAD), r(c + 11, 1, 0xE7), r(c + 4, 2, 0xACE1),
        ("publish", 0x8400F8BE, 0, (0x80124880, 0xFEDC, 0, 0xACE1, 0xE7, 0x37, 0xDEAD, 1, 0x89ABCDEF)),
        ("publish-return", 0, 0),
        r(SP0, 4, S0), r(S0 + 0x30, 4, MAX), r(c, 2, 0xBEEF), w(S0 + 0x30, 4, 0),
        ("free", 0x84004D0E, 0xBEEF),
        *clear(c), r(SP0, 4, S0), w(C0, 2, 1), *rmw(S0 + 0x14, 0, 1),
        *lane0_slot1_offer(2, 3),
    )
    pending = Trace(
        through_second_entry,
        image({510: CLEARED, 511: CLEARED, 0: CLEARED, 1: retained, 2: unowned}),
        counters({0: 73, 0x14: 1, 0x24: 3, 0x6C: MAX}), 1,
    )
    # Same snapshot, different control edge: no post-status stats load or next probe.
    deferred = replace(pending, events=through_second_entry + (("publish-return", 1, REFUSAL), ("return",)))
    return case, deferred, pending


class PrimaryOracleTests(unittest.TestCase):
    def check_vector(self, case, stop, committed, trace):
        result = validate(case, trace)
        self.assertEqual((result.stop, result.committed), (stop, committed))
        return result.trace

    def test_lane0_refusal_preserves_head_after_earlier_retirements(self):
        case, deferred, _ = lane0_vectors()
        self.check_vector(case, "publish-deferred", 3, deferred)

    def test_unreturned_stops_at_entry_after_prior_commits(self):
        case, _, pending = lane0_vectors()
        self.check_vector(replace(case, returns=(0, None)), "publish-unreturned", 3, pending)

    def test_lane0_reoffers_same_head_then_success_retires_it_once(self):
        case, deferred, _ = lane0_vectors()
        before = self.check_vector(case, "publish-deferred", 3, deferred)
        # Later invocations read the retained bytes (no sampled-value overrides).
        retry = replace(case, head=before.cursor, fifo=before.fifo, stats=before.stats,
                        flags=None, id_reloads=None, returns=(REFUSAL,))
        expected_retry = Trace(
            (r(C0, 2, 1), *lane0_slot1_offer(3, 4), ("publish-return", 1, REFUSAL), ("return",)),
            deferred.fifo, counters({0: 73, 0x14: 1, 0x24: 4, 0x6C: MAX}), 1,
        )
        held = self.check_vector(retry, "publish-deferred", 0, expected_retry)

        accept = replace(retry, head=held.cursor, fifo=held.fifo, stats=held.stats, returns=(0,))
        at = 0x0010000C
        expected_accept = Trace(
            (r(C0, 2, 1), *lane0_slot1_offer(4, 5), ("publish-return", 1, 0),
             r(SP0, 4, S0), r(S0 + 0x30, 4, 0), r(at, 2, 1), w(S0 + 0x30, 4, 1),
             ("free", 0x84004D0E, 1), *clear(at), r(SP0, 4, S0), w(C0, 2, 2),
             *rmw(S0 + 0x14, 1, 2), r(FP0, 4, F0), r(F0 + 0x22, 1, 0xFE), ("return",)),
            deferred.fifo[:12] + CLEARED + deferred.fifo[24:],
            counters({0: 73, 0x14: 2, 0x24: 5, 0x30: 1, 0x6C: MAX}), 2,
        )
        retired = self.check_vector(accept, "unowned", 1, expected_accept)

        # The next invocation does not reoffer or free either accepted sibling.
        empty = replace(accept, head=retired.cursor, fifo=retired.fifo, stats=retired.stats, returns=())
        self.check_vector(empty, "unowned", 0, replace(expected_accept, events=(
            r(C0, 2, 2), r(FP0, 4, F0), r(F0 + 0x22, 1, 0xFE), ("return",),
        )))

    def test_lane1_returned_success_or_refusal_retires_one_but_unreturned_does_not(self):
        here = rec(2, 0x8001, 0x8000, 0x9002, 0x83, 0x91)
        later = rec(4, 6, 0, 7, 0x41, 0x99)
        at = 0x001117F4
        before = {0x14: 17, 0x24: 4, 0x28: 4, 0x2C: 1, 0x30: 9, 0x6C: 12}
        base = Scenario(1, 511, F1, S1, image({511: here, 0: later}),
                        stats=counters(before), pool=0x40400000,
                        headers=((0x40401000, 0xA0B0C0D0),))
        prefix = (
            r(C1, 2, 511), r(FP1, 4, F1), r(at + 10, 1, 0x83), r(SP1, 4, S1),
            r(at, 4, 2), *rmw(S1 + 0x24, 4, 5), r(at + 6, 2, 0x8000),
            r(0x3E90396C, 4, 0x40400000), r(at + 10, 1, 0x83), r(0x40401000, 4, 0xA0B0C0D0),
            r(at + 8, 2, 0x9002), r(at + 11, 1, 0x91), r(at + 4, 2, 0x8001),
            ("publish", 0x8400F8BE, 511, (0x80401080, 0x8000, 1, 0x8001, 0x91, 0x20, 0x9002, 1, 0xA0B0C0D0)),
        )
        for rc, offset, old, new in ((0, 0x30, 9, 10), (REFUSAL, 0x6C, 12, 13)):
            with self.subTest(rc=rc):
                case = replace(base, returns=(rc,), id_reloads=(0xF00D,))
                after = before | {0x14: 18, 0x24: 5, offset: new}
                expected = Trace(
                    prefix + (
                        ("publish-return", 511, rc), r(SP1, 4, S1), r(S1 + offset, 4, old),
                        r(at, 2, 0xF00D), w(S1 + offset, 4, new), ("free", 0x84004D0E, 0xF00D),
                        *clear(at), r(SP1, 4, S1), w(C1, 2, 0), *rmw(S1 + 0x14, 17, 18), ("return",),
                    ),
                    image({511: CLEARED, 0: later}), counters(after), 0,
                )
                self.check_vector(case, "quota", 1, expected)
        self.check_vector(replace(base, returns=(None,)), "publish-unreturned", 0,
                          Trace(prefix, base.fifo, counters(before | {0x24: 5}), 511))

    def test_empty_head_in_each_lane_does_not_skip_to_owned_slot(self):
        fifo = image({17: rec(1, 2, 3, 4, 0xFE, 5), 18: rec(2, 4, 6, 8, 1, 3)})
        stats = counters({0x14: 9, 0x24: MAX})
        for lane, cp, fp, f, s in ((0, C0, FP0, F0, S0), (1, C1, FP1, F1, S1)):
            with self.subTest(lane=lane):
                case = Scenario(lane, 17, f, s, fifo, stats=stats)
                expected = Trace((r(cp, 2, 17), r(fp, 4, f), r(f + 0xD6, 1, 0xFE), ("return",)),
                                 fifo, stats, 17)
                self.check_vector(case, "unowned", 0, expected)

    def test_lane0_exact_256_slot_quota(self):
        owned = rec(MAX, 0x1234, 1, 0x5432, 1, 0x7F)
        got = predict(Scenario(0, 511, F0, S0, owned * 512))
        self.assertEqual((got.stop, got.committed, got.trace.cursor), ("quota", 256, 255))
        self.assertEqual(got.trace.stats, counters({0x14: 256, 0x24: 256, 0x28: 256}))
        self.assertEqual(got.trace.fifo, CLEARED * 255 + owned * 256 + CLEARED)
        self.assertEqual(tuple(e for e in got.trace.events if e[0] == "w" and e[1] == C0),
                         tuple(w(C0, 2, cursor) for cursor in range(256)))
        self.assertEqual(tuple(e for e in got.trace.events if e[0] == "r" and e[2] == 1),
                         (r(0x001017FE, 1, 1),) + tuple(r(F0 + 10 + 12 * i, 1, 1) for i in range(255)))
        self.assertEqual(got.trace.events[-1], ("return",))
        self.assertTrue(all(e[0] in {"r", "w"} for e in got.trace.events[:-1]))

    def test_validation_rejects_stock_like_lane0_drop(self):
        case, deferred, _ = lane0_vectors()
        at = 0x0010000C
        index = len(deferred.events) - 1  # selected returns here, before the stats pointer read
        stock_like = Trace(
            deferred.events[:index] + (
                r(SP0, 4, S0), r(S0 + 0x6C, 4, MAX), r(at, 2, 1), w(S0 + 0x6C, 4, 0),
                ("free", 0x84004D0E, 1), *clear(at), r(SP0, 4, S0), w(C0, 2, 2),
                *rmw(S0 + 0x14, 1, 2), r(FP0, 4, F0), r(F0 + 0x22, 1, 0xFE), ("return",),
            ),
            deferred.fifo[:12] + CLEARED + deferred.fifo[24:], counters({0: 73, 0x14: 2, 0x24: 3}), 2,
        )
        with self.assertRaisesRegex(TraceMismatch, rf"event {index}:"):
            validate(case, stock_like)

    def test_validation_distinguishes_unreturned_from_refused_with_same_snapshot(self):
        case, deferred, pending = lane0_vectors()
        for fixture, trace in ((case, pending), (replace(case, returns=(0, None)), deferred)):
            with self.subTest(returns=fixture.returns):
                with self.assertRaisesRegex(TraceMismatch, rf"event {len(pending.events)}:"):
                    validate(fixture, trace)

    def test_validation_checks_width_helper_args_order_and_snapshots(self):
        case, expected, _ = lane0_vectors()
        events = expected.events
        offer = lane0_slot1_offer(2, 3)[-1]
        free_at = events.index(("free", 0x84004D0E, 0xBEEF))
        for index, wrong in ((0, r(C0, 4, 510)),
                             (events.index(offer), (*offer[:3], offer[3][:-1])),
                             (free_at, ("free", 0x84004D0E, 3))):
            with self.subTest(index=index):
                with self.assertRaisesRegex(TraceMismatch, rf"event {index}:"):
                    validate(case, replace(expected, events=events[:index] + (wrong,) + events[index + 1:]))
        # Clearing ownership before the tag is wrong even with an identical snapshot.
        index = free_at + 4
        swapped = events[:index] + events[index:index + 2][::-1] + events[index + 2:]
        with self.assertRaisesRegex(TraceMismatch, rf"event {index}:"):
            validate(case, replace(expected, events=swapped))
        with self.assertRaisesRegex(TraceMismatch, r"<end>"):
            validate(case, replace(expected, events=events[:-1]))
        for field, stale in (("cursor", 510), ("stats", case.stats), ("fifo", case.fifo)):
            with self.subTest(field=field):
                with self.assertRaisesRegex(TraceMismatch, rf"final {field}"):
                    validate(case, replace(expected, **{field: stale}))

    def test_observation_tapes_stop_at_the_refused_record(self):
        case, _, _ = lane0_vectors()
        for changes, message in (
            ({"returns": (0,)}, "missing publish return observation"),
            ({"returns": (0, REFUSAL, None)}, "unused publish return observation"),
            ({"returns": (0, -1)}, "publish return must be u32"),
            ({"flags": case.flags[:-1]}, "missing flags observation"),
            ({"flags": case.flags + (0xFE,)}, "unused flags observation"),
            ({"id_reloads": ()}, "missing ID reload observation"),
            ({"id_reloads": (0xBEEF, 1)}, "unused ID reload observation"),
        ):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(ValueError, message):
                    predict(replace(case, **changes))


if __name__ == "__main__":
    unittest.main()
