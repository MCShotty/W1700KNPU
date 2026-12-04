#!/usr/bin/env python3
"""Hand-scripted normalized traces; no firmware, emulator or I/O fixture."""
import struct
import unittest
from dataclasses import replace

from gather_oracle import Batch, Post, Scenario, Trace, TraceMismatch, predict, validate


CLEAR = b"\xff" * 4 + b"\0" * 5


def item(ident, flags, tail=b"xyz"):
    return struct.pack("<IHHB3s", ident, 96, 71, flags, tail)


def scenario(*flags, head=127, **settings):
    ring = [CLEAR + b"xyz"] * 128
    for i, (ident, f) in enumerate(zip((7, 13, 21), flags)):
        ring[(head + i) % 128] = item(ident, f)
    return Scenario(head, b"".join(ring), **settings)


def flag(slot, f):
    return ("r", "fifo", 12 * slot + 8, 1, f)


def start(head, f):
    return [("r", "cursor", 0, 2, head), flag(head, f)]


def probe(slot, f):
    return [0x9c, flag(slot, f)]


def owned(slot, f, fields=None):
    return probe(slot, f) + [0xa0] + [flag(slot, x) for x in (fields or (f, f, f))]


def budget(b):
    return ("r", "budget", 0, 2, b)


def pause(ticks, *posts):
    return [("delay-begin", ticks), *(("post", p.slot, p.record) for p in posts),
            ("delay-end", ticks)]


def call(slot, attempt, rc=None):
    return [("call", slot, attempt)] + ([] if rc is None else [("rc", slot, attempt, rc)])


def release(slot, ident):
    base = 12 * slot
    return [("free", ident), ("credit", ident), ("w", "fifo", base, 4, 0xffffffff),
            ("w", "fifo", base + 4, 4, 0), ("w", "fifo", base + 8, 1, 0), 0xc0]


def success(slot, ident):
    return call(slot, 0, 0) + [0xbc] + release(slot, ident)


def done(cursor):
    return [("w", "cursor", 0, 2, cursor), ("return",)]


def pair(last):
    return start(127, 0x45) + owned(127, 0x45) + [budget(0)] + owned(0, last) + [0xa8]


def golden(c, script, *, clear=(), posted=(), cursor=None):
    """Expand literal stat offsets into RMW rows; final FIFO is specified separately."""
    stats, ring, events = list(c.stats), bytearray(c.fifo), []
    for p in posted:
        ring[12 * p.slot:12 * p.slot + 12] = p.record
    for slot in clear:
        ring[12 * slot:12 * slot + 9] = CLEAR
    for row in script:
        if isinstance(row, int):
            i = row // 4
            events.append(("r", "stats", row, 4, stats[i]))
            stats[i] = (stats[i] + 1) % (1 << 32)
            events.append(("w", "stats", row, 4, stats[i]))
        else:
            events.append(row)
            if row[:2] == ("w", "stats"):
                stats[row[2] // 4] = row[4]
    return Trace(tuple(events), bytes(ring), tuple(stats), c.head if cursor is None else cursor)


class GatherOracleTests(unittest.TestCase):
    def reject(self, c, t):
        with self.assertRaises(TraceMismatch):
            validate(c, t)

    def test_empty_vs_zero_prefix_commit(self):
        c = scenario(0x26, 0x27, head=17)
        t = golden(c, start(17, 0x26) + [0x98, ("return",)])
        self.assertEqual(validate(c, t).batch, Batch(17, 0, 0, 0))
        c = scenario(0x25, 0x27, head=17)
        t = golden(c, start(17, 0x25) + owned(17, 0x25) + [0xb4] + done(17))
        self.assertEqual(validate(c, t).batch, Batch(17, 0, 0, 1))

    def test_guard_and_probe_are_distinct_reads(self):
        c = scenario(0x27, flags=(0x27, 0x26), budgets=(0,))
        t = golden(c, start(127, 0x27) + probe(127, 0x26) + pause(10000)
                   + [budget(0), 0xb8] + done(127))
        self.assertEqual(validate(c, t).batch, Batch(127, 0, 0, 1))

    def test_split_flag_samples_gather_only(self):
        c = scenario(0x27, flags=(0x27, 0x65, 0x63, 0x21, 0x45))
        t = golden(c, start(127, 0x27) + owned(127, 0x65, (0x63, 0x21, 0x45))
                   + [0xa8, 0xa4, ("batch", 127, 1, 1, 1)])
        self.assertEqual(validate(c, t, gather_only=True).status, "valid")

    def test_nonlast_offender_stays_owned_and_lost_credit_fails(self):
        seed = [0x12340000 + i for i in range(49)]
        seed[0x9c // 4] = 0xffffffff
        c = scenario(0x45, 0x49, 0x27, budgets=(0,), stats=tuple(seed))
        rows = start(127, 0x45) + owned(127, 0x45) + [budget(0)] + owned(0, 0x49)
        t = golden(c, rows + [0xb4] + release(127, 7) + done(0), clear=(127,), cursor=0)
        self.assertEqual(validate(c, t).prefix, (127,))
        self.reject(c, replace(t, events=tuple(e for e in t.events if e != ("credit", 7))))
        self.reject(c, replace(t, fifo=t.fifo[:8] + b"\x48" + t.fifo[9:]))
        self.reject(c, replace(t, events=t.events[:-2] + (("return",),)))

    def test_bad_last_truth_table_includes_terminal(self):
        # n=2. Count differs from ordinal, n, or both, respectively.
        for f, diag in ((0x4f, [0xac]), (0x6f, [0xb0]), (0x6b, [0xac, 0xb0])):
            with self.subTest(flags=f):
                c = scenario(0x45, f, 0x27, budgets=(0,))
                t = golden(c, pair(f) + diag + release(127, 7) + release(0, 13) + done(1),
                           clear=(127, 0), cursor=1)
                r = validate(c, t)
                self.assertEqual((r.status, r.prefix), ("bad-last", (127, 0)))
                if f == 0x6f:  # Mutant: count == ordinal alone allows publishing.
                    wrong = pair(f) + [0xa4] + success(127, 7) + success(0, 13) + done(1)
                    self.reject(c, golden(c, wrong, clear=(127, 0), cursor=1))

    def test_post_in_final_gap_expires_or_reprobes_at_equality(self):
        post = Post(1, 0, item(29, 0x4b, b"new"))
        c = scenario(0x45, 0x4a, 0x27, budgets=(0, 0), posts=(post,))
        gap = probe(0, 0x4a) + pause(10000, post)
        st = start(127, 0x45) + owned(127, 0x45) + [budget(0)]
        t = golden(c, st + gap + [budget(0), 0xb8] + release(127, 7) + done(0),
                   clear=(127,), posted=(post,), cursor=0)
        r = validate(c, t)
        self.assertEqual((r.status, r.misses, r.prefix), ("timeout", 1, (127,)))

        continuation = owned(0, 0x4b) + [0xa8, 0xa4] + success(127, 7) + success(0, 29) + done(1)
        live = replace(c, budgets=(0, 1), returns=(0, 0))
        t = golden(live, st + gap + [budget(1)] + continuation,
                   clear=(127, 0), posted=(post,), cursor=1)
        self.assertEqual(validate(live, t).prefix, (127, 0))
        # Mutant: the owner posted during the expired delay is re-probed anyway.
        self.reject(c, golden(c, st + gap + [budget(0)] + continuation,
                              clear=(127, 0), posted=(post,), cursor=1))

    def test_misses_accumulate_and_budget_can_shrink_after_accept(self):
        for b in (0, 1):
            with self.subTest(budget_after_accept=b):
                post = Post(1, 0, item(13, 0x7d))  # Nonlast ordinal 7 is ignored.
                f = 0x6f if b == 0 else 0x6e
                c = scenario(0xe1, 0x68, f, budgets=(0, 1, b) + (1,) * b, posts=(post,))
                rows = start(127, 0xe1) + owned(127, 0xe1) + [budget(0)]
                rows += probe(0, 0x68) + pause(10000, post) + [budget(1)]
                rows += owned(0, 0x7d) + [budget(b)]
                if b:
                    rows += probe(1, f) + pause(10000) + [budget(1)]
                rows += [0xb8] + release(127, 7) + release(0, 13) + done(1)
                t = golden(c, rows, clear=(127, 0), posted=(post,), cursor=1)
                r = validate(c, t)
                self.assertEqual((r.status, r.misses, r.prefix), ("timeout", 1 + b, (127, 0)))

    def test_pending_call_cannot_release_source_or_return(self):
        c = scenario(0x45, 0x4b, budgets=(0,), returns=(0, None))
        t = golden(c, pair(0x4b) + [0xa4] + success(127, 7) + call(0, 0), clear=(127,))
        self.assertEqual(validate(c, t).stop, "scheduler-pending")
        for bogus in (("free", 13), ("return",)):
            self.reject(c, replace(t, events=t.events + (bogus,)))

    def test_returned_reject_retries_before_retirement(self):
        reject = 0xffffffff
        c = scenario(0x27, budgets=(1,), returns=(reject, reject))
        rows = start(127, 0x27) + owned(127, 0x27) + [0xa8, 0xa4] + call(127, 0, reject)
        rows += [("r", "stats", 0x88, 4, 0), budget(1), ("w", "stats", 0x88, 4, 1)]
        rows += call(127, 1, reject) + pause(8000) + release(127, 7) + done(0)
        validate(c, golden(c, rows, clear=(127,), cursor=0))

    def test_observation_cut_is_not_timeout(self):
        c = scenario(0x45, 0x4a, budgets=(0xffff, 0xffff), probe_limit=2)
        t = golden(c, start(127, 0x45) + owned(127, 0x45) + [budget(0xffff)]
                   + probe(0, 0x4a) + pause(10000) + [budget(0xffff)])
        r = validate(c, t)
        self.assertEqual((r.stop, r.status, r.batch, r.prefix), ("probe-limit", None, None, (127,)))
        self.reject(c, replace(t, events=t.events + (("return",),)))

    def test_native_u16_wrap_still_delays_and_reprobes(self):
        c = scenario(0x45, 0x4a, budgets=(0,) + (0xffff,) * 65535 + (0,),
                     posts=(Post(65536, 0, item(13, 0x4b)),))
        r = predict(c, gather_only=True)
        self.assertEqual((r.status, r.misses, r.batch), ("valid", 0, Batch(127, 2, 1, 1)))
        self.assertEqual(r.trace.stats[0x9c // 4], 65538)
        self.assertEqual(r.trace.stats[0xb8 // 4], 0)
        self.assertEqual(r.trace.events.count(("delay-end", 10000)), 65536)


if __name__ == "__main__":
    unittest.main()
