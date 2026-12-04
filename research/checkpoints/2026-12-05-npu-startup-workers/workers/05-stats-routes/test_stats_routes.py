"""Independent literal RV32 hook projections; no firmware, allocator, or replay."""
import unittest
from typing import NamedTuple

from stats_routes import (Edge, Origin, Point, Record, Result, SelectedSymbols,
                          Store, TraceError, check_trace)


class Golden(NamedTuple):
    mode: int
    target: int
    jal: int
    link: int
    kind: int
    store: int
    hi: int
    slot: int
    count: int
    base: int
    end: int


# Literal addresses, counts and end pointers independent of the checker tables.
G0 = Golden(0, 0x8400a3a8, 0x8400a3aa, 0x8400a3ae, 10, 0x8400a3b2,
            0x3e9023ae, 0x3e901f04, 250, 0x3e930020, 0x3e930408)
G1 = Golden(1, 0x8400a394, 0x8400a396, 0x8400a39a, 9, 0x8400a39e,
            0x3e90239a, 0x3e901f18, 250, 0x3e931880, 0x3e931c68)
G2 = Golden(2, 0x8400a370, 0x8400a372, 0x8400a376, 11, 0x8400a37a,
            0x3e902376, 0x3e901f08, 28, 0x3e932c00, 0x3e932c70)


class Shim(NamedTuple):
    entry: int
    sw_ra: int
    sw_arg: int
    jalr: int
    link: int
    branch: int
    fall: int
    tail: int
    fail: int
    ret: int


# Hypothetical link, with concrete instruction boundaries; not a loaded image.
S0 = Shim(0x8407c040, 0x8407c044, 0x8407c048, 0x8407c054, 0x8407c058,
          0x8407c068, 0x8407c06c, 0x8407c074, 0x8407c078, 0x8407c084)
S2 = Shim(0x8407c088, 0x8407c08c, 0x8407c090, 0x8407c09c, 0x8407c0a0,
          0x8407c0b0, 0x8407c0b4, 0x8407c0bc, 0x8407c0c0, 0x8407c0cc)
IMAGE = SelectedSymbols(0x8407c040, 0x8407c088, 0x8407c300)
ORIGIN = Origin('fixture-capture', 0, 13)
SP, FRAME, INNER = 0x3e90f000, 0x3e90eff0, 0x3e90efe0
CALLER = 0x84003124


def literal_trace(g, shim=None, *, guard=1, startup=False):
    caller = 0x8400d298 if startup else CALLER
    entry = Point(0x8400a364, SP, caller, g.mode)
    rows = [Edge(0x8400d294, entry) if startup else entry,
            Store(0x8400a366, 0x3e90effc, 4, caller)]
    if g.mode == 0:
        rows.append(Edge(0x8400a368, Point(0x8400a3a8, FRAME, caller, 0)))
    else:
        rows.extend([Edge(0x8400a368, Point(0x8400a36a, FRAME, caller, g.mode)),
                     Edge(0x8400a36c, Point(g.target, FRAME, caller, g.mode))])
    returned = Point(g.link, FRAME, g.link, g.base)
    rows.extend([Edge(g.jal, Point(0x84005200, FRAME, g.link, g.kind)), returned])
    at_store = Point(g.store, FRAME, g.link, g.base, a5=g.hi)
    if shim is None:
        rows.append(Edge(g.link, at_store))
    else:
        rows.extend([Edge(g.link, returned._replace(pc=shim.entry)),
                     Store(shim.sw_ra, 0x3e90efec, 4, g.link),
                     Store(shim.sw_arg, 0x3e90efe8, 4, g.base),
                     Edge(shim.jalr, Point(0x8407c300, INNER, shim.link, g.base, g.kind)),
                     Point(shim.link, INNER, shim.link, guard),
                     Edge(shim.branch, returned._replace(pc=shim.fall if guard else shim.fail))])
        if not guard:
            return rows + [Edge(shim.ret, Point(caller, SP, caller, 0))]
        rows.append(Edge(shim.tail, at_store))
    return (rows + [Store(g.store, g.slot, 4, g.base)]
            + [Store(0x8400a384, g.base + j * 4, 4, 0) for j in range(g.count)]
            + [Edge(0x8400a392, Point(caller, SP, caller, g.end))])


def stamped(events, origin=ORIGIN):
    return [Record(origin, n, e) for n, e in enumerate(events, 31)]


def index(events, cls, pc):
    return next(i for i, e in enumerate(events)
                if type(e) is cls and (e.src if cls is Edge else e.pc) == pc)


def change(events, i, item):
    return events[:i] + [item] + events[i + 1:]


class StatsRoutesTests(unittest.TestCase):
    def check(self, events, image=None):
        return check_trace(iter(stamped(events)), origin=ORIGIN, selected=image)

    def reject(self, events, image=None):
        # Re-stamp semantic mutations so sequence holes cannot be the reason for rejection.
        with self.assertRaises(TraceError):
            self.check(events, image)

    def test_retail_exact_splits_and_end_a0(self):
        for g in (G0, G1, G2, G2._replace(mode=0xffffffff)):
            with self.subTest(mode=g.mode):
                self.assertEqual(self.check(literal_trace(g)), Result(
                    g.mode, False, g.kind, g.link, None, g.base, g.slot, g.count, CALLER, g.end))

    def test_natural_startup_call_in_either_image(self):
        events = literal_trace(G2, startup=True)
        for image in (None, IMAGE):
            self.assertEqual(self.check(events, image), Result(
                2, True, 11, 0x8400a376, None, 0x3e932c00, 0x3e901f08, 28,
                0x8400d298, 0x3e932c70))
        self.reject([events[0].after] + events[1:], IMAGE)
        self.reject(literal_trace(G1, S2, startup=True), IMAGE)

    def test_both_selected_pass_and_rejoin(self):
        for g, shim, name in ((G0, S0, 'npu_emulation_rx_stats0'),
                              (G1, S2, 'npu_emulation_rx_stats2')):
            with self.subTest(binding=name):
                self.assertEqual(self.check(literal_trace(g, shim), IMAGE), Result(
                    g.mode, False, g.kind, g.link, name, g.base, g.slot, 250, CALLER, g.end))

    def test_both_selected_deny_and_unwind(self):
        for g, shim, name in ((G0._replace(base=0), S0, 'npu_emulation_rx_stats0'),
                              (G1, S2, 'npu_emulation_rx_stats2')):
            with self.subTest(binding=name):
                denied = literal_trace(g, shim, guard=0)
                self.assertEqual(self.check(denied, IMAGE), Result(
                    g.mode, False, g.kind, g.link, name, g.base, None, 0, CALLER, 0))
                self.reject(denied[:-1] + [denied[-1]._replace(src=0x8400a392)], IMAGE)
                self.reject(denied + [Store(g.store, g.slot, 4, g.base)], IMAGE)

    def test_no_downgrade_or_wrong_redirect(self):
        self.reject(literal_trace(G0), IMAGE)
        self.reject(literal_trace(G1, S2), None)
        self.reject(literal_trace(G1, S0), IMAGE)

    def test_getter_call_and_return_lineage_not_inferred_from_clear(self):
        a, b = literal_trace(G0, S0), literal_trace(G1, S2)
        call = index(a, Edge, 0x8400a3aa)
        link = index(a, Point, 0x8400a3ae)
        other = b[index(b, Point, 0x8400a39a)]
        for name, candidate in (
            ('missing getter', a[:call] + a[link + 1:]),
            ('wrong type', change(a, call, Edge(a[call].src, a[call].after._replace(a0=9)))),
            ('wrong link at call', change(a, call, Edge(a[call].src, a[call].after._replace(ra=other.pc)))),
            ('swapped return PC', change(a, link, other)),
            ('swapped return value', change(a, link, a[link]._replace(a0=other.a0))),
        ):
            with self.subTest(name=name):
                self.reject(candidate, IMAGE)

    def test_validator_call_verdict_and_continuation_are_bound(self):
        rows = literal_trace(G1, S2)
        call = index(rows, Edge, 0x8407c09c)
        ret = index(rows, Point, 0x8407c0a0)
        rejoin = index(rows, Edge, 0x8407c0bc)
        wrong_return = literal_trace(G0, S0)[index(literal_trace(G0, S0), Point, 0x8407c058)]
        for i, event in (
            (call, Edge(rows[call].src, rows[call].after._replace(a1=10))),
            (call, Edge(rows[call].src, rows[call].after._replace(a0=G0.base))),
            (ret, wrong_return),
            (ret, rows[ret]._replace(a0=0)),  # proof of denial cannot lead into clear
            (rejoin, Edge(rows[rejoin].src, rows[rejoin].after._replace(pc=0x8400a3b2))),
            (rejoin, Edge(rows[rejoin].src, rows[rejoin].after._replace(a5=0x3e901f18))),
        ):
            self.reject(change(rows, i, event), IMAGE)

    def test_write_order_extent_width_and_role(self):
        g = G2
        rows = literal_trace(g, startup=True)
        p = index(rows, Store, 0x8400a37a)
        i = index(rows, Store, 0x8400a384)
        for candidate in (
            change(rows, p, rows[p]._replace(address=0x3e904588)),  # ready flag, not pointer slot
            change(rows, p, rows[p]._replace(value=g.hi)),
            change(rows, i, rows[i]._replace(width=2)),
            change(rows, i, rows[i]._replace(value=1)),
            rows[:i] + [rows[i + 1], rows[i]] + rows[i + 2:],
            rows[:i] + rows[i + 1:],
            rows[:i] + [rows[i]] + rows[i:],
        ):
            self.reject(candidate, IMAGE)

    def test_terminal_edge_requires_caller_and_a0_sp_ra(self):
        cases = ((literal_trace(G2, startup=True), G2.base),
                 (literal_trace(G0, S0), G1.end),
                 (literal_trace(G1, S2, guard=0), 1))
        for rows, bad_a0 in cases:
            ret = rows[-1]
            for changed in (ret.after._replace(pc=0x8400d2c6),
                            ret.after._replace(ra=0x8400a39a),
                            ret.after._replace(sp=FRAME),
                            ret.after._replace(a0=bad_a0)):
                self.reject(rows[:-1] + [Edge(ret.src, changed)], IMAGE)

    def test_spliced_invocation_or_sequence_is_rejected_even_if_values_match(self):
        rows = literal_trace(G1, S2)
        original = stamped(rows)
        other = stamped(rows, ORIGIN._replace(invocation=14))
        for i in (index(rows, Point, 0x8400a39a), index(rows, Store, 0x8400a384), -1):
            mutated = original[:]
            mutated[i] = other[i]
            with self.assertRaisesRegex(TraceError, 'mixed capture/hart/invocation'):
                check_trace(mutated, origin=ORIGIN, selected=IMAGE)
        original[-1] = original[-1]._replace(seq=original[-1].seq + 1)
        with self.assertRaisesRegex(TraceError, 'out-of-order'):
            check_trace(original, origin=ORIGIN, selected=IMAGE)

    def test_range_policy_and_bounded_input(self):
        for invalid in (0, 0x3e932c01, 0xffffffb0):
            with self.assertRaisesRegex(TraceError, 'non-null aligned nonwrapping'):
                self.check(literal_trace(G2._replace(base=invalid)))
        rows = stamped(literal_trace(G1, S2))
        self.assertEqual(len(rows), 265)
        with self.assertRaisesRegex(TraceError, 'truncated'):
            check_trace(iter(rows[:-1]), origin=ORIGIN, selected=IMAGE)

        def has_tail():
            yield from rows
            yield rows[-1]
            self.fail('read beyond the single trailing-record probe')

        with self.assertRaisesRegex(TraceError, 'trailing observation'):
            check_trace(has_tail(), origin=ORIGIN, selected=IMAGE)


if __name__ == '__main__':
    unittest.main()
