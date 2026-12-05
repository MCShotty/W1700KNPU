"""Adapter unit tests use inert records; local checked images require W25_ACTUAL=1."""

import os
import unittest
from copy import deepcopy

from actual_prefix import _check_capture, actual_inputs
from w25_prefix import Action, Fixture, PrefixError

CUT = {"status": 0x840064F4, "table": 0x84004BE8, "count": 0x84004BF4,
       "cursor": 0x84004BF8, "stat": 0x84004C02, "release": 0x84006554, "caller": 0x46510008}


def recorded(stage, *, stats=True, hart=0):
    """Invent the shape of a runner result, not instructions or replies to a runner."""
    f = Fixture(hart, CUT["caller"], 0xABCD0013, 0x10000000, 0x20000000,
                8, 7, 0x13, 17, 0x20010000 if stats else 0, 22 if stats else None)
    slot, count, cursor = f.table + 14, 0x3E901BB0, f.gp + 0x7EC
    status = 0x1EC03074 + ((hart & 3) << 10)
    request, release = 0x1EC03174, status + 0x200
    public, acquire, acquired, tail = 0x84004B96, 0x840064B4, 0x84004BAA, 0x8400651C
    req_pc = 0x840064EC  # arbitrary acquire instruction site in these invented records
    sp, desc = 0x46442E00, 0x3E901BC4
    hooks = {
        public: ["public", public, f.return_pc, sp, f.a0],
        acquire: ["acquire", acquire, acquired, sp - 16, desc],
        acquired: ["acquire-return", acquired, acquired, sp - 16, 0],
        tail: ["release", tail, f.return_pc, sp, desc],
        f.return_pc: ["caller", f.return_pc, f.return_pc, sp, 0],
    }
    accesses = {
        req_pc: ["w", request, 4, (hart << 8) | 0x40],
        CUT["status"]: ["r", status, 4, 0x10000 | (hart << 8)],
        acquired: ["r", cursor, 2, 7],
        CUT["table"]: ["w", slot, 2, 0x13],
        CUT["count"]: ["w", count, 4, 18],
        CUT["cursor"]: ["w", cursor, 2, 0],
        CUT["release"]: ["w", release, 4, hart << 8],
    }
    order = [public, acquire, req_pc, CUT["status"], acquired, CUT["table"], CUT["count"], CUT["cursor"]]
    after = {slot: b"\x13\0", count: b"\x11\0\0\0", cursor: b"\x07\0", release: bytes(4)}
    if stats:
        stat = f.stats_ctx + 0x4C
        accesses[0x84004BFE] = ["r", stat, 4, 22]
        accesses[CUT["stat"]] = ["w", stat, 4, 23]
        after[stat] = b"\x16\0\0\0"
        order.extend((0x84004BFE, CUT["stat"]))
    order.extend((tail, CUT["release"], f.return_pc))
    halt = CUT[stage]
    pcs = order[:order.index(halt)]
    detail = [[pc, *accesses[pc]] for pc in pcs if pc in accesses]
    events = [d[1:] for d in detail]
    for mode, address, width, value in events:
        if mode == "w":
            after[address] = value.to_bytes(width, "little")
    trace = dict(halt=halt, pcs=pcs, marks=[hooks[pc] for pc in pcs + [halt] if pc in hooks],
                 ret=None, detail=detail, events=events, after=after)
    return f, (request, status, release), trace


class ProjectionTests(unittest.TestCase):
    def test_each_normal_cut_with_and_without_stats(self):
        for stats in (False, True):
            stops = [("table", "table_store"), ("count", "counter"), ("cursor", "cursor_store")]
            if stats:
                stops.append(("stat", "stats"))
            stops += [("release", "tail_release_store"), ("caller", None)]
            for i, (stage, next_label) in enumerate(stops):
                with self.subTest(stats=stats, stage=stage):
                    f, ports, trace = recorded(stage, stats=stats, hart=7)
                    p = _check_capture(f, ports, stage, CUT[stage], trace)
                    self.assertEqual([a.label for a in p.writes], [label for _, label in stops[:i]])
                    self.assertEqual(p.next_label, next_label)
                    self.assertEqual(p.returned, stage == "caller")

    def test_pending_needs_the_halt_and_no_read(self):
        f, ports, trace = recorded("status")
        p = _check_capture(f, ports, "status", CUT["status"], trace)
        self.assertEqual(p.actions[-1], Action("status_pending"))
        self.assertEqual(p.writes, ())
        after_read = deepcopy(trace)
        after_read["detail"].append([CUT["status"], "r", ports[1], 4, 0x10000])
        after_read["events"] = [d[1:] for d in after_read["detail"]]
        for bad in (after_read, dict(trace, halt=CUT["table"]), dict(trace, detail=[], events=[])):
            with self.assertRaises(PrefixError):
                _check_capture(f, ports, "status", CUT["status"], bad)

    def test_status_bits_and_identity_come_from_the_recorded_read(self):
        f, ports, trace = recorded("table", hart=7)
        for word in (0x10600, 0x700):  # wrong identity, then missing matching bits
            with self.subTest(word=word), self.assertRaises(PrefixError):
                bad = deepcopy(trace)
                next(d for d in bad["detail"] if d[0] == CUT["status"])[4] = word
                bad["events"] = [d[1:] for d in bad["detail"]]
                _check_capture(f, ports, "table", CUT["table"], bad)

    def test_bookkeeping_order_not_just_final_state(self):
        f, ports, trace = recorded("release")
        body = [CUT[k] for k in ("table", "count", "cursor", "stat")]
        for a, b in zip(body, body[1:]):
            with self.subTest(a=a, b=b), self.assertRaises(PrefixError):
                bad = deepcopy(trace)
                i, j = (bad["pcs"].index(pc) for pc in (a, b))
                bad["pcs"][i], bad["pcs"][j] = bad["pcs"][j], bad["pcs"][i]
                i, j = (next(k for k, d in enumerate(bad["detail"]) if d[0] == pc) for pc in (a, b))
                bad["detail"][i], bad["detail"][j] = bad["detail"][j], bad["detail"][i]
                bad["events"] = [d[1:] for d in bad["detail"]]
                _check_capture(f, ports, "release", CUT["release"], bad)

    def test_release_and_return_need_more_than_identical_snapshots(self):
        f, ports, pre = recorded("release")
        _, _, caller = recorded("caller")
        self.assertEqual(pre["after"], caller["after"])  # hart 0 writes a zero over a zero
        p = _check_capture(f, ports, "release", CUT["release"], pre)
        q = _check_capture(f, ports, "caller", CUT["caller"], caller)
        self.assertFalse(p.returned)
        self.assertIsNone(caller["ret"])
        self.assertTrue(q.returned)
        self.assertEqual(q.writes, p.writes + (Action("tail_release_store", (0x3E901BC4,)),))
        with self.assertRaises(PrefixError):
            _check_capture(f, ports, "release", CUT["release"], dict(pre, pcs=caller["pcs"]))
        for bad in (dict(caller, detail=pre["detail"], events=pre["events"]),
                    dict(caller, marks=pre["marks"]), dict(caller, ret=0)):
            with self.assertRaises(PrefixError):
                _check_capture(f, ports, "caller", CUT["caller"], bad)


@unittest.skipUnless(os.environ.get("W25_ACTUAL") == "1", "opt in to the verified local sandbox")
class ActualInputTests(unittest.TestCase):
    def test_all_paired_cpu_prefixes(self):
        report = actual_inputs()
        self.assertEqual(report["paired_prefixes"], 26)
        self.assertEqual(report["image_prefixes"], 52)
        self.assertEqual(report["cuts"], dict(status=4, table=4, count=4, cursor=4, stat=2, release=4, caller=4))
        for key in ("status_stops_without_read", "pre_release_stops_without_store", "caller_continuations"):
            self.assertEqual(report[key], 8)
        self.assertEqual(report["same_value_release_stores"], 4)
        self.assertIs(report["physical"], False)
        self.assertIs(report["engine_retirement_observed"], False)


if __name__ == "__main__":
    unittest.main()
