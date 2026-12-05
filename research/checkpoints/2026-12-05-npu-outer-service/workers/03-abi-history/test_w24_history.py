"""Schema tests only. These invented event records are not Runtime evidence."""
from copy import deepcopy
import json
import unittest
from typing import Any, cast

from w24_history import (ABI_REGS, BODY, FORWARD, POP, PUBLIC, PUBLISH, ROUTE, SCHEMA,
                         Event, Layout, Trace, TraceError, loads, verify)


def sample(layout: Layout) -> Trace:
    caller, sp = 0x80001000, 0x40002000
    outer = PUBLIC if layout == "parent" else BODY
    owner = sp - (96 if layout == "parent" else 80)
    ptr = owner + 47
    initial = [sp, *range(1, len(ABI_REGS))]
    helper_entry = [owner, *initial[1:]]
    events: list[Event] = []

    def add(kind: str, pc: int, **fields: object) -> None:
        # This builder also supplies records to the negative tests below.
        events.append(cast(Event, dict(kind=kind, seq=len(events), pc=pc, **fields)))

    def edge(kind: str, site: int, size: int, pc: int, ra: int, abi: list[int],
             **fields: object) -> None:
        add(kind, pc, transfer=dict(pc=site, size=size, target=pc,
                                    rd=int(kind == "call"), ret=kind == "return"),
            ra=ra, abi=abi.copy(), **fields)

    add("caller", caller, size=4, abi=initial.copy(), args=[0, 1])
    edge("call", caller + 4, 4, PUBLIC, caller + 8, initial,
         name="outer", args=[0, 1], band_before=None)
    if layout == "child":
        for site, dest in ROUTE:
            edge("dispatch", site, 4, dest, caller + 8, initial)
    edge("call", outer + 16, 2, POP, outer + 18, helper_entry,
         name="pop", args=[], band_before=None)
    edge("return", POP + 4, 2, outer + 18, outer + 18, helper_entry,
         name="pop", result=0x10FA, band_after=None)
    edge("call", outer + 32, 4, FORWARD, outer + 36, helper_entry,
         name="forward", args=[0x93000000, 68, 11, 0x46000170, ptr], band_before=0)
    add("stack", FORWARD + 12, op="w", address=ptr, width=1, value=1, sp=owner - 16)
    add("stack", FORWARD + 16, op="r", address=ptr, width=1, value=1, sp=owner - 16)
    edge("return", FORWARD + 24, 2, outer + 36, outer + 36, helper_entry,
         name="forward", result=0, band_after=1)
    edge("call", outer + 44, 4, PUBLISH, outer + 48, helper_entry,
         name="publish", args=[1, 1], band_before=None)
    edge("return", PUBLISH + 20, 2, outer + 48, outer + 48, helper_entry,
         name="publish", result=1, band_after=None)
    edge("return", outer + 68, 2, caller + 8, caller + 8, initial,
         name="outer", result=1, band_after=None)
    return Trace(schema=SCHEMA, layout=layout, stack_floor=sp - 0x1000, events=events)


def record(trace: Trace, kind: str, name: str | None = None) -> dict[str, Any]:
    return next(cast(dict[str, Any], row) for row in trace["events"]
                if row["kind"] == kind and (name is None or row.get("name") == name))


def resequence(trace: Trace) -> None:
    for i, row in enumerate(trace["events"]):
        row["seq"] = i


class HistoryTests(unittest.TestCase):
    def test_clean_layouts(self):
        trace = sample("child")
        a, b = verify(sample("parent")), verify(trace)
        self.assertEqual(a.logical, b.logical)
        self.assertEqual(a.summary["logical_sha256"], b.summary["logical_sha256"])
        self.assertNotEqual(a.summary["trace_sha256"], b.summary["trace_sha256"])
        self.assertNotEqual(a.summary["band_pointer"], b.summary["band_pointer"])
        self.assertEqual((a.summary["dispatches"], b.summary["dispatches"]), (0, 2))
        self.assertEqual(b.summary["calls"], dict(outer=1, pop=1, forward=1, publish=1))
        self.assertEqual(b.summary["returns"], b.summary["calls"])
        self.assertEqual((b.summary["band_reads"], b.summary["band_writes"], b.summary["result"]), (1, 1, 1))
        self.assertEqual(verify(loads(json.dumps(trace, indent=2, sort_keys=True))), b)

    def test_every_proper_prefix(self):
        for layout in ("parent", "child"):
            trace = sample(layout)
            for n in range(len(trace["events"])):
                with self.subTest(layout=layout, prefix=n), self.assertRaises(TraceError):
                    verify(dict(trace, events=trace["events"][:n]))

    def test_link_target_return_site_and_abi_are_independent(self):
        trace = sample("child")
        record(trace, "call", "pop")["transfer"]["target"] += 2
        with self.assertRaisesRegex(TraceError, "observed arrival PC"):
            verify(trace)
        trace = sample("child")
        record(trace, "call", "pop")["ra"] += 2
        with self.assertRaisesRegex(TraceError, "produce the observed ra"):
            verify(trace)
        trace = sample("child")
        done = record(trace, "return", "pop")
        done["pc"] += 2
        done["transfer"]["target"] = done["ra"] = done["pc"]
        with self.assertRaisesRegex(TraceError, "saved real link"):
            verify(trace)
        for field, invalid in (("ret", False), ("pc", PUBLIC)):
            trace = sample("child")
            record(trace, "return", "forward")["transfer"][field] = invalid
            with self.subTest(field=field), self.assertRaisesRegex(TraceError, "executed return"):
                verify(trace)
        for name in ("outer", "pop", "forward", "publish"):
            trace = sample("child")
            record(trace, "return", name)["abi"][-1] ^= 1
            with self.subTest(name=name), self.assertRaisesRegex(TraceError, "callee changed"):
                verify(trace)

    def test_dispatch_must_not_link_or_change_outer_ra(self):
        trace = sample("child")
        record(trace, "dispatch")["transfer"]["rd"] = 1
        with self.assertRaisesRegex(TraceError, "no-link selector edge"):
            verify(trace)
        trace = sample("child")
        record(trace, "dispatch")["ra"] += 4
        with self.assertRaisesRegex(TraceError, "changed outer link"):
            verify(trace)
        trace = sample("child")
        del trace["events"][3]
        resequence(trace)
        with self.assertRaisesRegex(TraceError, "idle outer body"):
            verify(trace)

    def test_band_must_match_actual_cross_frame_byte(self):
        for field, invalid in (("width", 2), ("address", 0x40001FF0), ("sp", 0x40002000), ("value", 2)):
            trace = sample("child")
            record(trace, "stack")[field] = invalid
            with self.subTest(field=field), self.assertRaises(TraceError):
                verify(trace)
        trace = sample("child")
        record(trace, "return", "forward")["band_after"] = 0
        with self.assertRaisesRegex(TraceError, "observed byte"):
            verify(trace)
        trace = sample("child")
        record(trace, "return", "forward")["band_after"] = 0
        trace["events"] = [e for e in trace["events"] if e["kind"] != "stack"]
        resequence(trace)
        with self.assertRaisesRegex(TraceError, "required store"):
            verify(trace)

    def test_duplicate_unmatched_and_repeated(self):
        trace = sample("parent")
        trace["events"].insert(3, deepcopy(trace["events"][2]))  # a second live pop entry
        with self.assertRaisesRegex(TraceError, "sequence number"):
            verify(trace)
        resequence(trace)
        with self.assertRaisesRegex(TraceError, "idle outer body"):
            verify(trace)
        trace = sample("parent")
        trace["events"].insert(4, deepcopy(trace["events"][3]))  # an unmatched pop return
        resequence(trace)
        with self.assertRaisesRegex(TraceError, "unmatched return"):
            verify(trace)
        trace = sample("parent")
        trace["events"][4:4] = deepcopy(trace["events"][2:4])  # a second complete pop
        resequence(trace)
        self.assertEqual(verify(trace).summary["calls"]["pop"], 2)
        trace["events"].append(deepcopy(trace["events"][-1]))
        with self.assertRaisesRegex(TraceError, "after outer return"):
            verify(trace)

    def test_strict_json_types(self):
        trace = sample("parent")
        record(trace, "caller")["args"][0] = True
        with self.assertRaisesRegex(TraceError, "expected integer"):
            verify(trace)
        with self.assertRaisesRegex(TraceError, "duplicate JSON key"):
            loads('{"events": [], "events": []}')
        with self.assertRaises(TraceError):
            loads('{"events": [')


if __name__ == "__main__":
    unittest.main()
