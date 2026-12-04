#!/usr/bin/env python3
"""Offline verifier for one reduced RV32 allocator trace. Never executes a PC."""

import argparse
from dataclasses import dataclass
import json
import sys
from typing import Optional

ENTRY, RESUME, FALLBACK, FALLBACK_RETURN = 0x84005200, 0x84005204, 0x84004FF8, 0x8400521C
ENTRY_SYMBOL = {"selected": "npu_emulation_allocator_startup_dispatch", "retail": "FUN_ram_84005200"}
STARTUP, CALLBACK = "npu_emulation_startup_allocate", "npu_emulation_callback_allocate"
CORE = "npu_allocator_allocate"
STARTUP_STOPS = frozenset(("npu_emulation_allocator_startup_hold", "npu_emulation_idle_irq_window"))
CHECKED = frozenset((0x84005A34, 0x84004ECA, 0x84004EEE, 0x84004F2C,
                     0x8400B932, 0x8400A376, 0x8400BAB8, 0x8400148A))
CALLBACKS = frozenset((0x8400A3AE, 0x8400A39A))
COLD_TEST_IDS = frozenset((0x89, 0x8A, 0x12, 0x1D, 0x84, 0x85, 1))  # s6:125-128, not COLD_TYPES
BRIDGE_ID = 0x81  # s6:331-354; no (ID, RA) pair for it in the catalogue

MASK = 0xFFFFFFFF
SRAM, FAIL = 0x3E800000, 0x3E878000
MAX_EVENTS, MAX_ROWS, MAX_BYTES = 8, 256, 65536  # verifier budgets, not firmware limits
SCHEMA = "allocator-binding/v1"
# path -> (definition table base, fallback a1 if any, fixed branch PC if any)
TABLES = {
    "dynamic-low": (0x8401CFC8, 1, None),
    "dynamic-high": (0x8401B224, 0, None),
    "fixed-low": (0x8401CF70, None, 0x84005234),
    "fixed-high": (0x8401B20C, None, 0x84005272),
}


class Rejected(ValueError):
    """Malformed, mixed, or contradicted evidence; not an unknown result."""


class _Prefix(Exception):
    pass


def _need(condition, message):
    if not condition:
        raise Rejected(message)


def _uint(value, bits=32):
    return type(value) is int and 0 <= value < 1 << bits


def native_path(kind):
    """s3: signed RV32 comparison first, then the unsigned range tests."""
    _need(_uint(kind), "ID must be a uint32")
    if kind <= 0x80 or kind >= 0x80000000:
        return "dynamic-low"
    if kind <= 0xFF:
        return "dynamic-high"
    if kind <= 0x180:
        return "fixed-low"
    return "fixed-high"


@dataclass(frozen=True)
class NativeSnapshot:
    """Independent synthetic material, never decoded from the trace.

    rows are 8-byte records decoded as (u16 ID, u8 at +2, u32 at +4),
    including a terminal sentinel. None means unavailable, not empty.
    For 4ff8, offset and the ordered (u16 ID, u32 pointer) cache describe the
    pre-call state; len(cache) is the count. No modifications are made.
    """
    base: int
    rows: Optional[tuple] = None
    offset: Optional[int] = None
    cache: tuple = ()


@dataclass(frozen=True)
class CheckedOK:
    """Out-of-band synthetic success fixture, not a model of the checked core."""
    ra: int
    kind: int
    role: str
    sram_offset: int


def _native_value(kind, path, ref):
    """Predict *raw* a0 (4ff8 for dynamic, 5200 for fixed), or None."""
    if ref is None:
        return None, "no independent table/state reference"
    base, selector, _ = TABLES[path]
    _need(type(ref) is NativeSnapshot and _uint(ref.base) and ref.base == base,
          "reference does not bind the native table for this path")
    rows, offset, cache = ref.rows, ref.offset, ref.cache
    if rows is not None:
        _need(type(rows) is tuple and (2 if path == "fixed-high" else 1) <= len(rows) <= MAX_ROWS,
              "bad table snapshot size")
        for i, row in enumerate(rows):
            _need(type(row) is tuple and len(row) == 3 and _uint(row[0], 16)
                  and _uint(row[1], 8) and _uint(row[2]), "bad table row")
            if not (path == "fixed-high" and i == 0):
                _need((row[0] == 0xFFFF) == (i == len(rows) - 1),
                      "table snapshot needs exactly one terminal sentinel")

    _need(type(cache) is tuple and len(cache) <= MAX_ROWS, "bad cache snapshot size")
    if selector is None or offset is None:
        _need(offset is None and not cache, "unexpected dynamic state for this reference")
        if selector is not None:
            return None, "missing fallback pre-state"
    else:
        _need(_uint(offset), "bad fallback offset")
        for row in cache:
            _need(type(row) is tuple and len(row) == 2 and _uint(row[0], 16) and _uint(row[1]),
                  "bad cache row")
        # s4 checks both limits before reuse. Cache keys are lhu, not masked a0.
        if offset >= FAIL - SRAM and len(cache) >= 100:
            return FAIL, "fallback capacity stop"
        for tag, pointer in cache:
            if tag == kind:
                return pointer, "fallback cache hit"
        if kind > 0xFFFF:
            return 0, "full-width ID cannot match a fallback definition"

    if rows is None:
        return None, "missing definition table"
    for i, (tag, flag, word) in enumerate(rows):
        if path == "fixed-high" and i == 0:
            tag = 0x181  # s3: first tag immediate; first stored halfword is not fetched
        if tag == 0xFFFF:
            break
        if tag == kind:
            if selector is None:
                return word, "fixed table hit"
            # s4: flag 1 rounds to 16, 0 to 32, other values do not round.
            alignment = 16 if flag == 1 else 32 if flag == 0 else 1
            start = (SRAM + ((offset + alignment - 1) & -alignment)) & MASK
            if offset != 0 and start > FAIL - 2:
                return FAIL, "fallback aligned start exceeds limit"
            return start, "fallback definition hit"
    return 0, "definition miss"


_FIELDS = {
    "entry": ("pc", "symbol", "ra", "a0"),
    "tail": ("symbol", "ra", "a0", "a1"),
    "resume": ("pc", "ra", "a0", "a4"),
    "fallback": ("pc", "ra", "a0", "a1"),
    "fallback-return": ("pc", "a0"),
    "fixed": ("pc",),
    "core-result": ("symbol", "a0", "a1"),
    "stop": ("symbol",),
    "return": ("pc", "a0"),
}


class _Tape:
    def __init__(self, trace):
        _need(type(trace) is dict and set(trace) == {"schema", "events"}
              and trace["schema"] == SCHEMA, "expected allocator-binding/v1 trace only")
        self.events = trace["events"]
        _need(type(self.events) is list and 1 <= len(self.events) <= MAX_EVENTS, "bad event count")
        for event in self.events:
            _need(type(event) is dict and type(event.get("op")) is str and event["op"] in _FIELDS,
                  "unrecognized event")
            fields = _FIELDS[event["op"]]
            _need(set(event) == {"op", *fields}, "extra or missing fields in " + event["op"])
            for field in fields:
                _need(type(event[field]) is str if field == "symbol" else _uint(event[field]),
                      "invalid " + field + " in " + event["op"])
        self.pos = 0

    def peek(self):
        return self.events[self.pos]["op"] if self.pos < len(self.events) else None

    def take(self, op, **expected):
        seen = self.peek()
        if seen is None:
            raise _Prefix(op)
        _need(seen == op, "expected " + op + ", saw " + seen)
        event = self.events[self.pos]
        for key, value in expected.items():
            _need(event[key] == value, "unexpected " + op + " " + key)
        self.pos += 1
        return event

    def finish(self):
        _need(self.peek() is None, "events after terminal observation")


def _startup_evidence(kind, ra):
    notes = []
    if ra == 0x84005A34:
        notes.append("control-word caller in core0 success mutation (s6:429-431); ID not given")
    if kind in COLD_TEST_IDS:
        notes.append("ID in capacity seed/target (s6:125-128,470-472), not an ID-to-RA binding")
    if kind == BRIDGE_ID:
        notes.append("hart7 bridge oracle ID (s6:331-354); exact bridge RA not given")
    return notes or ["reviewed startup RA (s5); no specific case for this ID in scope"]


def verify(trace, selection="selected", *, reference=None):
    """Check one invocation; only a policy-controlled caller may set reference.

    'verified' means the projected path and returned a0 match this model.
    A valid prefix/unresolved outcome is distinct from a Rejected trace.
    """
    _need(type(selection) is str and selection in ENTRY_SYMBOL, "bad selection policy")
    tape = _Tape(trace)
    entry = tape.take("entry", pc=ENTRY, symbol=ENTRY_SYMBOL[selection])
    kind, ra = entry["a0"], entry["ra"]
    _need(ra != 0 and ra % 2 == 0, "expected a nonzero halfword-aligned return PC")
    lane = ("retail-native" if selection == "retail" else
            "checked-callback" if ra in CALLBACKS else
            "checked-startup" if ra in CHECKED else "selected-native-passthrough")
    report = dict(selection=selection, entry=ENTRY, entry_symbol=entry["symbol"],
                  lane=lane, id=kind, ra=ra, status="unknown", expected_a0=None)
    expected, raw, reason = None, None, "no independent expectation"
    path = None
    raw_options = None
    if lane == "checked-startup":
        report["role_evidence"] = _startup_evidence(kind, ra)
        if reference is not None:
            _need(type(reference) is CheckedOK and _uint(reference.ra) and _uint(reference.kind)
                  and (reference.ra, reference.kind) == (ra, kind)
                  and ((reference.role == "hart7-bridge" and kind == BRIDGE_ID)
                       or (reference.role == "core0-cold-test" and kind in COLD_TEST_IDS))
                  and _uint(reference.sram_offset) and reference.sram_offset < FAIL - SRAM,
                  "checked fixture does not bind this RA/ID/role and SRAM offset")
            expected = SRAM + reference.sram_offset
            reason = "checked success fixture and pointer handoff"
            report["fixture_role"] = reference.role
        else:
            reason = "checked pointer handoff only; no independent pointer expectation"
    elif lane == "checked-callback":
        _need(reference is None, "no callback pointer reference supported")
        report["role_evidence"] = ["callback RA (s5); supported callback IDs and results not supplied"]
        reason = "callback implementation and pointer contract not established"
    else:
        path = native_path(kind)
        base, selector, fixed_pc = TABLES[path]
        report.update(native_path=path, table_base=base, selector=selector)
        raw, reason = _native_value(kind, path, reference)
        if selector is None and kind >= 0xFFFF:
            raw, reason = 0, "fixed ID cannot match an lhu key or the implicit 0x181"
        if selector is not None and raw is None and kind > 0xFFFF:
            # Neither cache nor definition matches; the only other result is capacity.
            raw_options = (0, FAIL)
            expected, reason = 0, "full-width fallback ID: miss or capacity, both public NULL"
        elif raw is not None:
            expected = 0 if selector is not None and raw == FAIL else raw
        if selector is not None:
            report["expected_fallback_a0"] = raw
            if raw_options is not None:
                report["allowed_fallback_a0"] = raw_options
    report["expected_a0"] = expected
    report["basis"] = "catalogue" if reference is None else "catalogue + trusted synthetic reference"

    try:
        core = inner = None
        if path is not None:
            tape.take("resume", pc=RESUME, ra=ra, a0=kind, a4=0x80)
            if selector is not None:
                tape.take("fallback", pc=FALLBACK, ra=FALLBACK_RETURN, a0=kind, a1=selector)
                inner = tape.take("fallback-return", pc=FALLBACK_RETURN)["a0"]
                _need(raw is None or inner == raw, "wrong raw 4ff8 a0")
                _need(raw_options is None or inner in raw_options, "impossible raw 4ff8 a0 for this ID")
                report["observed_fallback_a0"] = inner
            else:
                tape.take("fixed", pc=fixed_pc)
        else:
            tail = STARTUP if lane == "checked-startup" else CALLBACK
            tape.take("tail", symbol=tail, ra=ra, a0=kind, a1=ra)
            if lane == "checked-startup":
                if tape.peek() == "core-result":
                    core = tape.take("core-result", symbol=CORE)
                if tape.peek() == "stop":
                    boundary = tape.take("stop")["symbol"]
                    _need(boundary in STARTUP_STOPS, "unknown startup stop")
                    tape.finish()
                    report.update(status="bounded-stop", stop=boundary, expected_a0=None,
                                  reason="no caller return in this window; stop semantics not proved")
                    return report
        observed = tape.take("return", pc=ra)["a0"]
        tape.finish()
        if inner is not None:
            _need(observed == (0 if inner == FAIL else inner), "5200 did not normalize 4ff8 a0")
        if lane == "checked-startup":
            _need(core is not None and core["a0"] == 0, "startup returned without a checked OK")
            _need(observed == core["a1"] and SRAM <= observed < FAIL,
                  "startup a0 is not the checked core's SRAM pointer")
    except _Prefix as end:
        report["reason"] = "bounded prefix before " + str(end)
        return report

    _need(expected is None or observed == expected, "wrong public 5200 a0")
    report.update(observed_a0=observed, reason=reason,
                  status="verified" if expected is not None else "unknown")
    return report


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        _need(key not in obj, "duplicate JSON member")
        obj[key] = value
    return obj


def read_trace(stream):
    data = stream.read(MAX_BYTES + 1)
    _need(len(data) <= MAX_BYTES, "trace exceeds byte budget")
    return json.loads(data, object_pairs_hook=_unique)


# Made-up data; the chosen bridge RA is not asserted for any actual build.
_DEMOS = {
    "dynamic-low": NativeSnapshot(0x8401CFC8, ((1, 1, 0x30), (0xFFFF, 0, 0)), 0x11),
    "bridge-ok": CheckedOK(0x8400148A, BRIDGE_ID, "hart7-bridge", 0x40),
}


def main(argv=None, stream=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selection", choices=tuple(ENTRY_SYMBOL), default="selected",
                        help="selected by default; retail is offline comparison only")
    parser.add_argument("--demo", choices=tuple(_DEMOS), help="use a named synthetic reference")
    args = parser.parse_args(argv)
    try:
        trace = read_trace(sys.stdin.buffer if stream is None else stream)
        result = verify(trace, args.selection, reference=_DEMOS.get(args.demo))
    except (ValueError, RecursionError) as error:
        print(json.dumps(dict(status="rejected", reason=str(error))))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
