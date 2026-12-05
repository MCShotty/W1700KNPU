"""Passive handoff checks for isolated, healthy, CPU-owned fixture memory.

A Trace is one memory incarnation and one bound snapshot reader, not an owner
name supplied with each record. The reader and event collector are trusted.
No code in this module executes guest operations or observes external devices.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from hashlib import sha256
from struct import pack, unpack_from
from types import MappingProxyType
from typing import Callable

U32 = 0xFFFFFFFF
BOOT_ENTRY, REINIT_ENTRY = 0x84004E76, 0x84004E1C
LOCK_A, LOCK_B = 0x3E901BA8, 0x3E901B9C
HALFWORDS = MappingProxyType({"secondary": 0x4000, "regular": 0x7000, "scratch": 0x7000})
POINTER_SLOTS = ("gp+0x7e0", "gp+0x7dc", "0x3e90469c")
SECONDARY_CURSOR_SLOTS = ("0x3e901ba4", "gp+0x7d8")
REGULAR_CURSOR_SLOTS = ("0x3e901bb4", "gp+0x7ec")
MAX_CPU_OPS = 96
_ROLES = tuple(HALFWORDS)
_CPU = ("put", "pop")
_LOOP_ROLES = {"secondary_fill": "secondary", "regular_fill": "regular", "scratch_clear": "scratch"}
_INDEX = {role: pack(f"<{HALFWORDS[role]}H", *range(HALFWORDS[role]))
          for role in ("secondary", "regular")}
_ZERO = bytes(2 * HALFWORDS["scratch"])
_ANY_WORD = object()
Event = tuple[str | int, ...]


class EvidenceError(ValueError):
    """Malformed evidence, contradictory phase, or out-of-scope trace."""


def _need(ok: bool, message: str) -> None:
    if not ok:
        raise EvidenceError(message)


def _uint(value: object, maximum: int = U32) -> bool:
    return type(value) is int and 0 <= value <= maximum


@dataclass(frozen=True, slots=True)
class Region:
    role: str
    base: int
    data: bytes | None = field(repr=False)  # None = unavailable, not an empty buffer


@dataclass(frozen=True, slots=True)
class Frame:
    regions: tuple[Region, ...]
    secondary_ptr: int                 # observed at gp+0x7e0
    regular_ptr: int                   # observed at gp+0x7dc
    scratch_ptr: int                   # observed at 0x3e90469c
    aux_1d: int                        # opaque word at 0x3e901bc0, not another span
    secondary_cursors: tuple[int, int]  # fixed-address, then gp-relative
    regular_cursors: tuple[int, int]    # fixed-address, then gp-relative
    cpu_idle: bool | None = None        # annotation; not a continuity or drain witness


@dataclass(frozen=True, slots=True, eq=False)
class Phase:
    _owner: Trace = field(repr=False)
    ordinal: int
    kind: str
    ticket: int | None
    before: Frame
    after: Frame | None
    events: tuple[Event, ...]


def _pointers(frame: Frame) -> tuple[int, int, int]:
    return frame.secondary_ptr, frame.regular_ptr, frame.scratch_ptr


def _frame(frame: Frame) -> Frame:
    _need(type(frame) is Frame, "reader must supply a Frame")
    _need(type(frame.regions) is tuple and len(frame.regions) == 3, "expected three role regions")
    by_role = {}
    for row in frame.regions:
        _need(type(row) is Region and type(row.role) is str and row.role in HALFWORDS,
              "unknown region role")
        _need(row.role not in by_role, "duplicate region role")
        size = 2 * HALFWORDS[row.role]
        _need(_uint(row.base) and row.base != 0 and row.base % 2 == 0
              and row.base + size <= U32, f"bad {row.role} span")
        _need(row.data is None or (type(row.data) is bytes and len(row.data) == size),
              f"{row.role}: need immutable bytes of exactly {size} bytes, or None")
        by_role[row.role] = row
    spans = sorted((r.base, r.base + 2 * HALFWORDS[r.role]) for r in by_role.values())
    _need(all(prev[1] <= nxt[0] for prev, nxt in zip(spans, spans[1:])), "role spans overlap")
    _need(all(_uint(p) for p in (*_pointers(frame), frame.aux_1d)), "bad pointer-slot word")
    for pair in (frame.secondary_cursors, frame.regular_cursors):
        _need(type(pair) is tuple and len(pair) == 2 and all(_uint(i, 0xFFFF) for i in pair),
              "need two separate halfword cursor pairs")
    _need(frame.cpu_idle is None or type(frame.cpu_idle) is bool, "bad CPU idle annotation")
    _need(frame.scratch_ptr == by_role["scratch"].base, "nonzero resident scratch slot must match its span")
    return replace(frame, regions=tuple(by_role[role] for role in _ROLES))


def _bind(frame: Frame, *, boot_entry: bool = False) -> None:
    for row, actual, slot in zip(frame.regions, _pointers(frame), POINTER_SLOTS):
        unpublished = boot_entry and row.role != "scratch" and actual == 0
        _need(actual == row.base or unpublished, f"{row.role} pointer does not match {slot}")


def _events(events: tuple[Event, ...]) -> None:
    _need(type(events) is tuple and len(events) <= 9, "expected at most nine milestone events")
    for row in events:
        _need(type(row) is tuple and 1 <= len(row) <= 5 and type(row[0]) is str
              and 1 <= len(row[0]) <= 24 and all(_uint(word) for word in row[1:]),
              "bad milestone event")


def _fill(tag: str, region: Region) -> Event:
    count = HALFWORDS[region.role]
    event = (tag, region.base, count, region.base + 2 * count)
    return event if tag == "scratch_clear" else (*event, count)


def _cpu_plan(phase: Phase):
    """Independent s4 FIFO oracle; do not derive capacity from fill length."""
    frame = phase.before
    table = frame.regions[1]
    limit, ci = phase._owner._limit, phase._owner._ci
    c, p = frame.regular_cursors[ci], frame.regular_cursors[1 - ci]
    _need(c < limit and p < limit, "regular cursor outside configured limit")
    resident = 1 + (p - c - 1) % limit
    data = table.data
    held = None
    if data is not None:
        held = {unpack_from("<H", data, 2 * ((c + k) % limit))[0] for k in range(resident)}
        _need(len(held) == resident and max(held) < limit, "invalid resident CPU ID set")
    if phase.kind == "put":
        ticket = phase.ticket
        _need(resident < limit and (held is None or ticket not in held),
              "put would overwrite a resident slot or return an unowned ID")
        events = (("put", ticket), ("regular_store", table.base, p, ticket), ("return", 0))
        if data is not None:
            data = data[:2 * p] + pack("<H", ticket) + data[2 * p + 2:]
        p, delta = (p + 1) % limit, 1
    elif resident > 1:
        value = _ANY_WORD if data is None else unpack_from("<H", data, 2 * c)[0]
        events = (("pop",), ("regular_read", table.base, c, value), ("return", value))
        c, delta = (c + 1) % limit, -1
    else:
        events = (("pop",), ("return", U32))
        delta = 0
    cursors = (c, p) if ci == 0 else (p, c)
    return events, cursors, data, resident, resident + delta


def _verify(phase: Phase) -> tuple[bool, dict | None]:
    b, a = phase.before, phase.after
    secondary, regular, scratch = b.regions
    sec_after, reg_after = b.secondary_cursors, b.regular_cursors
    want = tuple(r.data for r in b.regions)
    fifo = None
    if phase.kind == "boot":
        expected = (("entry", BOOT_ENTRY), ("get", 0x8A, secondary.base),
                    _fill("secondary_fill", secondary), ("get", 0x12, regular.base),
                    _fill("regular_fill", regular), ("resident_read", scratch.base),
                    _fill("scratch_clear", scratch), ("get", 0x1D, _ANY_WORD), ("return", 0))
        sec_after = reg_after = (0, 0)
        want = (_INDEX["secondary"], _INDEX["regular"], _ZERO)
    elif phase.kind == "reinit":
        expected = (("entry", REINIT_ENTRY), ("acquired", LOCK_A), ("acquired", LOCK_B),
                    ("secondary_load", secondary.base), _fill("secondary_fill", secondary),
                    ("released", LOCK_A), ("tail_release", LOCK_B), ("return",))
        sec_after = (0, 0)
        want = (_INDEX["secondary"], regular.data, scratch.data)
    else:
        expected, reg_after, data, n_before, n_after = _cpu_plan(phase)
        want = (secondary.data, data, scratch.data)
        fifo = {"before": {"resident": n_before, "readable": n_before - 1}, "after": None}

    _need(len(phase.events) <= len(expected), "extra milestone events")
    for i, (seen, exp) in enumerate(zip(phase.events, expected)):
        _need(len(seen) == len(exp) and all(y is _ANY_WORD or x == y for x, y in zip(seen, exp)),
              f"{phase.kind} milestone {i}: expected {exp[0]} with matching role, order and values")
    completed = len(phase.events) == len(expected)  # all protocols end at the observed caller return
    if a is not None:
        _need(tuple(r.base for r in b.regions) == tuple(r.base for r in a.regions),
              "role bases changed within the phase")
    if completed and a is not None:
        _bind(a)
        if phase.kind == "boot":
            _need(a.aux_1d == phase.events[-2][2], "0x1d result was not published")
        else:
            _need(_pointers(a) == _pointers(b) and a.aux_1d == b.aux_1d,
                  "pointer slots changed outside boot")
        _need(a.secondary_cursors == sec_after, "secondary cursor effect mismatch")
        _need(a.regular_cursors == reg_after, "regular cursor effect mismatch")
        for row, data in zip(a.regions, want):
            _need(row.data is None or data is None or row.data == data, f"{row.role} byte effect mismatch")
        if fifo is not None:
            fifo["after"] = {"resident": n_after, "readable": n_after - 1}
    return completed, fifo


class Trace:
    """One bounded, serial recording of an isolated CPU-owned memory incarnation.

    Bind read_frame once. Call begin at the actual entry and end at the original
    caller return (or an earlier passive stop). Never rebind the reader, refill
    memory between linked spans, reuse a Trace for another run, or omit steps.
    Use seal() before any unobserved activity; a sealed trace cannot resume.
    """
    __slots__ = ("_label", "_read_frame", "_limit", "_ci", "_rows", "_pending", "_sealed", "_cpu_ops")

    def __init__(self, label: str, read_frame: Callable[[], Frame], *,
                 regular_limit: int | None = None, regular_consumer: str | None = None):
        _need(type(label) is str and 1 <= len(label) <= 96 and callable(read_frame), "bad trace reader or label")
        _need((regular_limit is None and regular_consumer is None) or
              (_uint(regular_limit, HALFWORDS["regular"]) and regular_limit >= 2
               and type(regular_consumer) is str and regular_consumer in REGULAR_CURSOR_SLOTS),
              "for CPU operations supply a configured limit and an explicit regular consumer slot")
        self._label, self._read_frame = label, read_frame
        self._limit = regular_limit
        self._ci = None if regular_consumer is None else REGULAR_CURSOR_SLOTS.index(regular_consumer)
        self._rows: list[Phase] = []
        self._pending = None
        self._sealed = False
        self._cpu_ops = 0

    def begin(self, kind: str, *, ticket: int | None = None) -> None:
        _need(not self._sealed and self._pending is None, "trace is sealed or a phase is already open")
        _need(type(kind) is str and kind in ("boot", "reinit", *_CPU), "unknown phase kind")
        if kind == "boot":
            _need(not self._rows, "boot is allowed only as the first phase")
        if kind == "reinit":
            _need(not self._rows or (len(self._rows) == 1 and self._rows[0].kind == "boot"),
                  "reinit is only for fresh pre-use memory")
        if kind in _CPU:
            _need(self._limit is not None and self._cpu_ops < MAX_CPU_OPS, "CPU limit missing or phase budget exceeded")
        if kind == "put":
            _need(_uint(ticket, self._limit - 1), "put needs an in-range CPU ID")
        else:
            _need(ticket is None, "only put takes an ID")
        self._sealed = True  # fail closed if acquisition/validation of evidence fails
        before = _frame(self._read_frame())
        _bind(before, boot_entry=kind == "boot")
        self._pending = (kind, ticket, before)
        self._sealed = False

    def end(self, events: tuple[Event, ...], *, capture_after: bool = True) -> Phase:
        _need(self._pending is not None and not self._sealed, "no open phase")
        kind, ticket, before = self._pending
        self._pending = None
        self._sealed = True
        _need(type(capture_after) is bool, "bad capture flag")
        _events(events)
        after = _frame(self._read_frame()) if capture_after else None
        phase = Phase(self, len(self._rows), kind, ticket, before, after, events)
        completed, _ = _verify(phase)
        self._rows.append(phase)
        self._cpu_ops += kind in _CPU
        self._sealed = not completed
        return phase

    def seal(self) -> None:
        """Stop using this trace. End any open phase (possibly partial) first."""
        _need(self._pending is None, "record the passive stop before sealing an open phase")
        self._sealed = True


def _has_bytes(frame: Frame | None) -> bool:
    return frame is not None and all(r.data is not None for r in frame.regions)


def _words(frame: Frame) -> tuple[int, ...]:
    return (*_pointers(frame), frame.aux_1d, *frame.secondary_cursors, *frame.regular_cursors)


def _same_state(a: Frame | None, b: Frame | None) -> bool | None:
    if not (_has_bytes(a) and _has_bytes(b)):
        return None
    # Metadata and every halfword, not the digest, determine boundary equality.
    return _words(a) == _words(b) and a.regions == b.regions


def _frame_report(frame: Frame | None) -> dict | None:
    if frame is None:
        return None
    whole = sha256(b"w26-frame/v1\0" + pack("<4I4H", *_words(frame))) if _has_bytes(frame) else None
    regions = {}
    for r, slot, ptr in zip(frame.regions, POINTER_SLOTS, _pointers(frame)):
        regions[r.role] = {"base": r.base, "slot": slot, "pointer": ptr, "halfwords": HALFWORDS[r.role],
                           "sha256": sha256(r.data).hexdigest() if r.data is not None else None}
        if whole is not None:
            whole.update(r.role.encode("ascii") + b"\0" + pack("<II", r.base, len(r.data)))
            whole.update(r.data)
    return {"regions": regions, "aux_1d": frame.aux_1d, "cpu_idle": frame.cpu_idle,
            "cursors": {"secondary": dict(zip(SECONDARY_CURSOR_SLOTS, frame.secondary_cursors)),
                        "regular": dict(zip(REGULAR_CURSOR_SLOTS, frame.regular_cursors))},
            "state_sha256": whole.hexdigest() if whole is not None else None}


def phase_report(phase: Phase) -> dict:
    """JSON-ready audit of one issued phase; not by itself a join certificate."""
    _need(type(phase) is Phase and type(phase._owner) is Trace, "expected an issued phase")
    owner = phase._owner
    _need(_uint(phase.ordinal) and phase.ordinal < len(owner._rows)
          and owner._rows[phase.ordinal] is phase, "phase was not issued by its owner")
    complete, fifo = _verify(phase)
    has_bytes = _has_bytes(phase.before) and _has_bytes(phase.after)
    loops = {}
    for event in phase.events:
        if event[0] in _LOOP_ROLES:
            _, base, stores, end, *index = event
            loops[_LOOP_ROLES[event[0]]] = {"stores": stores, "base": base, "end": end,
                                            "cursor_halfwords": (end - base) // 2,
                                            "index_end": index[0] if index else None}
    return {"trace_label": owner._label, "ordinal": phase.ordinal, "kind": phase.kind,
            "completed": complete, "has_bytes": has_bytes, "verified": complete and has_bytes,
            "regular_limit": owner._limit,
            "regular_consumer": None if owner._ci is None else REGULAR_CURSOR_SLOTS[owner._ci],
            "regular_fifo": fifo, "loops": loops, "events": phase.events,
            "before": _frame_report(phase.before), "after": _frame_report(phase.after),
            "external_drain": "not_assessed"}


def check_handoff(boot: Phase, *following: Phase) -> dict:
    """Check boot -> [fresh reinit] -> [ordinary serial put/pop ...].

    A composed result is a checked prefix, not a claim about unobserved code,
    independent datasets, external drain, or subsequent lifecycle safety.
    """
    _need(len(following) <= MAX_CPU_OPS + 1, "handoff exceeds phase budget")
    phases = (boot, *following)
    reports = [phase_report(p) for p in phases]
    _need(boot.kind == "boot" and all(p.kind in _CPU or (i == 0 and p.kind == "reinit")
                                     for i, p in enumerate(following)), "invalid handoff order")
    _need(sum(p.kind in _CPU for p in following) <= MAX_CPU_OPS, "handoff exceeds CPU budget")
    groups = {}
    reasons = [] if following else ["no_successor"]
    for i, (p, report) in enumerate(zip(phases, reports)):
        report["owner_group"] = groups.setdefault(p._owner, len(groups))
        if not report["completed"]:
            reasons.append(f"phase[{i}]:completion_absent")
        if not report["has_bytes"]:
            reasons.append(f"phase[{i}]:snapshot_bytes_missing")
    edges = []
    for i, (left, right) in enumerate(zip(phases, following)):
        same_owner = left._owner is right._owner
        consecutive = same_owner and left.ordinal + 1 == right.ordinal
        exact = _same_state(left.after, right.before)
        edges.append({"same_owner": same_owner, "consecutive": consecutive, "exact_state_equal": exact})
        if not same_owner:
            reasons.append(f"edge[{i}]:different_owner")
        elif not consecutive:
            reasons.append(f"edge[{i}]:not_consecutive")
        elif exact is False:
            reasons.append(f"edge[{i}]:boundary_mismatch")
    if len(groups) > 1:
        status = "independent"
    elif any(not r["completed"] for r in reports):
        status = "incomplete"
    elif reasons:
        status = "unproven"
    else:
        status = "composed"
    return {"schema": "w26-handoff/v1", "scope": "offline-serial-cpu-only", "status": status,
            "external_drain": "not_assessed", "reasons": reasons, "phases": reports, "edges": edges}
