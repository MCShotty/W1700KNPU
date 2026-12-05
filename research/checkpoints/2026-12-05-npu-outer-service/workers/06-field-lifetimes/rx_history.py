"""One descriptor lifecycle contract, with synthetic and CPU-trace projections.

Inputs describe an ordinary invocation on ring 0 or 1. Neither projection
requires memory addresses or executes anything. The two spellings share the
same ordered contract; parse_fixture in rx_history_io validates the trace
fixture and case_from_json accepts the independent five-column fixture format.
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, replace
from itertools import zip_longest
import json
from pathlib import Path
from typing import NamedTuple

SLOTS = RING_SIZE = 1024
READY = 1 << 31
REARM = 0x800
U32 = U32_MAX = NO_ID = (1 << 32) - 1
METADATA_BYTES = METADATA_SIZE = 16
BATCH = BATCH_SIZE = 8
MAX_BUDGET = 128
ROLES = frozenset({"source", "pop", "forward", "put", "publisher", "diagnostic"})
MEMORY_OPS = frozenset({"read", "write"})
OPS = MEMORY_OPS | {"enter", "call", "return"}
Scalar = int | str | None


class HistoryError(ValueError):
    """Malformed fixture or nonconforming event history."""


HistoryFormatError = HistoryError  # Name used by the five-column interface.


class Event(NamedTuple):
    role: str
    op: str
    field: str
    width: int
    value: Scalar | tuple[Scalar, ...]


@dataclass(frozen=True)
class Slot:
    status: int = 0
    buffer_id: int = 0
    metadata: bytes = bytes(METADATA_BYTES)


@dataclass(frozen=True)
class Forward:
    reads: tuple[tuple[int, int], ...]
    result: int = 0
    band_after: int | None = None  # None keeps the previous band byte.


@dataclass(frozen=True)
class Pop:
    replacement_id: int | None  # None is the no-ID result.
    forward: Forward | None = None


@dataclass(frozen=True)
class Case:
    ring: int
    budget: int
    cursor: int
    slots: Mapping[int, Slot] = field(default_factory=dict)
    pops: tuple[Pop, ...] = ()
    stats: tuple[tuple[int, int], tuple[int, int]] = ((0, 0), (0, 0))
    no_id_total: int = 0
    empty_flag: int = 0


@dataclass(frozen=True)
class DataSlot:
    status: int
    data_offset: int
    metadata: bytes


@dataclass(frozen=True)
class Handoff:
    band: int
    result: int
    reads: tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class PopReply:
    id: int
    forward: Handoff | None


@dataclass(frozen=True)
class Fixture:
    """CPU projection fixture, constructed and checked by parse_fixture."""

    ring: int
    start: int
    budget: int
    slots: tuple[DataSlot, ...]  # in probe order, including an explicit empty probe
    ready_stat: int
    no_id_stat: int
    no_id_total: int
    pops: tuple[PopReply, ...]
    band_cursors: tuple[int, int]
    band_masks: tuple[int, int]
    band_widths: tuple[int | None, int | None]


def slot_field(ring, index):
    return f"rx[{ring}].slot[{index}]"


def meta_field(slot, offset):
    return f"{slot}.metadata+0x{offset:02x}"


def event(role, op, field, value=None, width=None):
    """Construct a CPU-projection event. Width and value are omitted if absent."""
    e = dict(role=role, op=op, field=field)
    if width is not None:
        e["width"] = width
    if value is not None:
        e["value"] = value
    return e


def _array(value, label, length=None):
    if not isinstance(value, (list, tuple)) or (length is not None and len(value) != length):
        suffix = "" if length is None else f" of length {length}"
        raise HistoryError(f"{label}: expected an array{suffix}")
    return value


def _uint(value, limit, label):
    if type(value) is not int or not 0 <= value <= limit:
        raise HistoryError(f"{label}: expected an integer in [0, {limit}]")


def _validate_case(case):
    _uint(case.ring, 1, "case.ring")
    _uint(case.budget, U32, "case.budget")
    _uint(case.cursor, SLOTS - 1, "case.cursor")
    _uint(case.empty_flag, U32, "case.empty_flag")
    _uint(case.no_id_total, U32, "case.no_id_total")
    for ring, pair in enumerate(_array(case.stats, "case.stats", 2)):
        for name, value in zip(("attempted", "no_id"), _array(pair, f"case.stats[{ring}]", 2)):
            _uint(value, U32, f"case.stats[{ring}].{name}")
    if not isinstance(case.slots, Mapping):
        raise HistoryError("case.slots: expected a slot-index mapping")
    for index, slot in case.slots.items():
        _uint(index, SLOTS - 1, "case.slots index")
        label = f"case.slots[{index}]"
        if not isinstance(slot, Slot):
            raise HistoryError(f"{label}: expected a Slot")
        _uint(slot.status, U32, label + ".status")
        _uint(slot.buffer_id, 0xffff, label + ".buffer_id")
        if type(slot.metadata) is not bytes or len(slot.metadata) != METADATA_BYTES:
            raise HistoryError(f"{label}.metadata: expected {METADATA_BYTES} bytes")
    pops = _array(case.pops, "case.pops")
    if len(pops) > SLOTS:
        raise HistoryError("case.pops: more replies than ring slots")
    for i, pop in enumerate(pops):
        label = f"case.pops[{i}]"
        if not isinstance(pop, Pop):
            raise HistoryError(f"{label}: expected a Pop")
        if pop.replacement_id is None:
            if pop.forward is not None:
                raise HistoryError(f"{label}: a no-ID result cannot script forward")
            continue
        _uint(pop.replacement_id, 0xffff, label + ".replacement_id")
        handoff = pop.forward
        if not isinstance(handoff, Forward):
            raise HistoryError(f"{label}: allocation needs a Forward script")
        _uint(handoff.result, U32, label + ".forward.result")
        if handoff.band_after is not None:
            _uint(handoff.band_after, 0xff, label + ".forward.band_after")
        reads = _array(handoff.reads, label + ".forward.reads")
        if not reads and handoff.result != NO_ID:
            raise HistoryError(f"{label}: script the successful metadata reads explicitly")
        for j, row in enumerate(reads):
            read_label = f"{label}.forward.reads[{j}] metadata read"
            offset, width = _array(row, read_label, 2)
            _uint(offset, METADATA_BYTES - 1, read_label + " offset")
            if (type(width) is not int or width not in (1, 2, 4)
                    or offset % width or offset + width > METADATA_BYTES):
                raise HistoryError(f"{read_label}: invalid width, alignment or object boundary")


def expected_history(case):
    """Derive ordered effects, independently of the histories being compared.

    Case returns five-column Event tuples. Fixture returns a list of v1 event
    dictionaries. Neither the fixture's slots nor its counters are mutated.
    """
    measured = isinstance(case, Fixture)
    if measured:
        index = case.start
        ready_stat, no_id_stat = case.ready_stat, case.no_id_stat
        band_cursors = list(case.band_cursors)
    else:
        _validate_case(case)
        index = case.cursor
        ready_stat, no_id_stat = case.stats[case.ring]
        slots = dict(case.slots)
        empty = Slot()

    total = case.no_id_total
    ring = case.ring
    root = f"rx[{ring}]" if measured else f"ring[{ring}]"
    source, publisher = ("outer", "publish") if measured else ("source", "publisher")
    cursor = root + (".software_cursor" if measured else ".cursor")
    public = root + (".public_index" if measured else ".published_index")
    ready = root + (".stats.ready" if measured else ".stats.attempted")
    failed = root + ".stats.no_id"
    failed_total = "rx.stats.no_id_total" if measured else "global.no_id_total"
    id_field = "pool.id" if measured else "id"
    invocation = root if measured else "invocation"
    history = []
    band = pending = credited = attempted = 0
    limit = min(case.budget, MAX_BUDGET) or None  # a zero budget is not a zero-attempt call

    def add(role, op, key, value=None, width=0):
        if measured:
            op = {"read": "r", "write": "w"}.get(op, op)
            history.append(event(role, op, key, value, width or None))
        else:
            history.append(Event(role, op, key, width, value))

    def read(key, value):
        add(source, "read", key, value, 4)

    def write(key, value):
        add(source, "write", key, value, 4)

    def publish(last):
        write(public, last)
        if pending != BATCH and not credited:
            return
        if measured:
            port = f"band[{band}]"
            width = case.band_widths[band]
            if width is None:
                raise HistoryError(f"case.band_widths[{band}]: missing width for publication")
            add(publisher, "call", port + ".publish", credited)
            add(publisher, "write", port + ".public_index", band_cursors[band], width)
            add(publisher, "return", port + ".publish")
        else:
            add(publisher, "call", "band", (band, credited))
            add(publisher, "return", "band")

    add(source, "enter", invocation, case.budget if measured else (ring, case.budget))
    read(cursor, index)
    if not measured:
        read(root + ".descriptors_ref", root + ".descriptors")
    while True:
        if measured:
            if attempted >= len(case.slots):
                raise HistoryError("case.slots: schedule ends without a stop (missing explicit slot probe)")
            slot = case.slots[attempted]
        else:
            slot = slots.get(index, empty)
        desc = f"{root}.slot[{index}]"
        read(desc + ".status", slot.status)
        if not slot.status & READY:
            if not measured:
                read("diagnostic.empty_flag", case.empty_flag)
                if case.empty_flag == 1:
                    add("diagnostic", "call", "empty", (150,))
                    add("diagnostic", "return", "empty")
            break
        if attempted >= len(case.pops):
            raise HistoryError(f"case.pops[{attempted}]: missing scripted result for ready {desc} (pop reply)")
        pop = case.pops[attempted]
        attempted += 1
        replacement = (None if pop.id == NO_ID else pop.id) if measured else pop.replacement_id
        if not measured:
            read(root + ".stats_ref", root + ".stats")
        read(ready, ready_stat)
        ready_stat = (ready_stat + 1) & U32
        write(ready, ready_stat)
        if not measured:
            read("pool.ref", "pool")
        old = slot.data_offset if measured else slot.buffer_id
        buffer_field = desc + (".data_address" if measured else ".buffer")
        read(buffer_field, old)
        add("pop", "call", id_field)
        add("pop", "return", id_field, NO_ID if replacement is None else replacement)

        stop = replacement is None
        new = old
        if stop:
            if not measured:
                read(root + ".stats_ref", root + ".stats")
            read(failed_total, total)
            read(failed, no_id_stat)
            no_id_stat = (no_id_stat + 1) & U32
            total = (total + 1) & U32
            write(failed, no_id_stat)
            write(failed_total, total)
        else:
            new = replacement << 11 if measured else replacement
            if new == old:
                raise HistoryError(f"{desc}: replacement ID denotes the existing buffer")
            if not measured:
                read("pool.ref", "pool")
            write(buffer_field, new)
        write(desc + ".status", REARM)
        if not measured:
            slots[index] = replace(slot, status=REARM, buffer_id=new)

        handoff = pop.forward
        if handoff is not None:
            bits = ((old >> 11) & 0xffff) if measured else old
            signed = bits - 0x10000 if bits & 0x8000 else bits
            length = slot.status & 0xffff
            meta = desc + ".metadata"
            if measured:
                target = meta
                args = dict(data_offset=old, length=length, old_id=signed & U32)
            else:
                target = desc
                args = (old, length, signed, meta, "invocation.band_out", band)
            add("forward", "call", target, args)
            for offset, width in handoff.reads:
                value = int.from_bytes(slot.metadata[offset:offset + width], "little")
                add("forward", "read", meta_field(desc, offset), value, width)
            stop = handoff.result == NO_ID
            if measured:
                band = handoff.band
                if not stop:
                    band_cursors[band] = (band_cursors[band] + 1) & case.band_masks[band]
                add("forward", "return", target, dict(result=handoff.result, band=band))
            else:
                if handoff.band_after is not None:
                    band = handoff.band_after
                add("forward", "return", target, (handoff.result, band))
                if stop:
                    add("put", "call", "old_id", (bits,))
                    add("put", "return", "old_id")

        pending += 1
        credited += int(not stop)
        if pending == BATCH:
            publish(index)
            pending = credited = 0
        index = (index + 1) % SLOTS
        if stop or attempted == limit:
            break

    if attempted != len(case.pops):
        raise HistoryError(f"case.pops[{attempted}]: unused scripted result (pop reply after stop)")
    if pending:
        publish((index - 1) % SLOTS)
    write(cursor, index)
    add(source, "return", invocation, int(attempted != 0))
    return history if measured else tuple(history)


def _normalize(rows, side):
    def scalar(value):
        return value is None or type(value) in (int, str)

    result = []
    for index, row in enumerate(_array(rows, side)):
        label = f"{side} event {index}"
        role, op, key, width, value = _array(row, label, 5)
        if type(role) is not str or role not in ROLES or type(op) is not str or op not in OPS:
            raise HistoryError(f"{label}: unknown role or operation")
        if type(key) is not str or not key:
            raise HistoryError(f"{label}: expected a relative field name")
        if type(width) is not int:
            raise HistoryError(f"{label}: width must be an integer")
        if op in MEMORY_OPS:
            if width not in (1, 2, 4):
                raise HistoryError(f"{label}: invalid memory width")
            if type(value) is int:
                _uint(value, (1 << (8 * width)) - 1, label + " value")
            elif type(value) is not str or not value:
                raise HistoryError(f"{label}: expected a word value or symbolic reference")
        elif width != 0:
            raise HistoryError(f"{label}: boundary events have width zero")
        elif isinstance(value, (list, tuple)):
            if not all(scalar(item) for item in value):
                raise HistoryError(f"{label}: expected flat scalar arguments")
            value = tuple(value)
        elif not scalar(value):
            raise HistoryError(f"{label}: expected a scalar or argument array")
        result.append(Event(role, op, key, width, value))
    return tuple(result)


@dataclass(frozen=True)
class Difference:
    index: int
    left_length: int
    right_length: int
    left: Event | None
    right: Event | None


def _first_difference(left, right):
    for i, (a, b) in enumerate(zip_longest(left, right)):
        if a != b:
            return Difference(i, len(left), len(right), a, b)
    return None


@dataclass(frozen=True)
class Report:
    reference_to_candidate: Difference | None
    contract_to_reference: Difference | None
    contract_to_candidate: Difference | None

    @property
    def passed(self):
        return all(delta is None for delta in (self.reference_to_candidate,
                                               self.contract_to_reference, self.contract_to_candidate))

    @property
    def status(self):
        if self.passed:
            return "match"
        check = self.contract_to_reference
        if self.reference_to_candidate is None and check is not None and check.right is None:
            return "incomplete"
        return "mismatch"


def compare(case, reference, candidate):
    """Compare five-column histories pairwise and against the fixture contract."""
    contract = expected_history(case)
    left = _normalize(reference, "reference")
    right = _normalize(candidate, "candidate")
    return Report(_first_difference(left, right), _first_difference(contract, left),
                  _first_difference(contract, right))


def _same(a, b):
    if type(a) is not type(b):  # bool and float are not integer widths or data
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return a == b


def _require_exact(expected, observed, label):
    if type(observed) is not list:
        raise HistoryError(f"{label}: expected a JSON event list")
    end = object()
    for i, (a, b) in enumerate(zip_longest(expected, observed, fillvalue=end)):
        if not _same(a, b):
            left = "<end of history>" if a is end else repr(a)
            right = "<end of history>" if b is end else repr(b)
            raise HistoryError(f"{label}: event[{i}]: expected {left}; observed {right}")


def check_history(fixture, history):
    """Validate a complete v1 history against the fixture."""
    _require_exact(expected_history(fixture), history, "history")


def compare_histories(fixture, reference, candidate):
    """Validate the v1 reference, then require an exact candidate match."""
    _require_exact(expected_history(fixture), reference, "reference")
    _require_exact(reference, candidate, "candidate")


def _object(value, label):
    if type(value) is not dict:
        raise HistoryError(f"{label}: expected an object")
    return value.copy()


def case_from_json(data):
    """Decode the independent five-column fixture schema."""
    spec = _object(data, "case")
    slots = {}
    pops = []
    try:
        for raw in _array(spec.pop("slots", []), "case.slots"):
            row = _object(raw, "case.slots entry")
            index = row.pop("index", None)
            _uint(index, SLOTS - 1, "case.slots index")
            if index in slots:
                raise HistoryError(f"case.slots: duplicate index {index}")
            if "metadata" in row:
                text = row["metadata"]
                if (type(text) is not str or len(text) != 2 * METADATA_BYTES
                        or any(c not in "0123456789abcdefABCDEF" for c in text)):
                    raise HistoryError(f"case.slots[{index}].metadata: expected {2 * METADATA_BYTES} hex digits")
                row["metadata"] = bytes.fromhex(text)
            slots[index] = Slot(**row)
        for raw in _array(spec.pop("pops", []), "case.pops"):
            row = _object(raw, "case.pops entry")
            if row.get("forward") is not None:
                plan = _object(row["forward"], "case.pops forward")
                if "reads" in plan:
                    plan["reads"] = tuple(tuple(_array(p, "metadata read", 2))
                                          for p in _array(plan["reads"], "metadata reads"))
                row["forward"] = Forward(**plan)
            pops.append(Pop(**row))
        if "stats" in spec:
            spec["stats"] = tuple(tuple(_array(pair, "stats entry", 2))
                                  for pair in _array(spec["stats"], "stats"))
        case = Case(slots=slots, pops=tuple(pops), **spec)
    except TypeError as exc:
        raise HistoryError(f"invalid case fields: {exc}") from exc
    _validate_case(case)
    return case


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("case", "reference", "candidate"):
        parser.add_argument(name, type=Path, help=f"local {name} JSON file")
    args = parser.parse_args(argv)
    try:
        case, reference, candidate = (json.loads(p.read_text(encoding="utf-8"))
                                      for p in (args.case, args.reference, args.candidate))
        report = compare(case_from_json(case), reference, candidate)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{parser.prog}: {exc}\n")
    print(json.dumps({"status": report.status, "passed": report.passed, **asdict(report)}, indent=2))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
