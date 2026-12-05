"""Offline checker for the memory effects of one ordinary ID return."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass


Snapshot = Mapping[int, bytes]
Write = tuple[str, int, int, int]  # ('w', byte address, size in bytes, unsigned value)
_U32_END = 1 << 32
_STATS_OFFSET = 0x4C


class StateError(ValueError):
    """The fixture or a capture does not satisfy the return contract."""


@dataclass(frozen=True)
class Layout:
    """Byte addresses of the control fields, not their contents."""

    limit: int
    table_ptr: int
    producer: int
    consumer: int
    total: int
    stats_ptr: int


@dataclass(frozen=True)
class Ownership:
    """Fixture attestation of a CPU-held ticket and a reserved return slot."""

    ticket: int
    reserved_slot: int
    owner: str
    evidence: str


@dataclass(frozen=True)
class Fixture:
    layout: Layout
    raw_id: int  # caller's RV32 argument, before acquire
    ownership: Ownership


@dataclass(frozen=True)
class Run:
    before: Snapshot
    after: Snapshot
    writes: Sequence[Write]


def _uint(value, bits, where):
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise StateError(f"{where}: expected an unsigned {bits}-bit integer")
    return value


def _span(addr, size, align, where):
    _uint(addr, 32, where)
    if addr % align or addr + size > _U32_END:
        raise StateError(f"{where}: unaligned or out-of-range span {addr:#x}+{size}")


def _disjoint(regions, where):
    spans = sorted((addr, addr + size, name) for name, addr, size in regions)
    for (_, end, left), (start, _, right) in zip(spans, spans[1:]):
        if end > start:
            raise StateError(f"{where}: overlapping spans {left} and {right}")


def _snapshot(raw, where):
    if not isinstance(raw, Mapping) or not raw:
        raise StateError(f"{where}: expected a nonempty address-to-bytes mapping")
    result = {}
    for addr, data in raw.items():
        if type(data) is not bytes or not data:
            raise StateError(f"{where}: every span needs nonempty immutable bytes")
        _span(addr, len(data), 1, where)
        result[addr] = data
    _disjoint(((f"{a:#x}", a, len(b)) for a, b in result.items()), where)
    return result


def _locate(snapshot, addr, size, where):
    for base, data in snapshot.items():
        offset = addr - base
        if 0 <= offset and offset + size <= len(data):
            return base, offset
    raise StateError(f"{where}: need {addr:#x}+{size} within one captured span")


def _load(snapshot, addr, size):
    base, offset = _locate(snapshot, addr, size, "before")
    return int.from_bytes(snapshot[base][offset:offset + size], "little")


def _require(snapshot, name, addr, size, align):
    _span(addr, size, align, name)
    _locate(snapshot, addr, size, f"before.{name}")
    return name, addr, size


def _same(expected, captured, where):
    if expected.keys() != captured.keys():
        raise StateError(f"{where}: snapshot span bases differ")
    for base, data in expected.items():
        other = captured[base]
        if len(other) != len(data):
            raise StateError(f"{where}: snapshot span length differs at {base:#x}")
        if other != data:
            at = next(i for i, (a, b) in enumerate(zip(data, other)) if a != b)
            raise StateError(
                f"{where}: byte {base + at:#x}: expected {data[at]:#04x}, got {other[at]:#04x}"
            )


def _expected_writes(fixture, before):
    ticket = _uint(fixture.raw_id, 32, "fixture.raw_id") & 0xFFFF
    proof = fixture.ownership
    if (not isinstance(proof, Ownership) or proof.owner != "cpu"
            or not isinstance(proof.evidence, str) or not proof.evidence.strip()):
        raise StateError("ownership: need positive fixture evidence for a CPU-held ticket")
    if _uint(proof.ticket, 16, "ownership.ticket") != ticket:
        raise StateError("ownership: ticket does not match the truncated argument")
    reserved = _uint(proof.reserved_slot, 16, "ownership.reserved_slot")

    layout = fixture.layout
    fields = [
        _require(before, name, addr, size, size)
        for name, addr, size in (
            ("limit", layout.limit, 4),
            ("table_ptr", layout.table_ptr, 4),
            ("producer_word", layout.producer, 4),  # includes untouched upper half
            ("consumer", layout.consumer, 2),
            ("total", layout.total, 4),
            ("stats_ptr", layout.stats_ptr, 4),
        )
    ]
    limit = _load(before, layout.limit, 4)
    old = _load(before, layout.producer, 2)
    if not (1 <= limit <= (1 << 16) and old < limit):
        raise StateError("before: need a bounded table and an in-range old producer")
    if reserved != old:
        raise StateError("ownership: reserved slot does not match the old producer")

    table = _load(before, layout.table_ptr, 4)
    fields.append(_require(before, "guarded_table", table - 2, 2 * (limit + 2), 2))
    context = _load(before, layout.stats_ptr, 4)
    if context:
        counter = context + _STATS_OFFSET
        fields.append(_require(before, "stats_counter", counter, 4, 4))
    _disjoint(fields, "layout")

    next16 = (old + 1) & 0xFFFF
    producer = 0 if next16 == limit else next16
    result = [
        ("w", table + 2 * old, 2, ticket),
        ("w", layout.total, 4, (_load(before, layout.total, 4) + 1) % _U32_END),
        ("w", layout.producer, 2, producer),
    ]
    if context:
        result.append(("w", counter, 4, (_load(before, counter, 4) + 1) % _U32_END))
    return result


def _check_run(label, run, before, expected):
    observed = run.writes
    if not isinstance(observed, (list, tuple)):
        raise StateError(f"{label}.writes: expected a list or tuple of store events")
    if len(observed) != len(expected):
        raise StateError(
            f"{label}.writes: expected {len(expected)} architectural stores, got {len(observed)}"
        )
    replay = before.copy()
    for i, (event, want) in enumerate(zip(observed, expected)):
        where = f"{label}.writes[{i}]"
        if not isinstance(event, (list, tuple)) or len(event) != 4 or event[0] != "w":
            raise StateError(f"{where}: expected ('w', address, size, value)")
        _, addr, size, value = event
        _uint(addr, 32, where)
        if type(size) is not int or size not in (1, 2, 4):
            raise StateError(f"{where}: invalid store size")
        _uint(value, 8 * size, where)
        if tuple(event) != want:
            raise StateError(f"{where}: expected {want!r}, got {tuple(event)!r}")
        base, at = _locate(replay, addr, size, where)
        data = replay[base]
        replay[base] = data[:at] + value.to_bytes(size, "little") + data[at + size:]
    where = f"{label}.after"
    _same(replay, _snapshot(run.after, where), where)


def check(fixture: Fixture, parent: Run, candidate: Run) -> None:
    """Accept by returning None; raise StateError on an invalid fixture or capture."""
    if not isinstance(fixture, Fixture) or not isinstance(fixture.layout, Layout):
        raise StateError("expected a Fixture with a Layout")
    if not isinstance(parent, Run) or not isinstance(candidate, Run):
        raise StateError("expected two Run captures")
    first = _snapshot(parent.before, "parent.before")
    second = _snapshot(candidate.before, "candidate.before")
    _same(first, second, "candidate.before")
    expected = _expected_writes(fixture, first)
    _check_run("parent", parent, first, expected)
    _check_run("candidate", candidate, second, expected)
