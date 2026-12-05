"""Pure RV32 bookkeeping oracle for one ordinary W25 ID return."""

from dataclasses import dataclass
from typing import Literal

ENTRY = 0x84004B96
ACQUIRE, ACQUIRE_LINK, RELEASE = 0x840064B4, 0x84004BAA, 0x8400651C
DESCRIPTOR = 0x3E901BC4
TOTAL, STATS_PTR = 0x3E901BB0, 0x3E901F08
STATS_OFFSET = 0x4C
PRODUCER_OFFSET, LIMIT_OFFSET, TABLE_PTR_OFFSET = 0x7EC, -0x7E8, 0x7DC
_U16, _U32 = 1 << 16, 1 << 32


class FixtureError(ValueError):
    """The snapshot or the explicit preconditions do not describe a supported put."""


class TraceMismatch(ValueError):
    """An independently supplied observation does not match the oracle."""


def _in_range(value: object, stop: int) -> bool:
    return type(value) is int and 0 <= value < stop


@dataclass(frozen=True)
class Region:
    base: int
    data: bytes

    @property
    def end(self) -> int:
        return self.base + len(self.data)


@dataclass(frozen=True)
class Snapshot:
    """Complete bytes of the declared, address-sorted data regions."""

    regions: tuple[Region, ...]

    def __post_init__(self) -> None:
        if type(self.regions) is not tuple:
            raise FixtureError("snapshot regions must be a tuple")
        end = 0
        for region in self.regions:
            if (type(region) is not Region or not _in_range(region.base, _U32)
                    or type(region.data) is not bytes or not region.data):
                raise FixtureError("each region needs an RV32 base and nonempty bytes")
            if region.base < end or region.end > _U32:
                raise FixtureError("regions must be sorted, disjoint and nonwrapping")
            end = region.end

    def covering(self, addr: int, size: int) -> Region:
        for region in self.regions:
            if region.base <= addr and addr + size <= region.end:
                return region
        raise FixtureError(f"unbacked span {addr:#x}+{size:#x}")


@dataclass(frozen=True)
class Ledger:
    """Attested CPU-exclusive IDs and the complete set of occupied pool slots.

    Every in-range slot omitted from live_slots is attested vacant. IDs omitted
    from cpu_exclusive have no implied owner or eligibility for return.
    """

    cpu_exclusive: frozenset[int]
    live_slots: frozenset[int]


@dataclass(frozen=True)
class Fixture:
    before: Snapshot
    gp: int
    a0: int
    caller_link: int
    slot_count: int               # actual backed slots, not the raw limit word
    id_count: int                 # valid ID domain: [0, id_count)
    ledger: Ledger                # no default for ownership or availability


@dataclass(frozen=True)
class Access:
    op: Literal["r", "w"]
    addr: int
    width: int                    # bytes
    value: int                    # unsigned little-endian payload


@dataclass(frozen=True)
class Call:
    """An observed helper entry boundary, not an executed or simulated helper."""

    target: int
    descriptor: int
    link: int


Event = Access | Call


@dataclass(frozen=True)
class Trace:
    before: Snapshot
    events: tuple[Event, ...]
    after: Snapshot


@dataclass(frozen=True)
class Prediction:
    trace: Trace
    ledger_after: Ledger


def _read(image: Snapshot, address: int, width: int) -> Access:
    if not _in_range(address, _U32) or address % width:
        raise FixtureError(f"invalid address for a {width}-byte access: {address:#x}")
    region = image.covering(address, width)
    offset = address - region.base
    value = int.from_bytes(region.data[offset:offset + width], "little")
    return Access("r", address, width, value)


def _apply_expected_writes(image: Snapshot, accesses: tuple[Access, ...]) -> Snapshot:
    changed: dict[int, bytearray] = {}
    for event in accesses:
        if event.op == "w":
            region = image.covering(event.addr, event.width)
            if region.base not in changed:
                changed[region.base] = bytearray(region.data)
            at = event.addr - region.base
            changed[region.base][at:at + event.width] = event.value.to_bytes(event.width, "little")
    return Snapshot(tuple(Region(r.base, bytes(changed[r.base])) if r.base in changed else r
                          for r in image.regions))


def predict(fixture: Fixture) -> Prediction:
    """Derive ordered effects and the entire postimage without consuming a trace."""
    f = fixture
    if type(f) is not Fixture or type(f.before) is not Snapshot:
        raise FixtureError("explicit Fixture and before snapshot required")
    if not all(_in_range(v, _U32) for v in (f.gp, f.a0, f.caller_link)):
        raise FixtureError("gp, a0 and the caller link must be unsigned RV32 values")
    if not f.caller_link or f.caller_link % 2:
        raise FixtureError("a nonzero, halfword-aligned caller link is required")
    if not all(_in_range(n, _U16 + 1) and n > 0 for n in (f.slot_count, f.id_count)):
        raise FixtureError("explicit slot_count and id_count must be in [1, 65536]")
    ledger = f.ledger
    if (type(ledger) is not Ledger or type(ledger.cpu_exclusive) is not frozenset
            or type(ledger.live_slots) is not frozenset):
        raise FixtureError("CPU-exclusive IDs and complete live-slot set must be explicit")
    if not all(_in_range(i, f.id_count) for i in ledger.cpu_exclusive):
        raise FixtureError("CPU-exclusive ID outside the declared ID domain")
    if not all(_in_range(i, f.slot_count) for i in ledger.live_slots):
        raise FixtureError("live slot outside the backed table")
    ticket = f.a0 & 0xFFFF
    if ticket >= f.id_count or ticket not in ledger.cpu_exclusive:
        raise FixtureError("returned ID is out of range or not explicitly CPU-exclusive")

    # Native assembly load order (s2:36-54), not decompiler expression order.
    producer = f.gp + PRODUCER_OFFSET
    fields = ((producer, 2), (f.gp + LIMIT_OFFSET, 4), (f.gp + TABLE_PTR_OFFSET, 4),
              (TOTAL, 4), (STATS_PTR, 4))
    reads = tuple(_read(f.before, addr, size) for addr, size in fields)
    old, raw_limit, table, total, context = (event.value for event in reads)
    step16 = (old + 1) & 0xFFFF
    next_slot = 0 if step16 == raw_limit else step16
    if old >= f.slot_count or next_slot >= f.slot_count:
        raise FixtureError("old or resulting producer is outside the backed table")
    if old in ledger.live_slots:
        raise FixtureError("old producer slot is occupied")
    if table % 2:
        raise FixtureError("table pointer is not halfword-aligned")
    table_end = table + 2 * f.slot_count
    block = f.before.covering(table, 2 * f.slot_count)
    if block.base == table or block.end == table_end:
        raise FixtureError("the table region needs canary bytes on both sides")

    spans = [(addr, addr + size) for addr, size in fields]
    spans += [(block.base, block.end), (DESCRIPTOR, DESCRIPTOR + 4)]
    stats: tuple[Access, ...] = ()
    if context:
        # Require the used prefix of the stats object to have separate backing.
        end = context + STATS_OFFSET + 4
        f.before.covering(context, STATS_OFFSET + 4)
        spans.append((context, end))
        stat = _read(f.before, context + STATS_OFFSET, 4)
        stats = (stat, Access("w", stat.addr, 4, (stat.value + 1) & 0xFFFFFFFF))
    spans.sort()
    if any(end > start for (_, end), (start, _) in zip(spans, spans[1:])):
        raise FixtureError("aliased bookkeeping fields, guarded table, stats or descriptor")

    live_ids: set[int] = set()
    for index in ledger.live_slots:
        offset = table - block.base + 2 * index
        live_id = int.from_bytes(block.data[offset:offset + 2], "little")
        if live_id >= f.id_count or live_id in live_ids or live_id in ledger.cpu_exclusive:
            raise FixtureError("pool ledger has an out-of-range, duplicate or CPU-owned live ID")
        live_ids.add(live_id)

    # No native load of the old slot's bytes. Reads for fixture checks above
    # inspect the preimage, not the native access stream.
    accesses = reads + (
        Access("w", table + 2 * old, 2, ticket),
        Access("w", TOTAL, 4, (total + 1) & 0xFFFFFFFF),
        Access("w", producer, 2, next_slot),
    ) + stats
    trace = Trace(f.before, (Call(ACQUIRE, DESCRIPTOR, ACQUIRE_LINK), *accesses,
                             Call(RELEASE, DESCRIPTOR, f.caller_link)),
                  _apply_expected_writes(f.before, accesses))
    return Prediction(trace, Ledger(ledger.cpu_exclusive - {ticket}, ledger.live_slots | {old}))


def _compare_image(label: str, expected: Snapshot, observed: Snapshot) -> None:
    if type(observed) is not Snapshot or len(observed.regions) != len(expected.regions):
        raise TraceMismatch(f"{label}: snapshot region count or type differs")
    for want, got in zip(expected.regions, observed.regions):
        if (want.base, want.end) != (got.base, got.end):
            raise TraceMismatch(f"{label}: expected region [{want.base:#x}, {want.end:#x}), "
                                f"got [{got.base:#x}, {got.end:#x})")
        if want.data != got.data:
            i = next(i for i, (a, b) in enumerate(zip(want.data, got.data)) if a != b)
            raise TraceMismatch(f"{label}: byte at {want.base + i:#x}: "
                                f"expected {want.data[i]:#04x}, got {got.data[i]:#04x}")


def _typed_event(event: object) -> bool:
    if type(event) is Access:
        return type(event.op) is str and all(type(v) is int
                                            for v in (event.addr, event.width, event.value))
    if type(event) is Call:
        return all(type(v) is int for v in (event.target, event.descriptor, event.link))
    return False


def validate_trace(fixture: Fixture, observed: Trace) -> None:
    """Reject any preimage, ordered trace, or postimage difference; never replay observed writes."""
    expected = predict(fixture).trace
    if type(observed) is not Trace or type(observed.events) is not tuple:
        raise TraceMismatch("a Trace with an ordered event tuple is required")
    _compare_image("before", expected.before, observed.before)
    for i, (want, got) in enumerate(zip(expected.events, observed.events)):
        if not _typed_event(got) or got != want:
            raise TraceMismatch(f"event {i}: expected {want!r}, got {got!r}")
    if len(expected.events) != len(observed.events):
        raise TraceMismatch(f"event count: expected {len(expected.events)}, got {len(observed.events)}")
    _compare_image("after", expected.after, observed.after)
