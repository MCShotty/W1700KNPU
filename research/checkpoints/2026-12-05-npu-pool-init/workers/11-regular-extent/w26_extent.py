"""Offline fixture and trace auditor for one regular CPU ID return (s2/s3).

Addresses are labels in two bounded byte arrays, not endpoints. This module
never executes the boot builder, the return routine, or a lock helper.
"""

from dataclasses import dataclass
from itertools import zip_longest

INIT_ENTRIES = 0x7000
INIT_BYTES = 2 * INIT_ENTRIES
U16, U32 = 0xffff, 0xffffffff
RAM, GP = 0x3e900000, 0x3e9013a8
RAM_BYTES = 0x5000
TABLE, GUARD = 0x46240000, 128  # synthetic storage label and lead guard
TABLE_BYTES = (2 * GUARD + INIT_BYTES + 4095) & ~4095
TAB, PROD, LIMIT = GP + 0x7dc, GP + 0x7ec, GP - 0x7e8
CONS, COUNT, PTR = RAM + 0x1bb4, RAM + 0x1bb0, RAM + 0x1f08
STATS = RAM + 0x4000  # synthetic optional-stat block, not a discovered pointer
STAT_OFF = 0x4c
_INDEX_FILL = b"".join(i.to_bytes(2, "little") for i in range(INIT_ENTRIES))

Event = tuple[str, int, int, int]  # operation, address label, width, unsigned bits
ByteChange = tuple[int, int, int]  # address label, before byte, after byte


def _integer(name, value, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise ValueError(f"{name} must be an integer in [{lo:#x}, {hi:#x}]")


@dataclass(frozen=True)
class Snapshot:
    """Complete immutable SRAM and guarded-table projections for the audit."""

    ram: bytes
    table: bytes
    table_base: int = TABLE

    def __post_init__(self):
        if (type(self.ram) is not bytes or len(self.ram) != RAM_BYTES or
                type(self.table) is not bytes or len(self.table) != TABLE_BYTES):
            raise ValueError("expected exact immutable SRAM and guarded-table windows")
        _integer("table storage label", self.table_base, 0, U32 + 1 - TABLE_BYTES)
        if (self.table_base % 2 or
                self.table_base < RAM + RAM_BYTES and RAM < self.table_base + TABLE_BYTES):
            raise ValueError("table storage must be aligned and disjoint from SRAM")

    @property
    def table_at(self):
        return self.table_base + GUARD

    @classmethod
    def from_regions(cls, regions, *, table_base=TABLE):
        """Project the two exact windows from an offline address->bytes mapping."""
        return cls(regions[RAM], regions[table_base], table_base)

    def _offset(self, addr, width):
        if type(addr) is not int or type(width) is not int or width not in (2, 4) or addr % width:
            raise ValueError("expected an aligned halfword or word access")
        if RAM <= addr <= RAM + RAM_BYTES - width:
            return 0, addr - RAM
        if self.table_base <= addr <= self.table_base + TABLE_BYTES - width:
            return 1, addr - self.table_base
        raise ValueError(f"access outside the fixture windows: {addr:#x}")

    def read(self, addr, width):
        region, off = self._offset(addr, width)
        return int.from_bytes((self.ram, self.table)[region][off:off + width], "little")


def _with_writes(before, writes):
    buffers = (bytearray(before.ram), bytearray(before.table))
    for addr, width, value in writes:
        region, off = before._offset(addr, width)
        _integer("store bits", value, 0, (1 << (width * 8)) - 1)
        buffers[region][off:off + width] = value.to_bytes(width, "little")
    return Snapshot(bytes(buffers[0]), bytes(buffers[1]), before.table_base)


def _require_index_fill(image):
    if not isinstance(image, Snapshot) or image.read(TAB, 4) != image.table_at:
        raise ValueError("gp+0x7dc does not bind this guarded regular table")
    if image.table[GUARD:GUARD + INIT_BYTES] != _INDEX_FILL:
        raise ValueError("regular table is not the complete 0x7000-halfword index fill")


def synthetic_boot(*, limit, table_base=TABLE):
    """Construct just the regular post-init projection, with an explicit limit."""
    _integer("synthetic limit", limit, 2, INIT_ENTRIES)
    image = Snapshot(b"\x6d" * RAM_BYTES,
                     b"\xa5" * GUARD + _INDEX_FILL + b"\x5a" * (TABLE_BYTES - GUARD - INIT_BYTES),
                     table_base)
    return _with_writes(image, ((TAB, 4, image.table_at), (LIMIT, 4, limit),
                                (PROD, 2, 0), (CONS, 2, 0)))


@dataclass(frozen=True)
class Case:
    """One prepared CPU-owned input. Inactive slots can contain stale IDs."""

    before: Snapshot
    raw_a0: int

    def __post_init__(self):
        _require_index_fill(self.before)
        _integer("raw a0", self.raw_a0, 0, U32)
        n = self.before.read(LIMIT, 4)
        _integer("fixture limit", n, 2, INIT_ENTRIES)
        old, consumer = self.before.read(PROD, 2), self.before.read(CONS, 2)
        if not (old < n and consumer < n) or old == consumer:
            raise ValueError("cursors do not define a nonempty resident span with room for a put")
        if self.before.read(PTR, 4) not in (0, STATS):
            raise ValueError("optional stats must be null or the synthetic stats block")
        # W25 convention: resident span includes the extra, not-yet-readable word.
        # Index fill makes the resident words equal their slot indices.
        ticket = self.raw_a0 & U16
        if ticket >= n or (ticket - consumer) % n < (old - consumer) % n:
            raise ValueError("low halfword is not an exclusively CPU-held synthetic ID")


def prepare_fresh_cpu(boot, *, limit, consumer, available, raw_a0, stats,
                      total=U32, stat=U32):
    """Seed a detached pre-use fixture; the caller supplies fresh provenance.

    Keep the boot table (including guards) and limit word unmodified. The
    limit argument is a scenario requirement checked against the full word.
    """
    _require_index_fill(boot)
    if boot.read(PROD, 2) or boot.read(CONS, 2):
        raise ValueError("boot projection must have both regular cursors zero")
    _integer("fixture limit", limit, 2, INIT_ENTRIES)
    if boot.read(LIMIT, 4) != limit:
        raise ValueError("full limit word does not match the requested fixture limit")
    _integer("consumer", consumer, 0, limit - 1)
    _integer("available", available, 0, limit - 2)
    if type(stats) is not bool:
        raise ValueError("stats must be a bool")
    before = _with_writes(boot, ((CONS, 2, consumer),
                                 (PROD, 2, (consumer + available + 1) % limit),
                                 (COUNT, 4, total), (PTR, 4, STATS if stats else 0),
                                 (STATS + STAT_OFF, 4, stat)))
    return Case(before, raw_a0)


def edge_cases(boot):
    """Four independent full-extent scenarios, each requiring a 0x7000 limit word."""
    return {
        (slot, stats): prepare_fresh_cpu(boot, limit=0x7000, consumer=old - 4,
                                        available=3, raw_a0=0xa5c36fff, stats=stats)
        for slot, old in (("penultimate", 0x6ffe), ("last", 0x6fff))
        for stats in (False, True)
    }


def byte_changes(before, after):
    """Exact byte deltas over both whole windows (including guards and padding)."""
    if before.table_base != after.table_base:
        raise ValueError("snapshot layouts differ")
    return tuple((base + i, a, b)
                 for base, left, right in ((RAM, before.ram, after.ram),
                                            (before.table_base, before.table, after.table))
                 for i, (a, b) in enumerate(zip(left, right)) if a != b)


@dataclass(frozen=True)
class Effect:
    events: tuple[Event, ...]
    after: Snapshot
    changes: tuple[ByteChange, ...]


def predict(case: Case) -> Effect:
    """Predict the post-acquire, pre-release data body, not synchronization."""
    before = case.before
    events = [("r", addr, width, before.read(addr, width))
              for addr, width in ((PROD, 2), (LIMIT, 4), (TAB, 4), (COUNT, 4), (PTR, 4))]
    old, limit, table, total, ptr = (row[3] for row in events)
    n = (old + 1) & U16
    events += [("w", table + 2 * old, 2, case.raw_a0 & U16),
               ("w", COUNT, 4, (total + 1) & U32),
               ("w", PROD, 2, 0 if n == limit else n)]
    if ptr:
        addr = ptr + STAT_OFF  # disjoint from all preceding stores
        value = before.read(addr, 4)
        events += [("r", addr, 4, value), ("w", addr, 4, (value + 1) & U32)]
    after = _with_writes(before, (row[1:] for row in events if row[0] == "w"))
    return Effect(tuple(events), after, byte_changes(before, after))


class AuditError(ValueError):
    """A supplied observation differs from the fixture or prediction."""


def audit(case: Case, *, raw_a0, before: Snapshot, after: Snapshot, events):
    """Compare supplied body observations to a prediction. Return observed deltas.

    Events must be the complete ordered non-stack body accesses, not a list
    filtered by expected data addresses. Use unsigned bits of the access width.
    """
    if type(raw_a0) is not int or raw_a0 != case.raw_a0:
        raise AuditError("observed public a0 differs from the case")
    if before != case.before:
        raise AuditError("observed before snapshot differs from the prepared case")
    if not isinstance(after, Snapshot) or after.table_base != before.table_base:
        raise AuditError("observed after snapshot has a different layout")
    expected = predict(case)
    if not isinstance(events, (list, tuple)) or len(events) != len(expected.events):
        raise AuditError(f"expected exactly {len(expected.events)} body accesses")
    for i, (row, want) in enumerate(zip(events, expected.events)):
        if (not isinstance(row, (list, tuple)) or len(row) != 4 or
                type(row[0]) is not str or any(type(v) is not int for v in row[1:])):
            raise AuditError(f"access {i}: expected (op, address, width, unsigned bits)")
        if tuple(row) != want:
            raise AuditError(f"access {i}: got {tuple(row)!r}, expected {want!r}")
    observed = byte_changes(before, after)
    if observed != expected.changes:
        for actual, want in zip_longest(observed, expected.changes):
            if actual != want:
                raise AuditError(f"snapshot byte delta: got {actual!r}, expected {want!r}")
    return observed
