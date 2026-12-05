"""W27 offline snapshot audit. No firmware, trace, or device I/O.

Pass immutable little-endian byte blocks keyed by their start addresses, and an
independently supplied set of CPU-held secondary IDs. The snapshots must bracket
one ordinary public return in an otherwise quiescent fixture. Success proves a
net byte transition in the covered blocks, not execution, ownership, store
width/order, or absence of accesses with no net effect.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

N, R = 0x4000, 0x7000              # secondary ring (s1), regular fixture limit (s2/s3)
LOW, HIGH = 0x46240000, 0x46280000  # s2 software fixture placements
PREFIX, SUFFIX, GUARD = 0x100, 0xf00, 0x20
RAM, RAM_BYTES = 0x3e900000, 0x5000  # s2 span; base inferred from s2/s4 descriptor
SECONDARY_CONSUMER = RAM + 0x1ba4   # s2 SCON
REGULAR_LIMIT = 1049627584          # s3 capacity cell
STATS_PTR, STAT_OFFSET = 0x3e901f08, 0x18  # s1/s4
STAT_PREFIX, STAT_BYTES = 0x10, 0x80       # audit envelope, not a native struct size
MASK32 = (1 << 32) - 1


@dataclass(frozen=True)
class Layout:
    """Regular cell addresses and gp come from the fixture/capture manifest.

    stats_base names the reserved stats object even when the pointer is null.
    Capture the entire CPU span plus both guarded table allocations, and, if
    outside CPU RAM, the envelope returned by stats_capture.
    """
    gp: int
    regular_table_ptr: int
    regular_consumer: int
    regular_producer: int
    regular_total: int
    stats_base: int
    swapped: bool = False

    @property
    def secondary(self) -> int:
        return (HIGH if self.swapped else LOW) + PREFIX

    @property
    def regular(self) -> int:
        return (LOW if self.swapped else HIGH) + PREFIX

    @property
    def stats_capture(self) -> tuple[int, int]:
        start = self.stats_base - STAT_PREFIX
        if RAM <= start and start + STAT_BYTES <= RAM + RAM_BYTES:
            return RAM, RAM_BYTES
        return start, STAT_BYTES


@dataclass(frozen=True)
class Result:
    slot_address: int
    producers: tuple[int, int]
    totals: tuple[int, int]
    stats: tuple[int, int] | None
    secondary_residents: tuple[int, int]
    regular_residents: int
    checked_bytes: int


class ValidationError(ValueError):
    pass


def _need(ok, reason):
    if not ok:
        raise ValidationError(reason)


def _disjoint(ranges, what):
    spans = sorted(ranges)
    _need(all(0 <= lo < hi <= 1 << 32 for lo, hi in spans), f"{what}: invalid address range")
    _need(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), f"{what}: overlap")


def _regions(l):
    _need(isinstance(l, Layout) and type(l.swapped) is bool, "invalid layout")
    cells = ((l.gp, 4), (l.regular_table_ptr, 4), (l.regular_consumer, 2),
             (l.regular_producer, 2), (l.regular_total, 4), (l.stats_base, 4))
    _need(all(type(a) is int and 0 < a <= MASK32 and a % w == 0 for a, w in cells),
          "layout: non-address or unaligned field")
    regions = {"secondary window": (l.secondary - PREFIX, PREFIX + 2*N + SUFFIX),
               "regular window": (l.regular - PREFIX, PREFIX + 2*R + SUFFIX),
               "CPU window": (RAM, RAM_BYTES)}
    if l.stats_capture[0] != RAM or l.stats_capture[1] != RAM_BYTES:
        regions["stats window"] = l.stats_capture
    _disjoint(((a, a+n) for a, n in regions.values()), "capture windows")

    fields = cells[1:-1] + ((l.gp+0x7e0, 4), (l.gp+0x7d8, 2), (l.gp+0x7e4, 4),
                             (SECONDARY_CONSUMER, 2), (REGULAR_LIMIT, 4), (STATS_PTR, 4))
    _need(all(RAM + 4 <= a and a+w <= RAM + RAM_BYTES - 4 for a, w in fields),
          "layout: cell lacks CPU coverage or neighbors")
    stat_start = l.stats_base - STAT_PREFIX
    _disjoint([(a, a+w) for a, w in fields] + [(stat_start, stat_start + STAT_BYTES)],
              "CPU cells/stats envelope")
    return regions


def _snapshot(image, regions, phase):
    _need(isinstance(image, Mapping), f"{phase}: expected address-to-bytes mapping")
    image = dict(image)
    _need(set(image) == {a for a, _ in regions.values()}, f"{phase}: wrong block inventory")
    for label, (a, n) in regions.items():
        _need(type(image[a]) is bytes and len(image[a]) == n, f"{phase}: incomplete {label}")
    return image


def _u(block, offset, width):
    return int.from_bytes(block[offset:offset+width], "little")


def _residents(block, n, c, p, name, *, needs_room=False):
    _need(0 <= c < n and 0 <= p < n, f"{name}: cursor outside table")
    used = (p-c) % n
    # Do not infer empty/full from equal cursors (s2 index-fill reset clears both).
    _need(used != 0, f"{name}: equal cursors do not establish inventory")
    if needs_room:
        _need(used < n-1, "secondary fixture has no room for a distinct next cursor")
    # All of [c,p) is resident, including the final held-back slot.
    ids = tuple(_u(block, PREFIX + 2*((c+i) % n), 2) for i in range(used))
    _need(all(v < n for v in ids), f"{name}: out-of-range resident ID")
    _need(len(set(ids)) == used, f"{name}: duplicate resident ID")
    return ids


def evaluate(layout: Layout, before, after, *, ticket: int, cpu_held) -> Result:
    """Validate a distinct-cursor guarded fixture or raise ValidationError.

    Only window bytes are examined. Stale slots are not members of the resident
    inventory. A distinct preimage at the target slot is required to demonstrate
    a changed halfword; a same-value store cannot be established by this audit.
    """
    l = layout
    regions = _regions(l)
    before, after = (_snapshot(x, regions, phase)
                     for x, phase in ((before, "before"), (after, "after")))
    _need(type(ticket) is int and 0 <= ticket < N, "ticket is outside the secondary ID domain")
    _need(isinstance(cpu_held, (set, frozenset)), "provide an explicit CPU-held set")
    held = frozenset(cpu_held)
    _need(all(type(v) is int and 0 <= v < N for v in held), "invalid CPU-held inventory")
    _need(ticket in held, "ticket is not attested CPU-held")

    sb, rb = l.secondary - PREFIX, l.regular - PREFIX
    for name, base, n, marker in (("secondary", sb, N, 0xa5), ("regular", rb, R, 0x5a)):
        block, end = before[base], PREFIX + 2*n
        canary = bytes([marker]) * GUARD
        _need(block[PREFIX-GUARD:PREFIX] == canary and block[end:end+GUARD] == canary,
              f"{name}: damaged baseline guard")

    def cpu(addr, width):
        return _u(before[RAM], addr-RAM, width)

    _need(cpu(l.gp+0x7e0, 4) == l.secondary, "secondary table pointer disagrees with layout")
    _need(cpu(l.regular_table_ptr, 4) == l.regular, "regular table pointer disagrees with layout")
    _need(cpu(REGULAR_LIMIT, 4) == R, "regular capacity disagrees with layout")
    ptr = cpu(STATS_PTR, 4)
    _need(ptr in (0, l.stats_base), "stats pointer does not select the reserved object or null")
    producer, consumer = cpu(l.gp+0x7d8, 2), cpu(SECONDARY_CONSUMER, 2)
    sec = _residents(before[sb], N, consumer, producer, "secondary", needs_room=True)
    reg = _residents(before[rb], R, cpu(l.regular_consumer, 2), cpu(l.regular_producer, 2), "regular")
    _need(ticket not in sec, "ticket is already secondary-resident (held-back included)")
    _need(held.isdisjoint(sec), "CPU-held set overlaps secondary residents")

    # Final values from the native SH/SW/optional SW/SH in s4:47–63.
    slot = l.secondary + 2*producer
    _need(_u(before[sb], slot-sb, 2) != ticket, "target halfword already equals ticket")
    next_producer = (producer + 1) % N
    total = cpu(l.gp+0x7e4, 4)
    totals = (total, (total+1) & MASK32)
    updates = [(sb, slot, 2, ticket), (RAM, l.gp+0x7e4, 4, totals[1]),
               (RAM, l.gp+0x7d8, 2, next_producer)]
    stats = None
    if ptr:
        home = l.stats_capture[0]
        addr = ptr + STAT_OFFSET
        value = _u(before[home], addr-home, 4)
        stats = (value, (value+1) & MASK32)
        updates.append((home, addr, 4, stats[1]))

    expected = {base: bytearray(block) for base, block in before.items()}
    for base, addr, width, value in updates:
        offset = addr - base
        expected[base][offset:offset+width] = value.to_bytes(width, "little")
    for label, (base, _) in regions.items():
        if after[base] != expected[base]:
            i = next(i for i, (a, b) in enumerate(zip(after[base], expected[base])) if a != b)
            raise ValidationError(f"{label}: unexpected byte at {base+i:#010x} "
                                  f"(got {after[base][i]:02x}, want {expected[base][i]:02x})")

    sec_after = _residents(after[sb], N, consumer, next_producer, "secondary result")
    _need(sec_after == sec + (ticket,), "secondary resident inventory is not one append")
    return Result(slot, (producer, next_producer), totals, stats, (len(sec), len(sec_after)),
                  len(reg), sum(n for _, n in regions.values()))
