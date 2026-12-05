"""Offline byte-snapshot oracle for the ordinary W27 secondary return.

s1:3,5 scopes this to an already CPU-held ID and the normal data path.
s2:37-63 fixes the access order; the s3 regular return is not a reference.

Snapshots map unsigned RV32 addresses to bytes (little endian). The caller
asserts ownership and supplies all resident slot indices, including held-back
slots. Free-slot bytes may be stale. Capture the entire table and at least
one adjacent canary byte on each side. Declare captured sibling regions and
any extra canaries in `protected`, as (address, byte_count) spans forbidden
to stores. Only snapshot bytes are modeled, not ownership, frames or locks.
"""

from collections.abc import Mapping
from itertools import zip_longest

_CAPACITY = 0x4000
_SPACE = 1 << 32
_MASK = _SPACE - 1
_STATS_PTR = 0x3E901F08


def _uint(value, limit):
    return type(value) is int and 0 <= value < limit


def _copy_snapshot(snapshot):
    if not isinstance(snapshot, Mapping):
        raise ValueError("a snapshot must map addresses to bytes")
    image = dict(snapshot)
    if any(not _uint(a, _SPACE) or not _uint(b, 256) for a, b in image.items()):
        raise ValueError("invalid address or byte in snapshot")
    return image


def _span(image, address, size, alignment=1):
    if (not _uint(address, _SPACE) or type(size) is not int
            or not 0 < size <= _SPACE - address or address % alignment):
        raise ValueError("invalid or misaligned snapshot span")
    end = address + size
    if any(a not in image for a in range(address, end)):
        raise ValueError(f"unmapped snapshot span [{address:#x}, {end:#x})")
    return address, end


def _value(image, address, width):
    return int.from_bytes(bytes(image[address + i] for i in range(width)), "little")


def predict_return(before, gp, held_id, *, resident_slots, protected=()):
    """Return (effects, detached final byte map) without changing the input.

    Each effect is ('load' or 'store', address, width in bytes, unsigned value).
    Fixture validation reads are not part of the ordered public data effects.
    """
    if not _uint(gp, _SPACE) or not _uint(held_id, _CAPACITY):
        raise ValueError("invalid gp or CPU-held ID")
    image = _copy_snapshot(before)
    effects = []

    def load(address, width):
        _span(image, address, width, width)
        value = _value(image, address, width)
        effects.append(("load", address, width, value))
        return value

    def store(address, width, value):
        image.update(enumerate(value.to_bytes(width, "little"), address))
        effects.append(("store", address, width, value))

    table_at, cursor_at, total_at = ((gp + off) & _MASK for off in (0x7E0, 0x7D8, 0x7E4))
    table = load(table_at, 4)                 # s2:37
    cursor = load(cursor_at, 2)               # s2:39
    total = load(total_at, 4)                 # s2:40
    stats_ptr = load(_STATS_PTR, 4)           # s2:45 (even when null)

    if cursor >= _CAPACITY or table % 2:
        raise ValueError("invalid secondary cursor or table alignment")
    slot = table + 2 * cursor
    layout = [_span(image, table - 1, 2 * _CAPACITY + 2),
              (table_at, table_at + 4), (cursor_at, cursor_at + 2),
              (total_at, total_at + 4), (_STATS_PTR, _STATS_PTR + 4)]
    destinations = [(slot, slot + 2), (total_at, total_at + 4), (cursor_at, cursor_at + 2)]
    stat_at = ((stats_ptr + 0x18) & _MASK) if stats_ptr else None
    if stat_at is not None:
        stat_span = _span(image, stat_at, 4, 4)
        layout.append(stat_span)
        destinations.append(stat_span)
    layout.sort()  # Validate disjoint fixture regions, not effect order.
    if any(end > start for (_, end), (start, _) in zip(layout, layout[1:])):
        raise ValueError("aliased secondary fixture regions")
    for address, size in protected:
        start, end = _span(image, address, size)
        if any(start < hi and lo < end for lo, hi in destinations):
            raise ValueError("secondary store would touch a protected span")
    for index in resident_slots:
        if not _uint(index, _CAPACITY):
            raise ValueError("invalid resident slot index")
        if index == cursor or _value(image, table + 2 * index, 2) == held_id:
            raise ValueError("occupied cursor or returned ID already resident")

    store(slot, 2, held_id)                  # s2:47
    store(total_at, 4, (total + 1) & _MASK)   # s2:50
    if stat_at is not None:                  # s2:52-55
        store(stat_at, 4, (load(stat_at, 4) + 1) & _MASK)
    next_cursor = cursor + 1
    store(cursor_at, 2, 0 if next_cursor == _CAPACITY else next_cursor)  # s2:56-63
    return tuple(effects), image


def verify_return(before, gp, held_id, record, *, resident_slots, protected=(),
                  observed_after=None):
    """Return the successor only on an exact ordered match; otherwise raise.

    Record rows may be tuples or lists with the four fields above. If supplied,
    observed_after must cover exactly the same bytes and match the entire
    predicted image, including untouched regions. No input is written even on
    a late mismatch: the supplied record is never applied to memory.
    """
    effects, after = predict_return(before, gp, held_id, resident_slots=resident_slots,
                                    protected=protected)
    for i, (want, got) in enumerate(zip_longest(effects, record)):
        if (want is None or type(got) not in (tuple, list) or len(got) != 4
                or type(got[0]) is not str or any(type(x) is not int for x in got[1:])
                or tuple(got) != want):
            raise ValueError(f"effect {i}: expected {want!r}, got {got!r}")
    if observed_after is not None and _copy_snapshot(observed_after) != after:
        raise ValueError("final snapshot differs in bytes or coverage")
    return after
