"""Authored good snapshot pairs and independent offline mutations for W27.

No event lists or replay. Neither builder nor fault generator calls evaluate.
The gp, regular cell addresses and stats object's location below are synthetic.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

import pool_isolation as p


@dataclass(frozen=True)
class Case:
    layout: p.Layout
    before: dict[int, bytes]
    after: dict[int, bytes]
    ticket: int
    cpu_held: frozenset[int]


def _locate(image, address, width):
    base = next(a for a, data in image.items() if a <= address <= a+len(data)-width)
    return base, address-base


def value_at(image, address, width):
    base, i = _locate(image, address, width)
    return int.from_bytes(image[base][i:i+width], "little")


def with_value(image, address, width, value):
    """Copy a synthetic snapshot, replacing just the addressed bytes."""
    base, i = _locate(image, address, width)
    block = image[base]
    return {**image, base: block[:i] + value.to_bytes(width, "little") + block[i+width:]}


def _table(n, mul, bias, guard, padding, c, residents):
    payload = [(mul*i+bias) % n for i in range(n)]
    for i, token in enumerate(residents):
        payload[(c+i) % n] = token
    return (bytes([padding]) * (p.PREFIX-p.GUARD) + bytes([guard])*p.GUARD
            + b"".join(v.to_bytes(2, "little") for v in payload)
            + bytes([guard])*p.GUARD + bytes([padding])*(p.SUFFIX-p.GUARD))


def make_case(*, swapped=False, stats=True, wrap=False, external_stats=False):
    """A positive distinct-cursor pair, with an explicit CPU-held ticket."""
    ram = p.RAM
    l = p.Layout(ram+0x1000, ram+0x300, ram+0x310, ram+0x314, ram+0x318,
                 0x46300210 if external_stats else ram+0x2400, swapped)
    sprod, next_prod = (0x3fff, 0) if wrap else (2, 3)
    scon, rcon, rprod = (sprod-4) % p.N, p.R-3, 1
    ticket, also_held = 0x3fff, 0x3f00
    total, next_total = (0xffffffff, 0) if wrap else (0x12345678, 0x12345679)
    stat, next_stat = (0x10203040, 0x10203041) if wrap else (0xffffffff, 0)
    home, nstats = l.stats_capture
    before = {
        ram: bytes(range(256)) * (p.RAM_BYTES // 256),
        l.secondary-p.PREFIX: _table(p.N, 13, 37, 0xa5, 0xc3, scon, (7, 0x1331, 0x2567, 0x155b)),
        l.regular-p.PREFIX: _table(p.R, 17, 0x474, 0x5a, 0x3c, rcon, (9, 0x4000, 0x3fff, 0x6fff)),
    }
    if external_stats:
        before[home] = bytes(range(nstats))
    for a, w, v in ((l.gp+0x7e0, 4, l.secondary), (l.gp+0x7d8, 2, sprod),
                    (l.gp+0x7e4, 4, total), (p.SECONDARY_CONSUMER, 2, scon),
                    (p.REGULAR_LIMIT, 4, 0x7000), (l.regular_table_ptr, 4, l.regular),
                    (l.regular_consumer, 2, rcon), (l.regular_producer, 2, rprod),
                    (l.regular_total, 4, 0xfeedbc21), (p.STATS_PTR, 4, l.stats_base if stats else 0),
                    (l.stats_base+0x18, 4, stat), (l.stats_base+0x4c, 4, 0x22446688)):
        # +0x4c is an untouched regular-stat sentinel (cf. s2), not a claim of native aliasing.
        before = with_value(before, a, w, v)
    after = with_value(before, l.secondary+2*sprod, 2, ticket)
    after = with_value(after, l.gp+0x7d8, 2, next_prod)
    after = with_value(after, l.gp+0x7e4, 4, next_total)
    if stats:
        after = with_value(after, l.stats_base+0x18, 4, next_stat)
    return Case(l, before, after, ticket, frozenset((ticket, also_held)))


def fault_cases(c):
    """Yield (name, damaged Case, expected diagnostic fragment), independently."""
    l, b, a = c.layout, c.before, c.after
    old = value_at(b, l.gp+0x7d8, 2)
    rprod = value_at(b, l.regular_producer, 2)
    slot, tail = l.secondary+2*old, l.secondary+2*((old-1) % p.N)
    statwin = "CPU window" if l.stats_capture[0] == p.RAM else "stats window"

    def damaged(addr):
        return replace(c, after=with_value(a, addr, 1, value_at(a, addr, 1) ^ 1))

    def mirror(addr, width, value):
        return replace(c, before=with_value(b, addr, width, value),
                       after=with_value(a, addr, width, value))

    for name, table, n in (("secondary", l.secondary, p.N), ("regular", l.regular, p.R)):
        for kind, addr in (("front-pad", table-p.PREFIX), ("front-guard", table-1),
                           ("back-guard", table+2*n), ("back-pad", table+2*n+p.SUFFIX-1)):
            yield f"{name}-{kind}", damaged(addr), f"{name} window"

    for name, addr, why in (
        ("slot-value", slot, "secondary window"),
        ("slot-adjacent", slot+2, "secondary window"),
        ("far-regular-slot", l.regular+2*(p.R-1), "regular window"),
        ("secondary-producer", l.gp+0x7d8, "CPU window"),
        ("secondary-total", l.gp+0x7e4, "CPU window"),
        ("secondary-consumer", p.SECONDARY_CONSUMER, "CPU window"),
        ("secondary-pointer", l.gp+0x7e0, "CPU window"),
        ("metadata-padding", l.gp+0x7da, "CPU window"),
        ("regular-pointer", l.regular_table_ptr, "CPU window"),
        ("regular-limit", p.REGULAR_LIMIT, "CPU window"),
        ("regular-producer", l.regular_producer, "CPU window"),
        ("regular-consumer", l.regular_consumer, "CPU window"),
        ("regular-total", l.regular_total, "CPU window"),
        ("stats-pointer", p.STATS_PTR, "CPU window"),
        ("stats-counter", l.stats_base+0x18, statwin),
        ("stats-neighbor-before", l.stats_base+0x17, statwin),
        ("stats-neighbor-after", l.stats_base+0x1c, statwin),
        ("regular-stat", l.stats_base+0x4c, statwin),
        ("stats-envelope", l.stats_base-p.STAT_PREFIX, statwin),
    ):
        yield name, damaged(addr), why

    no_write = with_value(a, slot, 2, value_at(b, slot, 2))
    yield "next-not-old-slot", replace(c, after=with_value(no_write, l.secondary+2*((old+1) % p.N),
                                                           2, c.ticket)), "secondary window"
    yield "wrong-table", replace(c, after=with_value(no_write, l.regular+2*old, 2, c.ticket)), "secondary window"
    rb = l.regular-p.PREFIX
    yield "missing-regular", replace(c, before={k: v for k, v in b.items() if k != rb}), "wrong block inventory"
    yield "truncated-regular", replace(c, after={**a, rb: a[rb][:0x9000]}), "incomplete regular window"
    if statwin == "stats window":
        yield "missing-stats", replace(c, after={k: v for k, v in a.items() if k != l.stats_capture[0]}), "wrong block inventory"

    # Keep baseline faults in both snapshots where possible so byte equality
    # outside the return cannot by itself reject these inventory violations.
    yield "aliased-table-pointers", mirror(l.gp+0x7e0, 4, l.regular), "secondary table pointer"
    yield "wrong-capacity", mirror(p.REGULAR_LIMIT, 4, p.R-1), "regular capacity"
    yield "bad-stats-binding", mirror(p.STATS_PTR, 4, l.regular), "stats pointer"
    yield "invalid-cursor", mirror(l.gp+0x7d8, 2, p.N), "cursor outside table"
    yield "equal-cursors", mirror(p.SECONDARY_CONSUMER, 2, old), "equal cursors"
    yield "no-room", mirror(p.SECONDARY_CONSUMER, 2, (old+1) % p.N), "no room"
    yield "ticket-held-back", mirror(tail, 2, c.ticket), "already secondary-resident"
    yield "duplicate-resident", mirror(tail, 2, value_at(b, l.secondary+2*((old-2) % p.N), 2)), "duplicate resident ID"
    yield "bad-regular-resident", mirror(l.regular+2*((rprod-1) % p.R), 2, p.R), "out-of-range resident ID"
    yield "damaged-baseline-guard", mirror(l.secondary-1, 1, 0), "damaged baseline guard"
    yield "not-held", replace(c, cpu_held=c.cpu_held-{c.ticket}), "not attested CPU-held"
    yield "held-overlaps-resident", replace(c, cpu_held=c.cpu_held | {value_at(b, tail, 2)}), "overlaps secondary residents"
    yield "invalid-ticket", replace(c, ticket=p.N, cpu_held=frozenset({p.N}),
                                    after=with_value(a, slot, 2, p.N)), "outside the secondary ID domain"
    yield "same-slot-value", replace(c, before=with_value(b, slot, 2, c.ticket)), "already equals ticket"
    yield "overlapping-fields", replace(c, layout=replace(l, regular_total=l.gp+0x7e4)), "CPU cells/stats envelope: overlap"
    yield "overlapping-blocks", replace(c, layout=replace(l, stats_base=l.secondary)), "capture windows: overlap"
