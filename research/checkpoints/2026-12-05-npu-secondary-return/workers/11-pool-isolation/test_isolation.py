"""Independent authored snapshot controls; run with python3 -m unittest -v test_isolation."""
from __future__ import annotations

from dataclasses import dataclass, replace
from itertools import product
import unittest

import isolation as p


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
    return int.from_bytes(image[base][i:i+width], 'little')


def with_value(image, address, width, value):
    base, i = _locate(image, address, width)
    block = image[base]
    return {**image, base: block[:i] + value.to_bytes(width, 'little') + block[i+width:]}


def _table(n, mul, bias, guard, padding, c, residents):
    payload = [(mul*i+bias) % n for i in range(n)]
    for i, token in enumerate(residents):
        payload[(c+i) % n] = token
    return (bytes([padding])*(p.PREFIX-p.GUARD) + bytes([guard])*p.GUARD
            + b''.join(v.to_bytes(2, 'little') for v in payload)
            + bytes([guard])*p.GUARD + bytes([padding])*(p.SUFFIX-p.GUARD))


def make_case(*, swapped=False, stats=True, wrap=False, external_stats=False):
    """Create a synthetic positive pair, without calling the evaluator."""
    ram = p.RAM
    # gp, regular cell addresses, and the reserved stats location are synthetic.
    l = p.Layout(ram+0x1000, ram+0x300, ram+0x310, ram+0x314, ram+0x318,
                 0x46300210 if external_stats else ram+0x2400, swapped)
    old, new = (0x3fff, 0) if wrap else (2, 3)
    scon, rcon = (old-4) % p.N, p.R-3
    ticket = 0x3fff
    total, next_total = (0xffffffff, 0) if wrap else (0x12345678, 0x12345679)
    stat, next_stat = (0x10203040, 0x10203041) if wrap else (0xffffffff, 0)
    before = {
        ram: bytes(range(256))*(p.RAM_BYTES//256),
        l.secondary-p.PREFIX: _table(p.N, 13, 37, 0xa5, 0xc3, scon, (7, 0x1331, 0x2567, 0x155b)),
        l.regular-p.PREFIX: _table(p.R, 17, 0x474, 0x5a, 0x3c, rcon, (9, 0x4000, 0x3fff, 0x6fff)),
    }
    if external_stats:
        home, size = l.stats_capture
        before[home] = bytes(range(size))
    # +0x4c is a synthetic regular-stat neighbor (cf. s2), not a claim of native aliasing.
    for a, w, v in ((l.gp+0x7e0, 4, l.secondary), (l.gp+0x7d8, 2, old),
                    (l.gp+0x7e4, 4, total), (p.SECONDARY_CONSUMER, 2, scon),
                    (p.REGULAR_LIMIT, 4, 0x7000), (l.regular_table_ptr, 4, l.regular),
                    (l.regular_consumer, 2, rcon), (l.regular_producer, 2, 1),
                    (l.regular_total, 4, 0xfeedbc21), (p.STATS_PTR, 4, l.stats_base if stats else 0),
                    (l.stats_base+0x18, 4, stat), (l.stats_base+0x4c, 4, 0x22446688)):
        before = with_value(before, a, w, v)
    after = with_value(before, l.secondary+2*old, 2, ticket)
    after = with_value(after, l.gp+0x7d8, 2, new)
    after = with_value(after, l.gp+0x7e4, 4, next_total)
    if stats:
        after = with_value(after, l.stats_base+0x18, 4, next_stat)
    return Case(l, before, after, ticket, frozenset((ticket, 0x3f00)))


def fault_cases(c):
    """Yield (name, modified Case, diagnostic fragment), each from the clean pair."""
    l, b, a = c.layout, c.before, c.after
    old = value_at(b, l.gp+0x7d8, 2)
    rprod = value_at(b, l.regular_producer, 2)
    slot, tail = l.secondary+2*old, l.secondary+2*((old-1) % p.N)
    statwin = 'CPU window' if l.stats_capture[0] == p.RAM else 'stats window'

    def damaged(addr):
        return replace(c, after=with_value(a, addr, 1, value_at(a, addr, 1) ^ 1))

    def mirror(addr, width, value):
        return replace(c, before=with_value(b, addr, width, value),
                       after=with_value(a, addr, width, value))

    for name, table, n in (('secondary', l.secondary, p.N), ('regular', l.regular, p.R)):
        for kind, addr in (('front-pad', table-p.PREFIX), ('front-guard', table-1),
                           ('back-guard', table+2*n), ('back-pad', table+2*n+p.SUFFIX-1)):
            yield f'{name}-{kind}', damaged(addr), f'{name} window'

    for why, probes in (
        ('secondary window', {'slot-value': slot, 'slot-left': slot-1, 'slot-right': slot+2}),
        ('regular window', {'far-regular-slot': l.regular+2*(p.R-1)}),
        ('CPU window', {'secondary-producer': l.gp+0x7d8, 'secondary-total': l.gp+0x7e4,
                        'secondary-consumer': p.SECONDARY_CONSUMER, 'secondary-pointer': l.gp+0x7e0,
                        'metadata-padding': l.gp+0x7da, 'regular-pointer': l.regular_table_ptr,
                        'regular-limit': p.REGULAR_LIMIT, 'regular-producer': l.regular_producer,
                        'regular-consumer': l.regular_consumer, 'regular-total': l.regular_total,
                        'stats-pointer': p.STATS_PTR}),
        (statwin, {'stats-counter': l.stats_base+0x18, 'stats-neighbor-before': l.stats_base+0x17,
                   'stats-neighbor-after': l.stats_base+0x1c, 'regular-stat': l.stats_base+0x4c,
                   'stats-envelope': l.stats_base-p.STAT_PREFIX}),
    ):
        for name, addr in probes.items():
            yield name, damaged(addr), why

    no_write = with_value(a, slot, 2, value_at(b, slot, 2))
    for name, addr in (('next-not-old-slot', l.secondary+2*((old+1) % p.N)),
                       ('wrong-table', l.regular+2*old)):
        yield name, replace(c, after=with_value(no_write, addr, 2, c.ticket)), 'secondary window'
    if old == 0x3fff:
        yield 'unwrapped-producer', replace(c, after=with_value(a, l.gp+0x7d8, 2, 0x4000)), 'CPU window'
    rb = l.regular-p.PREFIX
    yield 'missing-regular', replace(c, before={k: v for k, v in b.items() if k != rb}), 'wrong block inventory'
    yield 'truncated-regular', replace(c, after={**a, rb: a[rb][:0x9000]}), 'incomplete regular window'
    if statwin == 'stats window':
        yield 'missing-stats', replace(c, after={k: v for k, v in a.items() if k != l.stats_capture[0]}), 'wrong block inventory'

    # Mirror baseline faults where possible, to exercise inventory/shape checks
    # rather than rejecting just because a protected byte differs afterward.
    for name, addr, w, v, why in (
        ('aliased-table-pointers', l.gp+0x7e0, 4, l.regular, 'secondary table pointer'),
        ('wrong-capacity', p.REGULAR_LIMIT, 4, p.R-1, 'regular capacity'),
        ('bad-stats-binding', p.STATS_PTR, 4, l.regular, 'stats pointer'),
        ('invalid-cursor', l.gp+0x7d8, 2, p.N, 'cursor outside table'),
        ('equal-cursors', p.SECONDARY_CONSUMER, 2, old, 'equal cursors'),
        ('no-room', p.SECONDARY_CONSUMER, 2, (old+1) % p.N, 'no room'),
        ('ticket-held-back', tail, 2, c.ticket, 'already secondary-resident'),
        ('duplicate-resident', tail, 2, value_at(b, l.secondary+2*((old-2) % p.N), 2), 'duplicate resident ID'),
        ('bad-regular-resident', l.regular+2*((rprod-1) % p.R), 2, p.R, 'out-of-range resident ID'),
        ('damaged-baseline-guard', l.secondary-1, 1, 0, 'damaged baseline guard'),
    ):
        yield name, mirror(addr, w, v), why
    yield 'not-held', replace(c, cpu_held=c.cpu_held-{c.ticket}), 'not attested CPU-held'
    yield 'held-overlaps-resident', replace(c, cpu_held=c.cpu_held | {value_at(b, tail, 2)}), 'overlaps secondary residents'
    yield 'invalid-ticket', replace(c, ticket=p.N, cpu_held=frozenset({p.N}),
                                    after=with_value(a, slot, 2, p.N)), 'outside the secondary ID domain'
    yield 'same-slot-value', replace(c, before=with_value(b, slot, 2, c.ticket)), 'already equals ticket'
    yield 'overlapping-fields', replace(c, layout=replace(l, regular_total=l.gp+0x7e4)), 'CPU cells/stats envelope: overlap'
    yield 'overlapping-blocks', replace(c, layout=replace(l, stats_base=l.secondary)), 'capture windows: overlap'


def _evaluate(c):
    return p.evaluate(c.layout, c.before, c.after, ticket=c.ticket, cpu_held=c.cpu_held)


def _variants():
    names = ('swapped', 'stats', 'wrap', 'external_stats')
    return (dict(zip(names, values)) for values in product((False, True), repeat=4))


class TestPoolIsolation(unittest.TestCase):
    def test_ordinary_return_matrix(self):
        for opts in _variants():
            with self.subTest(**opts):
                c = make_case(**opts)
                r = _evaluate(c)
                sb, rb = (0x46280000, 0x46240000) if opts['swapped'] else (0x46240000, 0x46280000)
                windows = {sb: 0x9000, rb: 0xf000, 0x3e900000: 0x5000}
                if opts['external_stats']:
                    windows[0x46300200] = 0x80
                self.assertEqual(p.required_blocks(c.layout), windows)
                self.assertEqual({k: len(v) for k, v in c.before.items()}, windows)
                old, new = (16383, 0) if opts['wrap'] else (2, 3)
                at = 0x100 + 2*old
                self.assertEqual(r.slot_address, sb+at)
                self.assertEqual(r.producers, (old, new))
                self.assertEqual(r.totals, (0xffffffff, 0) if opts['wrap'] else (0x12345678, 0x12345679))
                stat = (0x10203040, 0x10203041) if opts['wrap'] else (0xffffffff, 0)
                self.assertEqual(r.stats, stat if opts['stats'] else None)
                self.assertEqual(r.secondary_residents, (4, 5))
                self.assertEqual(r.regular_residents, 4)
                self.assertEqual(r.checked_bytes, sum(windows.values()))
                before, after = c.before[sb], c.after[sb]
                self.assertEqual(before[:at], after[:at])
                self.assertNotEqual(before[at:at+2], after[at:at+2])
                self.assertEqual(after[at:at+2], b'\xff\x3f')
                self.assertEqual(before[at+2:], after[at+2:])
                self.assertEqual(c.before[rb], c.after[rb])
                for addr, width, want in ((c.layout.regular_consumer, 2, 0x6ffd),
                                           (c.layout.regular_producer, 2, 1),
                                           (c.layout.regular_total, 4, 0xfeedbc21),
                                           (c.layout.stats_base+0x4c, 4, 0x22446688)):
                    self.assertEqual(value_at(c.before, addr, width), want)
                    self.assertEqual(value_at(c.after, addr, width), want)

    def test_independent_fault_controls(self):
        for opts in _variants():
            clean = make_case(**opts)
            _evaluate(clean)
            for name, damaged, reason in fault_cases(clean):
                with self.subTest(fault=name, **opts):
                    with self.assertRaises(p.ValidationError) as err:
                        _evaluate(damaged)
                    self.assertIn(reason, str(err.exception))
            _evaluate(clean)  # mutations do not alter the source pair

    def test_stale_ids_and_one_byte_net_change(self):
        c = make_case()
        table = c.layout.secondary
        self.assertEqual(value_at(c.before, table+2*3778, 2), c.ticket)  # stale, not resident
        before = with_value(c.before, table+4, 2, 0x3ffe)
        self.assertEqual(_evaluate(replace(c, before=before)).secondary_residents, (4, 5))

    def test_counters_independent_of_cursor_wrap(self):
        c = make_case(wrap=False)
        total, stat = c.layout.gp+0x7e4, c.layout.stats_base+0x18
        before = with_value(with_value(c.before, total, 4, 0xffffffff), stat, 4, 0x91ffffff)
        after = with_value(with_value(c.after, total, 4, 0), stat, 4, 0x92000000)
        r = _evaluate(replace(c, before=before, after=after))
        self.assertEqual((r.producers, r.totals, r.stats), ((2, 3), (0xffffffff, 0), (0x91ffffff, 0x92000000)))

    def test_near_capacity_without_equal_cursor_ambiguity(self):
        c = make_case(wrap=True)
        base = c.layout.secondary-0x100
        # Pre: consumer=1, producer=16383, every resident unique. Post: producer=0.
        residents = b''.join(v.to_bytes(2, 'little') for v in range(16382))

        def change(image):
            block = image[base]
            start = 0x102
            updated = {**image, base: block[:start] + residents + block[start+len(residents):]}
            return with_value(updated, p.SECONDARY_CONSUMER, 2, 1)

        result = _evaluate(replace(c, before=change(c.before), after=change(c.after),
                                   cpu_held=frozenset({16382, 16383})))
        self.assertEqual(result.secondary_residents, (16382, 16383))
        self.assertEqual(result.producers, (16383, 0))


if __name__ == '__main__':
    unittest.main()
