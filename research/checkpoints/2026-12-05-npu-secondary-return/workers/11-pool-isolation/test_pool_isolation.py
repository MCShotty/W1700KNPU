"""Run with python3 -m unittest -v test_pool_isolation. No firmware inputs."""
from dataclasses import replace
from itertools import product
import unittest

import pool_isolation as p
from pool_isolation_controls import fault_cases, make_case, value_at, with_value


def variants():
    for swapped, stats, wrap, external in product((False, True), repeat=4):
        yield dict(swapped=swapped, stats=stats, wrap=wrap, external_stats=external)


def evaluate(c):
    return p.evaluate(c.layout, c.before, c.after, ticket=c.ticket, cpu_held=c.cpu_held)


class TestPoolIsolation(unittest.TestCase):
    def test_ordinary_return_matrix(self):
        for opts in variants():
            with self.subTest(**opts):
                c = make_case(**opts)
                r = evaluate(c)
                sb, rb = (0x46280000, 0x46240000) if opts['swapped'] else (0x46240000, 0x46280000)
                expected_blocks = {sb: 0x9000, rb: 0xf000, 0x3e900000: 0x5000}
                if opts['external_stats']:
                    expected_blocks[0x46300200] = 0x80
                self.assertEqual({k: len(v) for k, v in c.before.items()}, expected_blocks)
                old, new = (16383, 0) if opts['wrap'] else (2, 3)
                at = 0x100 + 2*old
                self.assertEqual(r.slot_address, sb+at)
                self.assertEqual(r.producers, (old, new))
                self.assertEqual(r.totals, (0xffffffff, 0) if opts['wrap'] else (0x12345678, 0x12345679))
                self.assertEqual(r.stats, ((0x10203040, 0x10203041) if opts['wrap'] else (0xffffffff, 0))
                                 if opts['stats'] else None)
                self.assertEqual(r.secondary_residents, (4, 5))
                self.assertEqual(r.regular_residents, 4)
                self.assertEqual(r.checked_bytes, sum(expected_blocks.values()))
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
        for opts in variants():
            clean = make_case(**opts)
            evaluate(clean)
            for name, damaged, reason in fault_cases(clean):
                with self.subTest(fault=name, **opts):
                    with self.assertRaises(p.ValidationError) as err:
                        evaluate(damaged)
                    self.assertIn(reason, str(err.exception))
            evaluate(clean)  # mutations do not alter the source pair

    def test_stale_ids_and_one_byte_net_change_are_allowed(self):
        c = make_case()
        table = c.layout.secondary
        # Token 0x3fff is present at a stale location, not in [consumer,producer).
        self.assertEqual(value_at(c.before, table+2*3778, 2), c.ticket)
        before = with_value(c.before, table+4, 2, 0x3ffe)
        self.assertEqual(evaluate(replace(c, before=before)).secondary_residents, (4, 5))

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
        result = evaluate(replace(c, before=change(c.before), after=change(c.after),
                                  cpu_held=frozenset({16382, 16383})))
        self.assertEqual(result.secondary_residents, (16382, 16383))
        self.assertEqual(result.producers, (16383, 0))


if __name__ == '__main__':
    unittest.main()
