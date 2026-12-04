"""Portable: python -m unittest -v test_station_reread (no Unicorn or images)."""
from copy import deepcopy
import json
import unittest

from station_reread import ADDRESS, EXTRA_MAPS, Once, cases, compare, oracle

# Arbitrary isolated statistics address for the pure input model only.
STATS = 0x31000000


def cells(rows):
    return {a: (n, v) for a, n, v in rows}


class StationInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = {c.name: c for c in cases(STATS)}

    def test_seed_geometry_and_zero_count(self):
        for name, case in self.cases.items():
            with self.subTest(case=name):
                used = set()
                for a, n, v in case.seed:
                    self.assertIn(n, (1, 2, 4))
                    self.assertEqual(a % n, 0)
                    self.assertTrue(0 <= v < 1 << (8 * n))
                    bs = set(range(a, a + n))
                    self.assertFalse(bs & used)
                    used |= bs
                    if any(b <= a < b + size for b, size in ((ADDRESS, 0x2000), *EXTRA_MAPS)):
                        self.assertEqual(n, 4)
                        self.assertIn(a % 8, (0, 4))
                        self.assertEqual(v & 0xffffff, 0) if a % 8 == 4 else self.assertEqual(v, 0x47400180)
                seed = cells(case.seed)
                self.assertEqual(seed[0x3e9021e0], (4, 0x45200000))
                self.assertEqual(seed[0x3e901fe0], (4, 0x45220000))
                self.assertEqual(seed[0x3e9021dc], (4, 0x45220000))
                if name == 'station_wrap':
                    self.assertEqual(seed[0x45002ff8], (4, 0x0ffc040d))
                    self.assertEqual(seed[0x45002ffc], (4, 0xe0000005))
                    # Same row in the wrong lane, group and special table is mapped.
                    for a in (0x45201fe0, 0x4522bfe0, 0x45101fe0):
                        self.assertEqual(seed[a + 4], (4, 0x03000000))

    def test_station_wrap_exact_projection(self):
        report = oracle(self.cases['station_wrap'])
        expected = [['store', STATS + 0x144, 4, 11], ['store', STATS + 0x148, 4, 21],
                    ['store', 0x3e904590, 1, 0]]
        for a, hi, ack in ((0x4520bfe0, 0x03000000, None), (0x4520bfe8, 0x03000000, None),
                           (0x4520bff0, 0x03000000, None), (0x4520bff8, 0x03000000, 0x0fff040d),
                           (0x4520a000, 0, 0x0000040d)):
            expected += [['load', 0x3e90458c, 4, 0x45100000], ['load', 0x3e9021e0, 4, 0x45200000],
                         ['load', a + 4, 4, hi], ['load', a, 4, 0x47400180], ['store', a + 7, 1, 255]]
            if ack is not None:
                expected.append(['store', 0x47600000, 4, ack])
        expected += [['store', 0x3e901fd4, 4, 0], ['store', 0x3e903908, 1, 128],
                     ['store', 0x47600108, 4, 1535], ['store', 0x3e903908, 1, 0]]
        self.assertEqual(report['trace'], expected)
        self.assertEqual((report['returned'], report['rc'], report['fired']), (True, 0, False))
        after = cells(report['after'])
        self.assertEqual(after[STATS + 0x14c], (4, 30))
        self.assertEqual(after[0x47503ffe], (2, 0xffff))
        self.assertEqual(after[0x3e901f40], (2, 8191))
        self.assertEqual(after[STATS + 0x1040], (4, 40))
        self.assertEqual(after[0x4522bfe4], (4, 0x03000000))

    def test_station_moved_root_hit_wrong_and_still_ff(self):
        for name, hi, accepted in (('station_ff_match', 0x02000000, True),
                                   ('station_ff_wrong_gen', 0x03000000, False),
                                   ('station_ff_still_ff', 0xff000000, False)):
            with self.subTest(case=name):
                report = oracle(self.cases[name])
                result = (['load', 0x4521a0a8, 4, 0x47400180] if accepted
                          else ['store', STATS + 0x14c, 4, 31])
                self.assertEqual(report['trace'][3:-4], [
                    ['load', 0x3e90458c, 4, 0x45100000], ['load', 0x3e9021e0, 4, 0x45200000],
                    ['load', 0x4520a0ac, 4, 0xff000000], ['external', 0x3e9021e0, 4, 0x45210000],
                    ['load', 0x3e9021e0, 4, 0x45210000], ['load', 0x4521a0ac, 4, hi], result,
                    ['store', 0x4521a0af, 1, 255], ['store', 0x47600000, 4, 0x0815040d],
                ])
                self.assertTrue(report['fired'])
                after = cells(report['after'])
                self.assertEqual(after[0x3e9021e0], (4, 0x45210000))
                self.assertEqual(after[0x4520a0ac], (4, 0xff000000))
                self.assertEqual(after[0x4521a0ac], (4, 0xff000000))
                self.assertEqual(after[STATS + 0x14c], (4, 30 if accepted else 31))

    def test_non_ff_does_not_trigger_or_reread(self):
        report = oracle(self.cases['station_non_ff'])
        self.assertFalse(report['fired'])
        self.assertEqual(report['trace'][3:-4], [
            ['load', 0x3e90458c, 4, 0x45100000], ['load', 0x3e9021e0, 4, 0x45200000],
            ['load', 0x4520a0ac, 4, 0x01000000], ['store', STATS + 0x14c, 4, 31],
            ['store', 0x4520a0af, 1, 255], ['store', 0x47600000, 4, 0x0815040d],
        ])
        self.assertEqual(cells(report['after'])[0x4521a0ac], (4, 0x02000000))

    def test_special_keeps_base_only_within_ticket(self):
        report = oracle(self.cases['special_ff_retains_base'])
        self.assertTrue(report['fired'])
        self.assertEqual(report['trace'][3:-4], [
            ['load', 0x3e90458c, 4, 0x45100000], ['load', 0x451000ac, 4, 0xff000000],
            ['external', 0x3e90458c, 4, 0x45110000], ['external', 0x451000ac, 4, 0x02000000],
            ['load', 0x451000ac, 4, 0x02000000], ['load', 0x451000a8, 4, 0x47400180],
            ['store', 0x451000af, 1, 255], ['load', 0x3e90458c, 4, 0x45110000],
            ['load', 0x451100b4, 4, 0x02000000], ['load', 0x451100b0, 4, 0x47400180],
            ['store', 0x451100b7, 1, 255], ['store', 0x47600000, 4, 0x08160400],
        ])
        after = cells(report['after'])
        self.assertEqual(after[0x451100ac], (4, 0x03000000))
        self.assertEqual(after[0x451000b4], (4, 0x03000000))

    def test_trigger_exact_and_one_shot(self):
        latch = Once(self.cases['station_ff_match'].reaction)
        for wrong in (['store', 0x4520a0ac, 4, 0xff000000], ['load', 0x4521a0ac, 4, 0xff000000],
                      ['load', 0x4520a0ac, 1, 255], ['load', 0x4520a0ac, 4, 0x02000000]):
            self.assertEqual(latch.observe(wrong), ())
        self.assertFalse(latch.fired)
        read = ['load', 0x4520a0ac, 4, 0xff000000]
        self.assertEqual(latch.observe(read), ((0x3e9021e0, 4, 0x45210000),))
        self.assertTrue(latch.fired)
        self.assertEqual(latch.observe(read), ())

    def test_comparator_does_not_mask_trace_or_unretired_store(self):
        want = oracle(self.cases['station_ff_match'])
        got = json.loads(json.dumps(want))
        self.assertTrue(compare(want, got)['match'])
        i = got['trace'].index(['store', 0x4521a0af, 1, 255])
        got['trace'][i][2] = 4
        check = compare(want, got)
        self.assertFalse(check['match'])
        self.assertEqual(check['first_trace_difference'], [i, want['trace'][i], got['trace'][i]])
        self.assertEqual(got['trace'][i][2], 4)
        got = deepcopy(want)
        got['pending_stores'] = [['store', 0x4521a0af, 1, 255]]
        self.assertFalse(compare(want, got)['match'])


if __name__ == '__main__':
    unittest.main()
