import unittest
from copy import deepcopy

from response_witness import validate


PATCH = 'mediatek/mt7996/mt7996_rom_patch.bin'
REQUEST = {'kind': 'request', 'seq': 1, 'cid': 16, 'op': 1}
ACCEPTED = [
    REQUEST,
    {'kind': 'rx', 'origin': 'modeled', 'len': 44, 'seq': 1, 'status': 2},
    {'kind': 'parse', 'result': 2},
    {'kind': 'file', 'name': PATCH},
]
CASES = {
    'accepted': (ACCEPTED, [2], PATCH),
    'stale-then-accepted': ([
        REQUEST,
        {'kind': 'rx', 'origin': 'modeled', 'len': 44, 'seq': 7, 'status': 2},
        {'kind': 'parse', 'result': -11},
        *ACCEPTED[1:],
    ], [-11, 2], PATCH),
    'short-then-accepted': ([
        REQUEST,
        {'kind':'rx','origin':'modeled','len':40,'seq':1,'status':None},
        {'kind':'drop','stage':'mt7996_queue_rx_skb'},
        {'kind':'rx','origin':'modeled','len':41,'seq':1,'status':2},
        {'kind':'drop','stage':'mt7996_queue_rx_skb'},
        {'kind':'rx','origin':'modeled','len':43,'seq':1,'status':2},
        {'kind':'drop','stage':'mt7996_queue_rx_skb'},
        *ACCEPTED[1:],
    ], [2], PATCH),
    'denied': ([
        REQUEST,
        {'kind': 'rx', 'origin': 'modeled', 'len': 44, 'seq': 1, 'status': 0},
        {'kind': 'parse', 'result': 0},
        {'kind': 'load-error', 'rc': -11},
    ], [0], None),
    'already-loaded': ([
        REQUEST,
        {'kind': 'rx', 'origin': 'modeled', 'len': 44, 'seq': 1, 'status': 1},
        {'kind': 'parse', 'result': 1},
        {'kind': 'patch-skip'},
    ], [1], None),
}


class ResponseWitnessTests(unittest.TestCase):
    def test_summaries(self):
        for profile, (events, results, path) in CASES.items():
            with self.subTest(profile=profile):
                summary = validate(deepcopy(events), profile=profile)
                self.assertEqual(summary, {
                    'profile': profile,
                    'parser_results': results,
                    'requested_file': path,
                    'physical_mcu_reply': False,
                    'download_observed': False,
                })
                self.assertIs(summary['physical_mcu_reply'], False)
                self.assertIs(summary['download_observed'], False)

    def test_rejects_bad_values(self):
        for profile, index, key, value in [
            ('accepted', 1, 'seq', 7),
            ('accepted', 1, 'origin', 'physical'),
            ('accepted', 1, 'len', 40),
            ('accepted', 1, 'status', 1),
            ('accepted', 2, 'result', 1),
            ('accepted', 3, 'name', PATCH + '.old'),
            ('stale-then-accepted', 1, 'seq', 1),
            ('stale-then-accepted', 1, 'status', 256),
            ('short-then-accepted', 1, 'len', 39),
            ('short-then-accepted', 2, 'kind', 'parse'),
            ('stale-then-accepted', 1, 'seq', 0),
            ('stale-then-accepted', 1, 'seq', 257),
            ('denied', 3, 'rc', -22),
            ('accepted', 0, 'seq', True),
            ('accepted', 0, 'cid', 16.0),
            ('accepted', 0, 'op', True),
            ('accepted', 1, 'seq', True),
            ('accepted', 1, 'len', 41.0),
            ('accepted', 1, 'status', 2.0),
            ('accepted', 2, 'result', 2.0),
        ]:
            with self.subTest(profile=profile, index=index, key=key, value=value):
                events = deepcopy(CASES[profile][0])
                events[index][key] = value
                self.assertRaises(ValueError, validate, events, profile=profile)

    def test_rejects_bad_shape_or_order(self):
        missing_field = deepcopy(ACCEPTED)
        del missing_field[1]['status']
        extra_field = deepcopy(ACCEPTED)
        extra_field[1]['irq'] = False
        for label, events in {
            'empty': [],
            'missing parse': [*ACCEPTED[:2], ACCEPTED[-1]],
            'missing file': ACCEPTED[:-1],
            'duplicate rx': [*ACCEPTED[:2], *ACCEPTED[1:]],
            'extra file': [*ACCEPTED, ACCEPTED[-1]],
            'parse before rx': [ACCEPTED[0], ACCEPTED[2], ACCEPTED[1], ACCEPTED[3]],
            'missing field': missing_field,
            'extra field': extra_field,
        }.items():
            with self.subTest(label=label):
                self.assertRaises(ValueError, validate, deepcopy(events), profile='accepted')

    def test_rejects_second_stale_reply(self):
        profile = 'stale-then-accepted'
        events = deepcopy(CASES[profile][0])
        events[3:3] = [dict(events[1], seq=8), events[2].copy()]
        self.assertRaises(ValueError, validate, events, profile=profile)

    def test_rejects_wrong_profile(self):
        for actual, (events, _, _) in CASES.items():
            for profile in (*CASES, 'unknown'):
                if profile != actual:
                    with self.subTest(actual=actual, profile=profile):
                        self.assertRaises(ValueError, validate, deepcopy(events), profile=profile)


if __name__ == '__main__':
    unittest.main()
