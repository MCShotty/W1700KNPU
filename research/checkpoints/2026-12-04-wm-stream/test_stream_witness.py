import unittest

from stream_witness import verify


def _post(slot, ident):
    return {
        'slot': slot,
        'skb': ident,
        'dma': 8 * ident,
        'length': 8,
        'sha256': 'a' * 64,
    }


def _step(post, consumer, released, queued):
    return {
        'post': post,
        'consumer': consumer,
        'tail': consumer,
        'queued': queued,
        'unmaps': [[row['dma'], row['length']] for row in released],
        'frees': [row['skb'] for row in released],
        'cleared': [row['slot'] for row in released],
    }


class StreamWitnessTests(unittest.TestCase):
    def test_repeated_laps_with_distinct_backing(self):
        size = 5
        rows = [_post(i % size, i + 1) for i in range(21)]
        steps = [
            _step(rows[i], i % size, [rows[i - 1]], 1)
            for i in range(1, len(rows))
        ]
        result = verify(rows[:1], steps, ring_size=size)
        self.assertEqual(result, {
            'initial': 1, 'published': 20, 'retired': 20, 'retained': 1,
            'wraps': 4, 'peak': 2, 'physical_completion': False,
        })
        self.assertIs(result['physical_completion'], False)

    def test_stationary_observations_and_partial_release(self):
        rows = [_post(i, i + 1) for i in range(6)]
        steps = [
            _step(rows[2], 0, [], 3),
            _step(rows[3], 2, rows[:2], 2),
            _step(rows[4], 2, [], 3),
            _step(rows[5], 0, rows[2:], 0),
        ]
        # Posting the last slot writes zero to the producer doorbell.
        self.assertEqual(verify(rows[:2], steps, ring_size=6), {
            'initial': 2, 'published': 4, 'retired': 6, 'retained': 0,
            'wraps': 1, 'peak': 4, 'physical_completion': False,
        })

    def test_capacity_checked_before_release(self):
        rows = [_post(i, i + 1) for i in range(3)]
        result = verify(
            rows[:1], [_step(rows[1], 2, rows[:2], 0)], ring_size=4
        )
        self.assertEqual(result['peak'], 2)
        with self.assertRaises(ValueError):
            verify(rows[:2], [_step(rows[2], 3, rows, 0)], ring_size=4)

    def test_order_of_each_retirement_list_matters(self):
        rows = [_post(i, i + 1) for i in range(3)]
        step = _step(rows[2], 2, rows[:2], 1)
        for field in ('unmaps', 'frees', 'cleared'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                wrong = {**step, field: step[field][::-1]}
                verify(rows[:2], [wrong], ring_size=6)

    def test_position_and_count_mismatches(self):
        rows = [_post(i, i + 1) for i in range(3)]
        step = _step(rows[2], 2, rows[:2], 1)
        cases = {
            'skipped producer': {**step, 'post': {**rows[2], 'slot': 3}},
            'pending slot': {**step, 'post': {**rows[2], 'slot': 0}},
            'consumer beyond live interval': _step(rows[2], 4, rows, 0),
            'stationary consumer with a release': _step(rows[2], 0, rows[:1], 3),
            'wrong tail': {**step, 'tail': 1},
            'wrong queued': {**step, 'queued': 0},
        }
        for name, wrong in cases.items():
            with self.subTest(case=name), self.assertRaises(ValueError):
                verify(rows[:2], [wrong], ring_size=6)

    def test_backing_cannot_overlap_or_be_reused_after_retirement(self):
        first, second, third = [_post(i, i + 1) for i in range(3)]
        release_first = _step(second, 1, [first], 1)
        for changes in (
            {'skb': first['skb']},
            {'dma': first['dma']},
            {'dma': first['dma'] - 1, 'length': 2},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                post = {**third, **changes}
                verify(
                    [first], [release_first, _step(post, 2, [second], 1)],
                    ring_size=5,
                )

    def test_malformed_observation_values(self):
        first, second = _post(0, 1), _post(1, 2)
        step = _step(second, 1, [first], 1)
        for field, value in (
            ('consumer', True),
            ('consumer', 4),
            ('tail', 1.0),
            ('queued', True),
            ('unmaps', [(first['dma'], first['length'])]),
            ('unmaps', [[first['dma'], float(first['length'])]]),
            ('frees', [True]),
            ('cleared', [False]),
            ('cleared', (0,)),
            ('extra', None),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                verify([first], [{**step, field: value}], ring_size=4)

    def test_malformed_posts(self):
        first, second = _post(0, 2), _post(1, 3)
        step = _step(second, 1, [first], 1)
        for field, value in (
            ('slot', True),
            ('skb', True),
            ('skb', 0),
            ('dma', -1),
            ('dma', float(second['dma'])),
            ('length', True),
            ('length', 0),
            ('sha256', 'A' * 64),
            ('sha256', 'a' * 63),
            ('extra', None),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                verify(
                    [first], [{**step, 'post': {**second, field: value}}],
                    ring_size=4,
                )

    def test_malformed_top_level_inputs_and_missing_key(self):
        first, second = _post(0, 1), _post(1, 2)
        step = _step(second, 1, [first], 1)
        missing_tail = {key: value for key, value in step.items() if key != 'tail'}
        for initial, steps, size in (
            ([], [step], 4),
            ((first,), [step], 4),
            ([{**first, 'slot': 1}], [step], 4),
            ([first], [], 4),
            ([first], (step,), 4),
            ([first], [step], 4.0),
            ([first], [step], 2),
            ([first], [missing_tail], 4),
        ):
            with self.subTest(initial=initial, steps=steps, size=size):
                with self.assertRaises(ValueError):
                    verify(initial, steps, ring_size=size)
