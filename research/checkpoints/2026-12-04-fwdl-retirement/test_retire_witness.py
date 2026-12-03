import unittest

from retire_witness import verify


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.posted = [
            dict(slot=4, skb=11, dma=20, length=3, sha256='a' * 64),
            dict(slot=5, skb=12, dma=1, length=4, sha256='b' * 64),
            dict(slot=0, skb=1, dma=23, length=1, sha256='c' * 64),
            dict(slot=1, skb=14, dma=30, length=2, sha256='d' * 64),
        ]
        self.still = dict(
            consumer=4, tail_before=4, tail_after=4, queued_before=4,
            queued_after=4, unmaps=[], frees=[], cleared=[], pending=[11, 12, 1, 14],
        )
        self.partial = dict(
            consumer=0, tail_before=4, tail_after=0, queued_before=4,
            queued_after=2, unmaps=[[20, 3], [1, 4]], frees=[11, 12],
            cleared=[4, 5], pending=[1, 14],
        )
        self.finish = dict(
            consumer=2, tail_before=0, tail_after=2, queued_before=2,
            queued_after=0, unmaps=[[23, 1], [30, 2]], frees=[1, 14],
            cleared=[0, 1], pending=[],
        )
        self.empty = dict(
            consumer=2, tail_before=2, tail_after=2, queued_before=0,
            queued_after=0, unmaps=[], frees=[], cleared=[], pending=[],
        )

    def test_wrapped_lifecycle(self):
        paused = dict(
            self.empty, consumer=0, tail_before=0, tail_after=0,
            queued_before=2, queued_after=2, pending=[1, 14],
        )
        still = [self.still, self.still]
        partial = still + [self.partial, paused, paused]
        complete = partial + [self.finish, self.empty, self.empty]
        for epochs, retired in ((still, 0), (partial, 2), (complete, 4)):
            with self.subTest(retired=retired):
                summary = verify(self.posted, epochs, ring_size=6)
                self.assertEqual(summary, dict(
                    posted=4, retired=retired, retained=4 - retired,
                    epochs=len(epochs), physical_completion=False,
                ))
                self.assertIs(summary['physical_completion'], False)
                for key in ('posted', 'retired', 'retained', 'epochs'):
                    self.assertIs(type(summary[key]), int)

    def test_invalid_postings(self):
        for index, field, value in (
            (1, 'slot', 0), (2, 'slot', False), (2, 'skb', True),
            (1, 'dma', True), (1, 'dma', 0), (2, 'dma', 22),
            (2, 'length', True), (2, 'length', 0), (2, 'skb', 12),
            (1, 'sha256', 'A' * 64), (1, 'sha256', 'a' * 63),
            (1, 'sha256', 'g' * 64),
        ):
            posted = self.posted[:]
            posted[index] = dict(posted[index], **{field: value})
            epoch = dict(self.still, pending=[int(row['skb']) for row in posted])
            with self.subTest(index=index, field=field, value=value):
                with self.assertRaises(ValueError):
                    verify(posted, [epoch], ring_size=6)

    def test_bad_shape_or_capacity(self):
        extra = dict(slot=2, skb=15, dma=40, length=1, sha256='e' * 64)
        five = dict(
            self.still, queued_before=5, queued_after=5, pending=[11, 12, 1, 14, 15],
        )
        for posted, epochs, size in (
            ([], [self.still], 6), (tuple(self.posted), [self.still], 6),
            ([{}], [self.still], 6), (self.posted, [], 6),
            (self.posted, (self.still,), 6), (self.posted, [{}], 6),
            (self.posted, [self.still], True), (self.posted, [self.still], 6.0),
            (self.posted + [extra], [five], 6),
        ):
            with self.subTest(posted=posted, epochs=epochs, size=size):
                with self.assertRaises(ValueError):
                    verify(posted, epochs, ring_size=size)

    def test_mismatched_epoch_fields(self):
        for field, value in (
            ('consumer', False), ('tail_before', 5), ('tail_after', False),
            ('tail_after', 1), ('queued_before', 3), ('queued_after', 3),
            ('unmaps', [[1, 4], [20, 3]]), ('unmaps', [[20, 3], [True, 4]]),
            ('unmaps', [(20, 3), [1, 4]]), ('frees', [12, 11]),
            ('cleared', [5, 4]), ('pending', [14, 1]), ('pending', [True, 14]),
        ):
            bad = dict(self.partial, **{field: value})
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                verify(self.posted, [bad], ring_size=6)

    def test_boolean_observations(self):
        for field, value in (
            ('queued_after', False), ('frees', [True, 14]),
            ('cleared', [False, 1]), ('unmaps', [[23, True], [30, 2]]),
        ):
            bad = dict(self.finish, **{field: value})
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                verify(self.posted, [self.partial, bad], ring_size=6)

    def test_invalid_progress(self):
        skip = dict(
            self.partial, unmaps=[[20, 3], [30, 2]], frees=[11, 14],
            cleared=[4, 1], pending=[12, 1],
        )
        backward = dict(
            self.empty, consumer=5, tail_before=0, tail_after=5,
            queued_before=2, queued_after=2, pending=[1, 14],
        )
        past_empty = dict(self.empty, consumer=3, tail_after=3)
        for epochs in (
            [skip], [self.partial, backward], [self.partial, self.finish, past_empty],
        ):
            with self.subTest(epochs=epochs), self.assertRaises(ValueError):
                verify(self.posted, epochs, ring_size=6)
