"""Synthetic stdlib tests; run with python3 -m unittest -v test_inventory."""
from dataclasses import replace
import unittest

import inventory as q

N = 16384


def fixture(producer, readable, stat=None):
    consumer = (producer - readable - 1) % N
    # Distinguish slot indices from IDs; also distinguish every stale word.
    ids = tuple((91 + 3 * k) % N for k in range(N))
    table = [0x8000 + k for k in range(N)]
    for k, token in enumerate(ids[:readable + 1]):
        table[(consumer + k) % N] = token
    return q.Snapshot(q.LEFT_GUARD + tuple(table) + q.RIGHT_GUARD,
                      producer, consumer, ids[readable + 1:], (), 0xffffffff, stat), ids


def set_word(s, index, value):
    words = list(s.words)
    words[index] = value
    return replace(s, words=tuple(words))


class ReturnOracleTests(unittest.TestCase):
    def test_last_and_penultimate_at_both_fill_levels(self):
        for old, pre_wrap, wrapped, stat, next_stat in (
            (0x3ffe, 0x3fff, 0x3fff, None, None),
            (0x3fff, 0x4000, 0, 0xffffffff, 0),
        ):
            for readable in (0, N - 2):
                with self.subTest(old=old, readable=readable):
                    before, ids = fixture(old, readable, stat)
                    current = q.inventory(before)
                    self.assertEqual(current.readable, ids[:readable])
                    self.assertEqual(current.held_back, ids[readable])
                    self.assertEqual(current.cpu_held, frozenset(ids[readable + 1:]))

                    raw = ids[readable + 1]
                    result = q.predict_return(before, raw)
                    after = result.after
                    self.assertEqual((result.old_slot, result.next_u16), (old, pre_wrap))
                    self.assertEqual((after.producer, after.consumer), (wrapped, before.consumer))
                    self.assertEqual((after.total, after.stat), (0, next_stat))
                    k = q.TABLE_START + old
                    self.assertEqual(after.words, before.words[:k] + (raw,) + before.words[k + 1:])
                    final = q.inventory(after)
                    self.assertEqual(final.readable, ids[:readable + 1])
                    self.assertEqual(final.held_back, raw)
                    self.assertEqual(final.cpu_held, frozenset(ids[readable + 2:]))
                    q.verify_return(before, raw, after)
                    if readable == N - 2:
                        self.assertEqual(after.producer, after.consumer)
                        with self.assertRaisesRegex(ValueError, "no room"):
                            q.predict_return(after, raw)

    def test_wrapped_readability_and_stale_duplicates(self):
        before, ids = fixture(1, 3)
        raw = ids[4]
        before = set_word(set_word(before, q.TABLE_START + 1, raw), q.TABLE_START + 2, raw)
        self.assertEqual(before.consumer, N - 3)
        self.assertEqual(q.inventory(before).readable, ids[:3])
        self.assertEqual(q.inventory(before).held_back, ids[3])
        after = q.predict_return(before, raw).after
        self.assertEqual(after.words, before.words)  # old-slot bits already matched
        self.assertEqual(q.inventory(after).readable, ids[:4])
        self.assertEqual(q.inventory(after).held_back, raw)
        q.verify_return(before, raw, after)

    def test_rejects_bad_ownership_before_prediction(self):
        before, ids = fixture(1, 3)
        held = before.cpu_held
        raw, other = held[:2]
        for error, bad, token in (
            ("duplicate resident", set_word(before, q.TABLE_START, ids[0]), raw),
            ("duplicate CPU-held", replace(before, cpu_held=held + (raw,)), raw),
            ("resident ID declared CPU-held", replace(before, cpu_held=held + (ids[3],)), raw),
            ("return ID is resident", before, ids[0]),
            ("return ID is resident", before, ids[3]),
            ("resident ID must be", set_word(before, q.TABLE_START, N), raw),
            ("CPU-held ID must be", replace(before, cpu_held=(N,) + held[1:]), raw),
            ("return ID must be", before, -1),
            ("return ID must be", before, N),
            ("return ID must be", before, 0xa5c30000 | raw),
            ("every ID", replace(before, cpu_held=held[1:]), raw),
            ("outstanding-device", replace(before, cpu_held=held[1:], outstanding_device=(raw,)), raw),
            ("outstanding-device", replace(before, cpu_held=(raw,) + held[2:],
                                           outstanding_device=(other,)), raw),
        ):
            with self.subTest(error=error, token=token), self.assertRaisesRegex(ValueError, error):
                q.predict_return(bad, token)

    def test_rejects_bad_bounds_and_guards(self):
        before, _ = fixture(4, 0)
        for error, bad in (
            ("16384 table halfwords", replace(before, words=before.words[:-1])),
            ("16384 table halfwords", replace(before, words=before.words + (0,))),
            ("guard", set_word(before, 0, 0)),
            ("halfword", set_word(before, q.TABLE_START, 0x10000)),
            ("producer", replace(before, producer=N)),
            ("consumer", replace(before, consumer=-1)),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                q.predict_return(bad, before.cpu_held[0])

    def test_verifier_checks_full_guarded_image_cursors_and_counts(self):
        before, ids = fixture(0x3ffe, 0, stat=0)
        before = replace(before, total=17)
        raw, other = before.cpu_held[:2]
        # A stale copy lets us test incorrect cursors with a valid post-inventory.
        before = set_word(set_word(before, q.TABLE_START, ids[0]), q.TABLE_START + 1, raw)
        k = q.TABLE_START + 0x3ffe
        after = replace(set_word(before, k, raw), producer=0x3fff,
                        cpu_held=before.cpu_held[1:], total=18, stat=1)
        self.assertEqual(q.predict_return(before, raw).after, after)
        q.verify_return(before, raw, after)
        wrong_id = replace(set_word(after, k, other), cpu_held=(raw,) + before.cpu_held[2:])
        for error, bad in (
            ("table value", wrong_id),
            ("table changed outside", set_word(after, q.TABLE_START, 0x7777)),
            ("table changed outside", set_word(after, q.TABLE_START + N - 1, 0x7777)),
            ("guard", set_word(after, 0, 0)),
            ("guard", set_word(after, -1, 0)),
            ("cursors", replace(after, consumer=0, producer=2)),
            ("counter", replace(after, total=17)),
            ("counter", replace(after, stat=None)),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                q.verify_return(before, raw, bad)


if __name__ == "__main__":
    unittest.main()
