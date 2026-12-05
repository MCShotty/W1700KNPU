import unittest

from w25_queue import Stats, W25Queue


class QueueTests(unittest.TestCase):
    def pop_is(self, q, hart, raw, signed):
        result = q.pop(hart)
        self.assertEqual((result.raw_id, result.value, result.empty),
                         (raw, signed, raw is None))
        return result

    def assert_partition(self, q, ids):
        # Check multiplicity as well as coverage. Stale cells are not claims.
        self.assertCountEqual(q.readable_ids + (q.held_back_id,) + tuple(q.owners), ids)

    def test_two_slot_wrap_returns_the_previous_held_back_item(self):
        q = W25Queue([0, 0x4567], producer=1, consumer=0, owners={0x8001: 0})
        self.assertEqual((q.held_back_slot, q.held_back_id), (0, 0))
        self.pop_is(q, 0, None, -1)
        self.assertEqual(q.cursors, (1, 0))

        q.put(0, 0xA5C38001)
        self.assertEqual(q.table, (0, 0x8001))  # Replaced old P, not old H.
        self.assertEqual(q.cursors, (0, 0))
        self.assertTrue(q.full)  # P == C does not mean empty.
        self.assertEqual(q.readable_ids, (0,))
        self.assertEqual((q.held_back_slot, q.held_back_id), (1, 0x8001))
        self.assertEqual(q.owners, {})

        prior = self.pop_is(q, 0, 0, 0)
        self.pop_is(q, 0, None, -1)  # C points to 0x8001 but next(C) == P.
        self.assertEqual((q.cursors, q.table), ((0, 1), (0, 0x8001)))
        self.assertEqual(q.owners, {0: 0})
        self.assertEqual(q.totals, (1, 1))
        self.assertIsNone(q.stats)

        q.put(0, prior.value)  # Only this later PUT makes 0x8001 readable.
        self.assertEqual(q.readable_ids, (0x8001,))
        self.pop_is(q, 0, 0x8001, -32767)
        self.assertEqual(q.cursors, (1, 0))
        self.assertTrue(q.empty)
        self.assertEqual(q.owners, {0x8001: 0})
        self.assertEqual(q.held_back_id, 0)
        self.assertEqual(q.totals, (2, 2))

    def test_full_arc_two_harts_and_occupied_ffff(self):
        max32 = 0xFFFFFFFF
        # Slot 4 is stale: its duplicate of the live 0xffff is harmless.
        q = W25Queue((0x2A, 0xFFFF, 0x7FFF, 0x8000, 0xFFFF),
                     producer=4, consumer=0, harts=(3, 7), owners={0x3344: 3},
                     put_total=max32, pop_total=max32, stats=Stats(max32, max32, max32))
        self.assertEqual(q.readable_ids, (0x2A, 0xFFFF, 0x7FFF))
        self.assertEqual(q.held_back_id, 0x8000)
        q.put(3, 0x3344)
        stored = (0x2A, 0xFFFF, 0x7FFF, 0x8000, 0x3344)
        self.assertEqual((q.table, q.cursors), (stored, (0, 0)))
        self.assertEqual(q.readable_ids, stored[:4])
        self.assertEqual(q.totals, (0, max32))
        self.assertEqual(q.stats, Stats(0, max32, max32))

        self.pop_is(q, 7, 0x2A, 42)
        occupied = self.pop_is(q, 3, 0xFFFF, -1)
        self.assertEqual(q.cursors, (0, 2))
        self.assertEqual(q.owners, {0x2A: 7, 0xFFFF: 3})
        self.pop_is(q, 7, 0x7FFF, 32767)
        self.pop_is(q, 3, 0x8000, -32768)
        owned = {0x2A: 7, 0xFFFF: 3, 0x7FFF: 7, 0x8000: 3}
        self.assertEqual(q.stats, Stats(0, 3, max32))
        self.pop_is(q, 7, None, -1)  # Same integer, no transfer.
        self.assertEqual((q.cursors, q.table, q.owners), ((0, 4), stored, owned))
        self.assertEqual(q.totals, (0, 3))
        self.assertEqual(q.stats, Stats(0, 3, 0))

        # The successful -1 is an owned halfword. Returning it overwrites
        # stale bytes of 0x2a without changing hart 7's claim on 0x2a.
        q.put(3, occupied.value)
        self.assertEqual(q.table, (0xFFFF, 0xFFFF, 0x7FFF, 0x8000, 0x3344))
        self.assertEqual(q.readable_ids, (0x3344,))
        self.pop_is(q, 7, 0x3344, 0x3344)  # Returned by 3, now owned by 7.
        del owned[0xFFFF]
        owned[0x3344] = 7
        self.assertEqual(q.owners, owned)
        self.assertEqual(q.cursors, (1, 0))
        self.assertEqual(q.held_back_id, 0xFFFF)
        self.assertTrue(q.empty)
        self.assertEqual(q.totals, (1, 4))
        self.assertEqual(q.stats, Stats(1, 4, 0))

    def test_consecutive_wrapped_puts_do_not_swap_adjacent_items(self):
        q = W25Queue((0x9999, 0x0101, 0x1234, 0xA020), producer=3, consumer=2,
                     harts=(0, 2, 7), owners={0x444: 2, 0x11: 7})
        q.put(2, 0x444)
        self.assertEqual((q.cursors, q.readable_ids, q.held_back_id),
                         ((0, 2), (0x1234,), 0x444))
        q.put(7, 0x11)
        self.assertEqual(q.table, (0x11, 0x0101, 0x1234, 0x444))
        self.assertEqual((q.cursors, q.readable_ids, q.held_back_id),
                         ((1, 2), (0x1234, 0x444), 0x11))
        self.assertEqual(q.owners, {})

        first = self.pop_is(q, 0, 0x1234, 0x1234)
        self.pop_is(q, 7, 0x444, 0x444)
        self.pop_is(q, 2, None, -1)
        self.assertEqual((q.cursors, q.owners), ((1, 0), {0x1234: 0, 0x444: 7}))
        q.put(0, first.value)
        self.pop_is(q, 2, 0x11, 0x11)
        self.assertEqual((q.cursors, q.owners), ((2, 1), {0x444: 7, 0x11: 2}))
        self.assertEqual(q.held_back_id, 0x1234)
        self.assert_partition(q, (0x1234, 0x444, 0x11))

    def test_all_small_cursor_rotations_and_readable_depths(self):
        incoming = 0x321
        for n in range(1, 8):
            tickets = tuple(range(0x40, 0x40 + n))
            for c in range(n):
                # Lay out these tickets in the intended order starting at C.
                table = tuple(tickets[(i - c) % n] for i in range(n))
                for depth in range(n):
                    with self.subTest(n=n, consumer=c, depth=depth):
                        p = (c + depth + 1) % n
                        spare = depth < n - 1
                        owners = {incoming: 2} if spare else {}
                        q = W25Queue(table, producer=p, consumer=c, harts=(2, 7),
                                     owners=owners)
                        ids = tickets[:depth + 1] + tuple(owners)
                        want, held = tickets[:depth], tickets[depth]
                        self.assertEqual((q.readable_ids, q.held_back_id), (want, held))
                        self.assertEqual(q.held_back_slot, (c + depth) % n)
                        self.assertEqual((q.depth, q.capacity, q.full, q.empty),
                                         (depth, n - 1, not spare, depth == 0))
                        self.assert_partition(q, ids)

                        stored = list(table)
                        if spare:
                            q.put(2, incoming)
                            del owners[incoming]
                            stored[p] = incoming
                            p = (p + 1) % n
                            want, held = tickets[:depth + 1], incoming
                        stored = tuple(stored)
                        self.assertEqual((q.table, q.cursors), (stored, (p, c)))
                        self.assertEqual((q.readable_ids, q.held_back_id), (want, held))
                        self.assertEqual(q.owners, owners)
                        self.assert_partition(q, ids)

                        turns = (7, 2)
                        for i, raw in enumerate(want):
                            hart = turns[i % 2]
                            self.pop_is(q, hart, raw, raw)
                            owners[raw] = hart
                            self.assertEqual(q.cursors, (p, (c + i + 1) % n))
                            self.assertEqual(q.readable_ids, want[i + 1:])
                            self.assertEqual((q.table, q.owners), (stored, owners))
                            self.assert_partition(q, ids)
                        self.pop_is(q, turns[len(want) % 2], None, -1)
                        self.assertEqual(q.cursors, (p, (c + len(want)) % n))
                        self.assertEqual((q.table, q.owners), (stored, owners))
                        self.assertTrue(q.empty)
                        self.assertEqual(q.held_back_id, held)
                        self.assertEqual(q.totals, (int(spare), len(want)))

    def test_halfword_cursor_truncation_at_maximum_limit(self):
        table = [0x5A5A] * 0x10000
        table[-2] = 0x43
        q = W25Queue(table, producer=0xFFFF, consumer=0xFFFE, owners={0x44: 0})
        self.assertTrue(q.empty)
        q.put(0, 0x44)
        self.assertEqual(q.cursors, (0, 0xFFFE))
        older = self.pop_is(q, 0, 0x43, 0x43)
        self.assertEqual(q.cursors, (0, 0xFFFF))
        self.pop_is(q, 0, None, -1)
        q.put(0, older.raw_id)
        self.pop_is(q, 0, 0x44, 0x44)
        self.assertEqual(q.cursors, (1, 0))
        self.assertTrue(q.empty)
        self.assert_partition(q, (0x43, 0x44))


if __name__ == "__main__":
    unittest.main()
