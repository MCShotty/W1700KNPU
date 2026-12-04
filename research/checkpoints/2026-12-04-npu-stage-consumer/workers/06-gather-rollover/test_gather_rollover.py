#!/usr/bin/env python3
"""Portable rule/checker tests only; no image, Unicorn, hardware, or native verdict."""
import unittest

from gather_rollover import (CODE_PAGE, ENTRY, COMPARE, HEAD, LAST, MAX, PAGE, PINS,
                             GatherProof, Unverified, _check_page, budget_rule, miss_rule)


class AbstractRules(unittest.TestCase):
    def test_small_and_neighbor_budgets_time_out_after_equality(self):
        for b in (0, 1, MAX - 1):
            m = 0
            for n in range(1, b + 2):
                m, again = miss_rule(m, b)
                self.assertEqual((m, again), (n, n <= b))

    def test_nonlast_preserves_cumulative_miss_and_reads_live_budget(self):
        m, _ = miss_rule(0, 1)
        self.assertEqual(budget_rule(m, 0), (1, False))
        m, again = budget_rule(m, 1)  # accept and advance, without resetting m
        self.assertTrue(again)
        self.assertEqual(miss_rule(m, 1), (2, False))

    def prefix(self, budget, cap, n):
        w = GatherProof(budget, cap)
        self.assertFalse(w.probe(0, HEAD, 0))
        for i in range(1, n + 1):
            self.assertFalse(w.probe((i - 1) % 65536, LAST, 1))
            w.compare(i % 65536, budget, LAST, 1)
        return w

    def test_abstract_wrap_needs_both_backedges(self):
        w = self.prefix(MAX, 65536, 65536)
        self.assertEqual((w.marks[65535]['a0'], w.marks[65535]['backedge']), (MAX, True))
        self.assertEqual((w.marks[65536]['a0'], w.marks[65536]['backedge']), (0, False))
        with self.assertRaises(Unverified):
            w.finish_first(True)  # seeing the post-delay compare isn't seeing its branch
        self.assertTrue(w.probe(0, LAST, 1))
        w.finish_first(True)
        self.assertTrue(w.marks[65536]['backedge'])
        self.assertLessEqual(len(w.marks), 5)

    def test_abstract_held_slice_is_not_wrap(self):
        w = self.prefix(MAX, 4, 4)
        self.assertTrue(w.probe(4, LAST, 1))
        w.finish_first(True)
        self.assertNotIn(65536, w.marks)
        w = self.prefix(MAX, 65536, 4)
        self.assertFalse(w.probe(4, LAST, 1))
        with self.assertRaises(Unverified):
            w.finish_first(True)

    def test_checker_rejects_early_rollover_and_missing_probe(self):
        w = GatherProof(MAX, 4)
        w.probe(0, HEAD, 0)
        w.probe(0, LAST, 1)
        for a0, budget in ((0, MAX), (1, MAX - 1)):
            with self.assertRaises(Unverified):
                w.compare(a0, budget, LAST, 1)
        w.compare(1, MAX, LAST, 1)
        with self.assertRaises(Unverified):
            w.compare(2, MAX, LAST, 1)

    def test_checker_distinguishes_timeout_from_held(self):
        w = self.prefix(1, 2, 2)
        self.assertTrue(w.marks[1]['backedge'])
        self.assertFalse(w.marks[2]['backedge'])
        w.finish_first(False)
        with self.assertRaises(Unverified):
            w.probe(2, LAST, 1)

    def test_pin_guard_rejects_entry_jump_or_changed_compare(self):
        # Fabricated page, never executed. This tests the guard, not provenance.
        page = bytearray(PAGE)
        for pc, sig in PINS.items():
            off = pc - CODE_PAGE
            page[off:off + len(sig)] = sig
        _check_page(page)
        for pc, replacement in ((ENTRY, 0x6f), (COMPARE, 0x6f)):
            bad = page.copy()
            bad[pc - CODE_PAGE] = replacement  # JAL opcode instead of native op
            with self.assertRaises(Unverified):
                _check_page(bad)


if __name__ == '__main__':
    unittest.main()
