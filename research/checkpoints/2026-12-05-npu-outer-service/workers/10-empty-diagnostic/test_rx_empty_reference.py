"""Tests of the closed form and full-word guard; no simulated I/O."""

import unittest

from rx_empty_diag import countdown, diagnostic_on_probe, word32


class CountdownTests(unittest.TestCase):
    def test_0x96_counts_after_decrement_and_reuses_one_word_slot(self):
        result = countdown(0x96)
        self.assertEqual((result.decrements, result.taken_backedges), (150, 149))
        self.assertEqual((result.frame_bytes, result.final_sp_delta), (16, 0))
        self.assertEqual((result.final_a0, result.ret_pc), (0, 0x8400bae2))
        stores = result.stores
        self.assertIsNotNone(stores)
        self.assertEqual((stores.count, stores.width_bytes), (150, 4))
        self.assertEqual((stores.frame_sp_offset, stores.entry_sp_offset), (12, -4))
        self.assertEqual([stores.value_at(i) for i in range(150)], list(range(149, -1, -1)))
        for bad_index in (-1, 150):
            with self.assertRaises(IndexError):
                stores.value_at(bad_index)

    def test_zero_has_no_frame_or_store(self):
        result = countdown(0)
        self.assertEqual((result.decrements, result.taken_backedges, result.frame_bytes), (0, 0, 0))
        self.assertEqual((result.final_a0, result.final_sp_delta, result.ret_pc), (0, 0, 0x8400bae4))
        self.assertIsNone(result.stores)

    def test_word_edges_and_no_narrow_alias(self):
        # 0x100 has the low byte of zero; 0x10096 has the low halfword of 0x96.
        for word in (1, 0x100, 0x10096, 0x7fffffff, 0x80000000, 0xffffffff):
            with self.subTest(word=hex(word)):
                result = countdown(word)
                self.assertEqual(result.decrements, word)
                self.assertEqual(result.taken_backedges, word - 1)
                self.assertEqual(result.final_a0, 0)
                self.assertEqual(result.stores.count, word)
                self.assertEqual(result.stores.value_at(0), word - 1)
                self.assertEqual(result.stores.value_at(word - 1), 0)
        self.assertNotEqual(countdown(0x10096), countdown(0x96))

    def test_conversion_is_explicit_not_implicit_in_reference(self):
        for not_a_word in (-1, 0x1_0000_0000, 0x1_0000_0096):
            with self.assertRaises(ValueError):
                countdown(not_a_word)
        with self.assertRaises(TypeError):
            countdown(True)
        self.assertEqual(word32(-1), 0xffffffff)
        self.assertEqual(countdown(word32(0x1_0000_0000)), countdown(0))
        self.assertEqual(countdown(word32(0x1_0000_0096)), countdown(0x96))


class DiagnosticGateTests(unittest.TestCase):
    def test_signed_status_uses_bit_31_not_zero_or_low_bits(self):
        enabled = countdown(0x96)
        for empty in (0, 1, 0x800, 0x7fffffff):
            self.assertEqual(diagnostic_on_probe(empty, 1), enabled)
        for ready in (0x80000000, 0x80000001, 0xffffffff):
            self.assertIsNone(diagnostic_on_probe(ready))  # flag not sampled
            self.assertIsNone(diagnostic_on_probe(ready, 1))
        with self.assertRaises(ValueError):
            diagnostic_on_probe(0)

    def test_flag_is_exactly_one_word_not_nonzero_or_low_byte_one(self):
        self.assertEqual(diagnostic_on_probe(0, 1), countdown(0x96))
        for disabled in (0, 2, 0x101, 0x10001, 0x80000001, 0xffffffff):
            self.assertIsNone(diagnostic_on_probe(0, disabled))
        with self.assertRaises(ValueError):
            diagnostic_on_probe(0, 0x1_0000_0001)
        with self.assertRaises(ValueError):
            diagnostic_on_probe(0x1_0000_0000, 1)


if __name__ == "__main__":
    unittest.main()
