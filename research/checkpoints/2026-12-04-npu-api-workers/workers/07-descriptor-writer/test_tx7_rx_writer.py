"""Offline regressions; run with python3 -B -m unittest -v test_tx7_rx_writer."""
import struct
import tempfile
import unittest

import check_tx7_rx_writer as q


class WriterQualification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory(prefix='tx7-writer-baseline-')
        cls.addClassCleanup(directory.cleanup)
        cls.image = q.build(directory.name)
        cls.source = q.SOURCE.read_text(encoding='ascii')

    def mutation(self, old, new):
        self.assertEqual(self.source.count(old), 1, 'stale mutation anchor')
        with tempfile.TemporaryDirectory(prefix='tx7-writer-mutant-') as d:
            return q.build(d, candidate_text=self.source.replace(old, new, 1))

    def test_differential_matrix(self):
        self.assertEqual(q.run_matrix(self.image), (21, 7, 3))  # wire, raw, held

    def test_reserved_policy_is_not_raw_parity(self):
        args = (q.ONE, 37, 'immediate', 0xff)
        n, c = (q.probe(self.image, pc, *args) for pc in (q.NATIVE, q.C))
        self.assertEqual(struct.unpack_from('<3I', c.out.raw),
                         (0x203000c1, 0x20010011, 0x12340542))
        self.assertEqual(struct.unpack_from('<3I', n.out.raw),
                         (0xe03000c1, 0x23e10011, 0x12340542))
        self.assertEqual(q.defined(n.out.raw), q.defined(c.out.raw))
        self.assertNotEqual(n.out.raw, c.out.raw)

    def test_wrong_copy_length_can_match_wire(self):
        image = self.mutation('current < cap ? current : cap', 'total < cap ? total : cap')
        args = (q.A, 511, 'immediate', 0xa5)
        wrong = q.probe(image, q.C, *args)
        self.assertEqual(q.defined(wrong.out.raw), q.expected(q.A))
        self.assertEqual(wrong.out.page, q.copied(0x700))
        with self.assertRaisesRegex(q.CheckFailure, '^GDMA ABI/copy length$'):
            q.qualify(wrong, *args)

    def test_wrong_current_field_can_copy_correctly(self):
        image = self.mutation('(current & 0x3fffu) << 1', '(total & 0x3fffu) << 1')
        args = (q.A, 511, 'immediate', 0)
        wrong = q.probe(image, q.C, *args)
        self.assertEqual(wrong.out.page, q.copied(984))
        with self.assertRaisesRegex(q.CheckFailure, '^wire fields/untouched tail$'):
            q.qualify(wrong, *args)

    def test_halfword_stores_can_match_raw_bytes(self):
        image = self.mutation('    slot[1] = info;',
                              '    ((volatile uint16_t *)slot)[2] = (uint16_t)info;\n'
                              '    ((volatile uint16_t *)slot)[3] = (uint16_t)(info >> 16);')
        args = (q.ONE, 37, 'immediate', 0)
        wrong = q.probe(image, q.C, *args)
        n = q.probe(self.image, q.NATIVE, *args)
        self.assertEqual(wrong.out.raw, n.out.raw)
        with self.assertRaisesRegex(q.CheckFailure, '^descriptor stores: offset/width/order$'):
            q.qualify(wrong, *args)

    def test_both_fences_are_required_even_with_identical_bytes(self):
        args = (q.ONE, 511, 'immediate', 0)
        n = q.probe(self.image, q.NATIVE, *args)
        owner = '    slot[0] = ctrl;'
        fence = '    io_fence();'
        for old in (f'{fence}\n{owner}', f'{owner}\n{fence}'):
            with self.subTest(removed_from=old):
                image = self.mutation(old, owner)
                wrong = q.probe(image, q.C, *args)
                self.assertEqual(wrong.out, n.out)
                with self.assertRaisesRegex(q.CheckFailure, '^publication sequence$'):
                    q.qualify(wrong, *args)

    def test_done_only_fixture_is_not_copy_completion(self):
        # Build an intentionally broken *test model*. No native guard is present.
        with tempfile.TemporaryDirectory(prefix='tx7-writer-done-only-model-') as d:
            image = q.build(d, done_only_model=True)
        args = (q.A, 511, 'held', 0xa5)
        wrong = q.probe(image, q.C, *args)
        self.assertTrue(wrong.stopped)
        self.assertEqual(wrong.out.state, q.State(2, 8, 1, 0))
        self.assertEqual(wrong.out.page, q.BLANK)
        self.assertEqual(q.calls(wrong.log, 'copy'), [])
        self.assertEqual(q.defined(wrong.out.raw), q.expected(q.A))
        with self.assertRaisesRegex(q.CheckFailure, '^early DONE advanced a pending slot/index$'):
            q.qualify(wrong, *args)


if __name__ == '__main__':
    unittest.main()
