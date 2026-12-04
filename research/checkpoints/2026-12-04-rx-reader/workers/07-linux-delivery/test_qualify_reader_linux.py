"""Glue regressions only; no emulator or build needed. Put qualify_many on
PYTHONPATH and run python -B -m unittest -v test_qualify_reader_linux.
"""
from struct import pack
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import qualify_many as q
import qualify_reader_linux as m


def _dummy_pairs():
    # A stand-in to get past the input-role check, not executable firmware.
    a = bytes(m._BODY - m._BASE + 4)
    b = a[:m._SITE] + m._REDIRECT + a[m._SITE+4:]
    return (a, b'selected data'), (b, b'reader data')


def _prefilled(n, marker):
    # Deliberately fabricate byte-correct publications to defeat a check of
    # owner bits/guards alone. This encoder exists only in the negative test.
    wire = q.expected_wire(n, marker)
    empty, final = [], []
    pos = 0
    for j, size in enumerate(q.SPLITS[n]):
        dma = q.dma_addr(j)
        empty.append((pack('<6I', 0, 0, 0, dma, 0, 0), q.GUARD*2048))
        ctrl = 1 | (size << 1) | (q.TOTAL << 15) | (int(j == n-1) << 29)
        meta = (q.TOTAL << 3) | 1 if j == 0 else 0x00140006+j
        final.append((pack('<6I', ctrl, n << 29, meta, dma, 0, 0),
                      wire[pos:pos+size] + q.GUARD*(2048-size)))
        pos += size
    empty, final = tuple(empty), tuple(final)
    return empty, empty, tuple(final[:k] + empty[k:] for k in range(1, n+1))


class HandoffTests(unittest.TestCase):
    def test_cannot_qualify_same_code_even_with_different_data(self):
        selected, _ = _dummy_pairs()
        with self.assertRaisesRegex(m.ReaderLinuxError, 'same CODE'):
            m.run(selected, (bytes(bytearray(selected[0])), b'other data'), None)

    def test_cannot_swap_the_two_cohort_roles(self):
        selected, reader = _dummy_pairs()
        with self.assertRaisesRegex(m.ReaderLinuxError, 'in that order'):
            m.run(reader, selected, None)

    def test_byte_correct_prefill_without_native_calls_never_reaches_linux(self):
        selected, reader = _dummy_pairs()
        empty, held, shots = _prefilled(2, 0)
        self.assertEqual(q.check_publications(2, 0, empty, shots), shots[-1])

        class Guest:
            def call(self, *_args, **_kwargs):
                raise AssertionError('no emulator in this test')

        class Host:
            pass

        publisher = Mock(return_value=(empty, held, shots))
        modules = dict(reader_guest=SimpleNamespace(publications=publisher),
                       many_fifo=SimpleNamespace(r=SimpleNamespace(Guest=Guest)),
                       many_linux=SimpleNamespace(Host=Host))
        with patch.dict(sys.modules, modules), patch.object(q, 'complete') as complete, \
                patch.object(q, 'controls') as controls:
            with self.assertRaisesRegex(m.ReaderLinuxError, 'no witnessed native indication and staging calls'):
                m.run(selected, reader, Host())
        publisher.assert_called_once_with(selected[0], selected[1], 37, 2, 0)
        complete.assert_not_called()
        controls.assert_not_called()

    def test_matrix_covers_both_sides_of_the_block_edge_at_both_starts(self):
        rows = list(m._trials(q))
        self.assertEqual(len(rows), 16)
        self.assertEqual({(g.head, n, marker) for g, n, marker in rows},
                         {(head, n, marker) for head in (37, 511) for n in (2, 5, 6, 7)
                          for marker in (0, 1)})
        self.assertTrue(all(g.wraps(n) == (g.head == 511,) * 3 for g, n, _ in rows))


if __name__ == '__main__':
    unittest.main()
