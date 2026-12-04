"""python -m unittest -v test_many_qualify

Native opt-in: put the worker checkpoint on PYTHONPATH and set
W1700K_TRIAL_INPUTS=module:function to the existing smoke-trial loader (or a thin
adapter) returning the already resolved (code, data) pair. No new inputs needed.
The pure oracle tests below never execute guest code or feed it altered records.
"""
from importlib import import_module
import os
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import unittest

import qualify_many as q


def sample_observation():
    # A report fixture for testing the oracle only, not an RV/NAPI input.
    n = 7
    empty, full = [], []
    off, wire = 0, q.expected_wire(n, 0)
    for j, length in enumerate(q.SPLITS[n]):
        dst = 0x87200000 + j*0x9000
        ctrl = 1 | length << 1 | 1800 << 15 | (1 << 29 if j == 6 else 0)
        meta = (1800 << 3) | 1 if not j else 0x00140006 + j
        empty.append((pack('<6I', 0, 0, 0, dst, 0, 0), b'\xa5'*2048))
        full.append((pack('<6I', ctrl, 7 << 29, meta, dst, 0, 0),
                     wire[off:off+length]+b'\xa5'*(2048-length)))
        off += length
    shots = tuple(tuple(full[:k] + empty[k:]) for k in range(1, 8))
    return tuple(empty), shots


class Oracles(unittest.TestCase):
    def test_independent_wrap_axes_and_markers(self):
        mat = q.matrix()
        self.assertEqual(len(mat), 20)
        for marker in (0, 1):
            self.assertEqual({n for _, n, m in mat if marker == m}, set(range(2, 8)))
            self.assertEqual({g.wraps(n) for g, n, m in mat if n == 7 and m == marker},
                             {(0, 0, 0), (1, 0, 0), (0, 1, 0), (0, 0, 1), (1, 1, 1)})
        self.assertEqual(q.rx_slots(509, 7), (509, 510, 511, 0, 1, 2, 3))
        for n in q.SPLITS:
            a, b = (q.expected_wire(n, marker) for marker in (0, 1))
            self.assertEqual(len(a), 1800)
            self.assertEqual(a[:46], b[:46])
            self.assertNotEqual(a[46:], b[46:])

    def test_each_cut_and_missing_position(self):
        for n in q.SPLITS:
            full = [e for j in range(n) for e in (('ctrl', j), ('dmb',), ('info', j))]
            self.assertEqual(q.admission(n, n, 0), [])
            for j in range(n):
                with self.subTest(n=n, position=j):
                    self.assertEqual(q.admission(n, j, n), full[:3*j+1])
                    self.assertEqual(q.admission(n, n, n, j), full[:3*j+3])
                    if j:
                        self.assertEqual(q.admission(n, n, j), full[:3])
            with self.assertRaises(q.QualificationError):
                q.admission(n, n, n)

    def test_nonadjacent_page_and_offsets(self):
        vas, pages = q.page_geometry((0xffffff8000000000, 0xfffffffec0000000, 12, 64), 7)
        self.assertEqual([v & 4095 for v in vas], [0, 128, 256, 384, 0, 128, 256])
        self.assertEqual(pages, tuple(0xfffffffec1040000 + j*0x240 for j in range(7)))

    def test_oracle_rejects_misattributed_observations(self):
        empty, shots = sample_observation()
        self.assertEqual(q.check_publications(7, 0, empty, shots), shots[-1])
        with self.assertRaisesRegex(q.QualificationError, 'page bytes'):
            q.check_publications(7, 1, empty, shots)
        with self.assertRaisesRegex(q.QualificationError, 'stable prefix'):
            q.check_publications(7, 0, empty, shots[1:2]+shots[1:])
        for byte, mask in ((0, 2), (3, 32), (7, 32), (12, 1)):
            with self.subTest(descriptor_byte=byte), self.assertRaisesRegex(q.QualificationError, 'fields'):
                slot, page = shots[-1][6]
                bad = bytearray(slot)
                bad[byte] ^= mask
                q.check_publications(7, 0, empty, shots[:-1]+(shots[-1][:6]+((bytes(bad), page),),))


@unittest.skipUnless(os.getenv('W1700K_TRIAL_INPUTS'), 'set the existing native input loader to run')
class Native(unittest.TestCase):
    def test_worker_matrix(self):
        from many_linux import Host
        module, function = os.environ['W1700K_TRIAL_INPUTS'].split(':', 1)
        code, data = getattr(import_module(module), function)()
        with TemporaryDirectory(prefix='qualify-many-') as tmp:
            result = q.qualify(code, data, Host(Path(tmp)))
        self.assertEqual(len(result['trials']), len(q.matrix()))
        self.assertFalse(any(result[k] for k in ('physical', 'irq_injected', 'mac80211_acceptance')))
        for row in result['trials']:
            n, skb, cuts = row['n'], row['skb'], row['controls']
            with self.subTest(case=row['case'], n=n, marker=row['marker']):
                self.assertEqual(skb['frontier'], 'ieee80211_rx_list')
                self.assertEqual((skb['bytes'], skb['fragments'], len(set(skb['pages']))), (1768, n-1, n))
                self.assertEqual({(c['prefix'], c['queued'], c['missing']) for c in cuts},
                                 {(i, n, None) for i in range(n)} |
                                 {(n, i, None) for i in range(n)} | {(n, n, i) for i in range(n)})
                for c in cuts:
                    self.assertEqual(c['frontier'], 'mt76_npu_fill_rx_queue')
                    self.assertEqual(c['retained'], tuple(0 if j == c['missing'] else v
                                                         for j, v in enumerate(skb['virtual'])))
                if n == 7:
                    self.assertEqual([(x['kind'], x['retired'], x['next_ind']) for x in row['stale']],
                                     [('indication-stale', False, row['indication']),
                                      ('address-stale', True, (row['indication']+1) % 1536)])


if __name__ == '__main__':
    unittest.main()
