"""Regression over independently supplied W20/W22 full CODE files."""
import os
import unittest

import w22_child_runtime as m


def w(pc, addr, value, size=4):
    return (pc, 'w', addr, size, value)


def writes(t):
    return [e for e in t.mem if e[1] == 'w' and not m.STACK <= e[2] < m.STACK + 4096]


def io(t):
    return [e for e in t.mem if m.PORT <= e[2] < m.PORT + 4096 or e[2] in (m.PUB, m.PUB + 16)]


def port_sequence(empty):
    return [w(0x84004c40, 0x1ec031cc, 0x40),
            (0x84004c44, 'r', 0x1ec0304c, 4, 0x10000),
            w(0x84004cc6 if empty else 0x84004cb0, 0x1ec0324c, 0)]


def old_buffer(ring):
    return m.POOL + (ring * 1024 + m.RING_CUR[ring]) * 0x800


class TestFullCodePin(unittest.TestCase):
    def test_reject_unpinned_input_before_decode(self):
        with self.assertRaisesRegex(ValueError, 'full CODE SHA-256 mismatch'):
            m.Image('W22_CHILD', b'not a CODE image')


class TestW22RuntimePair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if 'W22_CHILD' not in os.environ:
            raise unittest.SkipTest('set W22_CHILD and W22_PARENT to local full CODE files')
        cls.parent = m.load('W22_PARENT')
        cls.child = m.load('W22_CHILD')
        cls.receipt = m.attest_pair(cls.parent, cls.child)

    def run_pair(self, ring, case, phase='boundary'):
        p, c = m.compare_trial(self.parent, self.child, ring, case, phase)
        # Includes PC order, width/value/address ordered memory trace, native link and state.
        self.assertEqual(p, c)
        return c

    def test_real_code_windows_and_startup_is_distinct(self):
        self.assertEqual(self.child.digest, 'e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54')
        self.assertEqual(self.parent.digest, '9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e')
        self.assertEqual((len(self.parent.code), len(self.child.code)), (1099244, 1099244))
        self.assertNotEqual(self.parent.digest, self.child.digest)
        expected_runtime = (0x84009da4, 0x84009e74, 0x84004c16, 0x84009e78)
        for image, key in ((self.parent, 'parent'), (self.child, 'child')):
            self.assertEqual(self.receipt[key]['runtime'], expected_runtime)
            self.assertEqual(m.decode(image, 0x84009e74), (4, ('jal', 1, 0x84004c16, 0x84009e78)))
            self.assertEqual(m.decode(image, 0x84055c32), (2, ('c.jalr', 25, 0x84055c34)))
        self.assertEqual(self.receipt['parent']['source_startup'],
                         (0x84055bf2, 'addi', 0x84055c32, 0x84004c16, 0x84055c34))
        self.assertEqual(self.receipt['child']['source_startup'],
                         (0x84055bf2, 'lui', 0x84055c32, 0x84057000, 0x84055c34))
        windows = self.receipt['equal_windows']
        self.assertEqual(windows['caller'][:2], (0x84009da4, 0x84009fc8))
        self.assertEqual(windows['original_pop'][0], 0x84004c16)
        self.assertGreater(windows['original_pop'][1], 0x84004cca)
        for name, (lo, hi, digest) in windows.items():
            with self.subTest(window=name):
                actual_parent = self.parent.region(lo, hi)
                actual_child = self.child.region(lo, hi)
                self.assertTrue(actual_parent == actual_child, 'local code windows differ')
                self.assertEqual(m.sha(actual_child), digest)
        self.assertTrue(self.parent.region(0x84055bf2, 0x84055bf6) != self.child.region(0x84055bf2, 0x84055bf6))
        self.assertEqual(m.sha(self.child.region(0x84057000, 0x84057090)), m.BODY_SHA)

    def test_reject_cross_label_and_in_memory_digest_change(self):
        for role, wrong in (('W22_CHILD', self.parent.code), ('W22_PARENT', self.child.code)):
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, 'full CODE SHA-256 mismatch'):
                m.Image(role, wrong)
        bad = bytearray(self.child.code)
        bad[m.CALL - m.BASE] ^= 1
        with self.assertRaisesRegex(ValueError, 'full CODE SHA-256 mismatch'):
            m.Image('W22_CHILD', bytes(bad))

    def check_selection(self, t, ring, owned):
        d = m.desc_addr(ring)
        self.assertIn((0x84009db2, 'r', m.CURSORS + 4 * ring, 4, m.RING_CUR[ring]), t.mem)
        self.assertIn((0x84009de8, 'r', m.RING_BASES + 4 * ring, 4, m.DESC + 0x8000 * ring), t.mem)
        self.assertEqual([e for e in t.mem if e[0] == 0x84009e2e],
                         [(0x84009e2e, 'r', d + 4, 4, 0x80000060 if owned else 0x800)])
        self.assertEqual(t.successor(0x84009e32), 0x84009e36 if owned else 0x84009fa4)
        if owned:
            self.assertEqual(t.successor(0x84009e40), 0x84009e56 if ring == 1 else 0x84009e44)
            self.assertEqual(t.successor(0x84009e4c), None if ring == 1 else 0x84009e56)
            self.assertEqual([e for e in t.mem if e[2] in m.STAT_PTRS],
                             [(0x84009e56, 'r', m.STAT_PTRS[ring], 4, m.STAT[ring])])
            self.assertIn((0x84009e6e, 'r', d + 8, 4, old_buffer(ring)), t.mem)

    def test_native_no_descriptor_both_rings(self):
        for ring in (0, 1):
            with self.subTest(ring=ring):
                t = self.run_pair(ring, 'no-descriptor')
                self.check_selection(t, ring, False)
                self.assertEqual((t.stop, t.pc, t.ra, t.args[0]), ('caller-return', m.END, m.END, 0))
                self.assertIs(t.outer_abi_ok, True)
                self.assertEqual(writes(t), [w(0x84009ef4, m.CURSORS + 4 * ring, m.RING_CUR[ring])])
                self.assertEqual(t.state['cursor'], m.RING_CUR)
                self.assertEqual(t.state['descriptor'], tuple((0x800, old_buffer(i)) for i in (0, 1)))
                self.assertEqual(t.state['publish'], (16, 1022))
                self.assertEqual(io(t), [])
                self.assertNotIn(m.CALL, t.pcs)
                self.assertNotIn(m.POP, t.pcs)
                self.assertIsNone(t.pop_a0)

    def check_prefix_and_pop(self, ring, case):
        pre = self.run_pair(ring, case, 'call')
        mid = self.run_pair(ring, case, 'pop-return')
        end = self.run_pair(ring, case)
        d, cur = m.desc_addr(ring), m.CURRENT[ring]
        empty = case == 'empty-pop'
        self.check_selection(pre, ring, True)
        self.assertEqual((pre.stop, pre.pc, pre.ra), ('before-call', 0x84009e74, m.END))
        self.assertIsNone(pre.pop_link)
        self.assertIsNone(pre.pop_a0)
        self.assertEqual((pre.hart_reads, io(pre)), ((), []))
        self.assertEqual(writes(pre), [w(0x84009e66, m.STAT[ring] + 0x104, 14 + ring)])
        self.assertEqual(pre.state['id_cursor'], cur)
        self.assertEqual(pre.state['cursor'], m.RING_CUR)
        self.assertEqual(pre.state['descriptor'][ring], (0x80000060, old_buffer(ring)))
        for p, q in ((pre, mid), (mid, end)):
            self.assertEqual(q.pcs[:len(p.pcs)], p.pcs)
            self.assertEqual(q.mem[:len(p.mem)], p.mem)
        self.assertEqual((mid.stop, mid.pc, mid.ra), ('at-pop-return', 0x84009e78, 0x84009e78))
        self.assertEqual(mid.successor(0x84009e74), 0x84004c16)
        self.assertEqual(mid.successor(0x84004c78), 0x84004cb4 if empty else 0x84004c7c)
        ret = 0x84004cca if empty else 0x84004cb2
        self.assertEqual(mid.successor(ret), 0x84009e78)
        self.assertEqual(mid.pop_link, 0x84009e78)
        self.assertEqual(mid.hart_reads, ((0x84004c16, 0),))
        self.assertIs(mid.pop_abi_ok, True)
        self.assertEqual(mid.pop_a0, 0xffffffff if empty else 2048 + cur)
        self.assertEqual(mid.args[0], mid.pop_a0)
        self.assertNotIn(0x84009e7a, mid.pcs)
        self.assertEqual(mid.state['cursor'], m.RING_CUR)
        self.assertEqual(mid.state['descriptor'], pre.state['descriptor'])
        self.assertEqual(mid.state['publish'], pre.state['publish'])
        ports = port_sequence(empty)
        self.assertEqual(io(mid), ports)
        pop_writes = [w(0x84004cba, m.STAT[2] + 0x54, 54)] if empty else [
            w(0x84004c84, m.ID_COUNT, 8), w(0x84004c8e, m.STAT[2] + 0x50, 30),
            w(0x84004ca2, m.ID_CUR, (cur + 1) % 128, 2),
        ]
        self.assertEqual(writes(mid), writes(pre) + [ports[0], *pop_writes, ports[2]])
        reads = [e for e in mid.mem if e[2] == m.TABLE + 2 * cur]
        self.assertEqual(reads, [] if empty else [(0x84004c9a, 'r', m.TABLE + 2 * cur, 2, 2048 + cur)])
        self.assertNotIn(0x84055c32, end.pcs)
        self.assertNotIn(0x84057000, end.pcs)
        return mid, end, d

    def test_native_ticket_pop_and_forward_boundary_both_rings(self):
        for ring in (0, 1):
            with self.subTest(ring=ring):
                mid, t, d = self.check_prefix_and_pop(ring, 'owned')
                self.assertEqual((mid.state['id_cursor'], mid.state['id_count']), ((m.CURRENT[ring] + 1) % 128, 8))
                self.assertEqual((mid.state['id_success'], mid.state['id_empty']), (30, 53))
                self.assertEqual(t.successor(0x84009e7a), 0x84009e7e)
                self.assertEqual(t.successor(0x84009eb6), 0x8400f1ea)
                self.assertEqual((t.stop, t.pc, t.ra), ('helper-entry', 0x8400f1ea, 0x84009eba))
                old_id = ring * 1024 + m.RING_CUR[ring]
                tag = m.SP - 0x70 + 0x2b
                self.assertEqual(t.args, (old_buffer(ring), 96, old_id, d + 0x10, tag))
                self.assertIn(w(0x84009de0, tag, 0, 1), t.mem)
                new_addr = ((m.POOL + t.pop_a0 * 0x800) & 0x3fffffff) | 0x80000000
                self.assertEqual(writes(t), writes(mid) + [w(0x84009e9e, d + 8, new_addr), w(0x84009eaa, d + 4, 0x800)])
                self.assertEqual(t.state['descriptor'][ring], (0x800, new_addr))
                self.assertEqual(t.state['descriptor'][1 - ring], mid.state['descriptor'][1 - ring])
                self.assertEqual(t.state['cursor'], m.RING_CUR)
                self.assertEqual(io(t), port_sequence(False))
                self.assertNotIn(0x84009eba, t.pcs)  # no software helper return

    def test_native_empty_pop_sentinel_and_runtime_return_both_rings(self):
        for ring in (0, 1):
            with self.subTest(ring=ring):
                mid, t, d = self.check_prefix_and_pop(ring, 'empty-pop')
                self.assertEqual((mid.state['id_cursor'], mid.state['id_count']), (m.CURRENT[ring], 7))
                self.assertEqual((mid.state['id_success'], mid.state['id_empty']), (29, 54))
                self.assertEqual(mid.state['caller_misses'], (31, 32))
                self.assertEqual(t.successor(0x84009e7a), 0x84009f18)
                self.assertEqual((t.stop, t.pc, t.ra, t.args[0]), ('caller-return', m.END, m.END, 1))
                self.assertIs(t.outer_abi_ok, True)
                self.assertEqual(writes(t), writes(mid) + [
                    w(0x84009f30, m.STAT[ring] + 0x54, 32 + ring),
                    w(0x84009f3a, m.FAIL, 38), w(0x84009f3e, d + 4, 0x800),
                    w(0x84009fc2 if ring == 0 else 0x84009f8c, m.PUB + 16 * ring, m.RING_CUR[ring]),
                    w(0x84009ef4, m.CURSORS + 4 * ring, (m.RING_CUR[ring] + 1) % 1024),
                ])
                self.assertEqual(t.state['cursor'][ring], (m.RING_CUR[ring] + 1) % 1024)
                self.assertEqual(t.state['cursor'][1 - ring], m.RING_CUR[1 - ring])
                self.assertEqual(t.state['descriptor'][ring], (0x800, old_buffer(ring)))
                self.assertEqual(t.state['publish'][ring], m.RING_CUR[ring])
                self.assertNotIn(m.NOTIFY, t.pcs)
                self.assertNotIn(m.FWD, t.pcs)

    def test_diagnostic_is_only_an_entry_boundary(self):
        t = self.run_pair(0, 'diagnostic')
        self.check_selection(t, 0, False)
        self.assertEqual(t.successor(0x84009fb8), 0x8400bad6)
        self.assertEqual((t.stop, t.pc, t.ra, t.args[0]), ('helper-entry', 0x8400bad6, 0x84009fbc, 0x96))
        self.assertEqual((io(t), writes(t)), ([], []))
        self.assertNotIn(m.POP, t.pcs)
        self.assertNotIn(0x84009fbc, t.pcs)


if __name__ == '__main__':
    unittest.main()
