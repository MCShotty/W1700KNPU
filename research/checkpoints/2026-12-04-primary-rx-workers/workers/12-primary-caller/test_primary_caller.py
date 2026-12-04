"""Pure oracle tests. No loader, firmware image, Unicorn, or device needed."""
from dataclasses import replace
import unittest

import primary_caller_oracle as o

SP = 0x20002000
RINGS = (o.Ring(0x21000000, 511, 0x80), o.Ring(0x21002000, 301, 0x02))
WORD0, WORD1, UNION = 0x80000010, 0x01000001, 0x81000011


def pc(offset):
    return 0x84000000 + offset


def regs(**kw):
    x = [0, *(0x51000000 + i for i in range(1, 32))]
    x[2] = SP
    for i, v in o.LIVE.items():
        x[i] = v
    return update(tuple(x), **kw)


def update(x, **kw):
    y = list(x)
    for name, v in kw.items():
        y[int(name[1:])] = v
    return tuple(y)


class StaticSites(unittest.TestCase):
    def test_literal_rv32_call_encodings(self):
        for at, encoding, target in ((0xe4e0, 'ef108015', 0xf638), (0xe4ea, 'ef10e014', 0xf638),
                                     (0xe500, 'efb07fef', 0xa3f6), (0xe510, 'efb07fee', 0xa3f6)):
            with self.subTest(pc=hex(at)):
                self.assertEqual(o.jal(pc(at), bytes.fromhex(encoding), 1), pc(target))
                with self.assertRaises(o.Mismatch):
                    o.jal(pc(at), bytes.fromhex(encoding), 0)

    def test_site_identity_rejects_changed_lane_load_branch_or_link(self):
        code = bytearray(0xe520)
        for at, encoding in {
            0xa516: '8280', 0xe4de: '0145ef108015', 0xe4e6: '0545', 0xe4ea: 'ef10e014',
            0xe4f0: '0547', 0xe4f6: '83c70a006315f7000145efb07fef',
            0xe504: '83c70a0005476315f7000545efb07fee', 0xe514: '83c70a000547631ef710',
        }.items():
            raw = bytes.fromhex(encoding)
            code[at:at+len(raw)] = raw
        o.check_sites(code)
        for at, mask in ((0xe50e, 0x04), (0xe4f7, 0x40), (0xe50b, 0x10), (0xe500, 0x80)):
            with self.subTest(pc=hex(at)):
                bad = code.copy()
                bad[at] ^= mask
                with self.assertRaises(o.Mismatch):
                    o.check_sites(bad)

    def test_expected_path_partitions(self):
        skip = tuple(map(pc, (0xe4ee, 0xe4f0, 0xe4f2, 0xe4f4, 0xe4f6, 0xe4fa,
                              0xe504, 0xe508, 0xe50a, 0xe514)))
        for feature in (0, 2, 255):
            self.assertEqual(o.caller_path(feature), skip)
        active = o.caller_path(1)
        self.assertEqual(tuple(x for x in active if x >= pc(0xe4de)),
                         tuple(map(pc, (0xe4ee, 0xe4f0, 0xe4f2, 0xe4f4, 0xe4f6, 0xe4fa,
                                        0xe4fe, 0xe500, 0xe504, 0xe508, 0xe50a, 0xe50e, 0xe510, 0xe514))))
        for i, at in enumerate((0xe500, 0xe510)):
            j = active.index(pc(at))
            self.assertEqual(active[j+1], pc(0xa3f6))
            self.assertEqual(active[active.index(pc(0xa516), j) + 1], pc(at + 4))
            self.assertIn(pc((0xa460, 0xa4f2)[i]), active[j:active.index(pc(0xa516), j)])
        self.assertEqual(o.TX_PATHS, ((pc(0xe4de), pc(0xe4e0), pc(0xf638)),
                                      tuple(map(pc, (0xe4e4, 0xe4e6, 0xe4e8, 0xe4ea, 0xf638)))))


class EmptyPrimary(unittest.TestCase):
    def test_distinct_lanes_and_exact_read_widths(self):
        for lane, reads in enumerate((
            ((0xa41c, 0x3e902cec, 2, 511), (0xa45a, 0x3e902aa8, 4, 0x21000000),
             (0xa460, 0x210017fe, 1, 0x80)),
            ((0xa5f2, 0x3e902aac, 2, 301), (0xa4ec, 0x3e901f48, 4, 0x21002000),
             (0xa4f2, 0x21002e26, 1, 0x02)),
        )):
            with self.subTest(lane=lane):
                self.assertEqual(o.head_reads(lane, RINGS[lane]),
                                 tuple(o.Access(pc(at), 'r', a, n, v) for at, a, n, v in reads))
        with self.assertRaises(o.Mismatch):
            o.Ring(0x21000000, 512, 0)
        with self.assertRaises(o.Mismatch):
            o.Ring(0x21000000, 0, 0x81)

    def test_return_requires_native_return_instruction_link_and_restore(self):
        # Model only snapshots consumed by the oracle, not an emulator or an executed test case.
        for lane, at, code in ((0, 0xe500, 'efb07fef'), (1, 0xe510, 'efb07fee')):
            with self.subTest(lane=lane):
                link = pc(at+4)
                site = o.Step(pc(at), bytes.fromhex(code), regs(x10=lane), UNION)
                entered = update(site.x, x1=link)
                scan = update(entered, x2=SP-0x50, x9=RINGS[lane].head, x18=1-lane, x24=256, x25=lane)
                body = tuple(o.Step(a, b'\x82\x80' if a == pc(0xa516) else b'',
                                    scan if a == pc(0xa4e0) else entered, UNION) for a in o.empty_path(lane))
                ret_edge = o.Step(link, b'', entered, UNION)
                span = (site, *body, ret_edge)
                accesses = o.empty_call(span, lane, RINGS[lane])
                self.assertEqual(len(accesses), 29)
                self.assertEqual(accesses[0], o.Access(pc(0xa3f8), 'w', SP-0x2c, 4, entered[25]))
                self.assertEqual(accesses[-1], o.Access(pc(0xa512), 'r', SP-0x34, 4, entered[27]))
                for broken in ((site, replace(body[0], x=update(entered, x1=link-4)), *body[1:], ret_edge),
                               (*span[:-2], replace(span[-2], raw=b'\x01\x00'), ret_edge),
                               span[:-1],
                               (*span[:-2], replace(span[-2], x=update(entered, x9=0)),
                                replace(ret_edge, x=update(entered, x9=0)))):
                    with self.assertRaises(o.Mismatch):
                        o.empty_call(broken, lane, RINGS[lane])


def skipped_trace():
    x = regs(x10=WORD1)
    first_load = update(x, x15=WORD0)
    pre_or = update(first_load, x14=1)
    stored = update(pre_or, x10=UNION)
    tested = update(stored, x15=2)
    # Synthetic snapshots for a feature byte of 2, retaining both loads in the memory trace.
    steps = tuple(o.Step(pc(a), b'', rr, work) for a, rr, work in (
        (0xe4ee, x, WORD0), (0xe4f0, first_load, WORD0), (0xe4f2, pre_or, WORD0),
        (0xe4f4, stored, WORD0), (0xe4f6, stored, UNION), (0xe4fa, tested, UNION),
        (0xe504, tested, UNION), (0xe508, tested, UNION), (0xe50a, tested, UNION), (0xe514, tested, UNION)))
    accesses = (o.Access(pc(0xe4ee), 'r', SP+0x30, 4, WORD0),
                o.Access(pc(0xe4f4), 'w', SP+0x30, 4, UNION),
                o.Access(pc(0xe4f6), 'r', 0x3e90472c, 1, 2),
                o.Access(pc(0xe504), 'r', 0x3e90472c, 1, 2))
    def frame(val):
        return b'\xab'*0x30 + val.to_bytes(4, 'little') + b'\xcd'*0x4c
    return o.Trace(steps, accesses, frame(WORD0), frame(UNION))


class CallerGlue(unittest.TestCase):
    def test_two_feature_reads_and_full_word_or(self):
        t = skipped_trace()
        self.assertEqual(o.check_caller(t, 2, WORD0, WORD1, RINGS), UNION)
        for bad in (replace(t, mem=t.mem[:-1]),
                    replace(t, mem=(replace(t.mem[0], width=2), *t.mem[1:])),
                    replace(t, after_frame=t.after_frame[:-1]+b'\x00'),
                    replace(t, steps=(*t.steps[:-1], replace(t.steps[-1], work=WORD1)))):
            with self.assertRaises(o.Mismatch):
                o.check_caller(bad, 2, WORD0, WORD1, RINGS)
        with self.assertRaises(o.Mismatch):
            o.check_caller(t, 1, WORD0, WORD1, RINGS)


if __name__ == '__main__':
    unittest.main()
