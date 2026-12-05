"""In-memory schema test vectors only; no capture generator or guest execution."""
import json
import unittest
from hashlib import sha256

import dual_return as v

RAM, GP, SEM, PTR = 0x3e900000, 0x3e902000, 0x49000000, 0x3e901f08
FILL_PC = 0x84001000   # placeholder where the sources supply no access PC


class Vectors:
    def __init__(self, stats=True, selected=False, swapped=False):
        sb, rb = (0x46280000, 0x46240000) if swapped else (0x46240000, 0x46280000)
        self.bases = (RAM, sb, rb)
        self.stats = 0x3e903000 if stats else 0
        self.raw = [0x2345, 0x4321]
        self.prod, cons, nxt = ((2, 0x6fff), (0x3ffe, 0x6ffb), (3, 0)) if swapped else (
            (0x3fff, 17), (0x3ffb, 13), (0, 18))
        rs = [0x84005100, 0x84005110, 0x84005114, 0x84005170, 0x3e901bc0, 0x3e901bb4]
        ss = (0x84004d0e, 0x84004d1e, 0x84004d22, 0x84004d7c, 0x3e901ba8, 0x3e901ba4)
        abi = [0x00021000, GP, 0x314000, *range(12)]
        # Synthetic layout pins; overlapping semaphore ports are deliberately allowed.
        ports = [[SEM+4, SEM+8, SEM+12], [SEM+4, SEM+16, SEM+12]]
        code = '3'*64 if selected else v.PARENT
        self.pins = dict(code=code, path='w27' if selected else 'native', hart=2, abi=abi,
                         held=self.raw.copy(), tables=[sb, rb], stats=self.stats, sem=SEM,
                         ports=ports, regular=rs, runs={})
        init = [bytearray([0x96])*0x5000, bytearray([0xa5])*0x9000, bytearray([0x5a])*0xf000]
        sp, rp = self.prod
        tab, rtab = sb+0x100, rb+0x100
        self.set(init, PTR, 4, self.stats)
        self.set(init, GP-0x7e8, 4, 0x7000)
        for j, (base, meta, total, slot, table, cap, p) in enumerate((
                (tab, ss, GP+0x7e4, 0x1d, GP+0x7e0, 0x4000, GP+0x7d8),
                (rtab, rs, 0x3e901bb0, 0x14, GP+0x7dc, 0x7000, GP+0x7ec))):
            for a, n, x in ((meta[4], 4, slot), (meta[5], 2, cons[j]), (p, 2, self.prod[j]),
                            (table, 4, base), (total, 4, (0xffffffff, 6)[j])):
                self.set(init, a, n, x)
            for k in range(4):
                self.set(init, base+2*((cons[j]+k) % cap), 2, 11+j*10+k)
            # A stale copy outside the resident arc is not a resident token.
            self.set(init, base+2*nxt[j], 2, self.raw[j])
        if stats:
            self.set(init, self.stats+0x18, 4, 9)
            self.set(init, self.stats+0x4c, 4, 0xffffffff)

        def access(op, a, n, x, pc=FILL_PC):
            return [op, pc, a, n, x]

        def sec(op, a, n, x, native_pc):
            return access(op, a, n, x, FILL_PC if selected else native_pc)

        sbody = [sec('r', GP+0x7e0, 4, tab, 0x84004d26), sec('r', GP+0x7d8, 2, sp, 0x84004d2c),
                 sec('r', GP+0x7e4, 4, 0xffffffff, 0x84004d30), sec('r', PTR, 4, self.stats, 0x84004d40),
                 sec('w', tab+2*sp, 2, self.raw[0], 0x84004d44), sec('w', GP+0x7e4, 4, 0, 0x84004d4c)]
        rbody = [access('r', GP+0x7ec, 2, rp), access('r', GP-0x7e8, 4, 0x7000),
                 access('r', GP+0x7dc, 4, rtab), access('r', 0x3e901bb0, 4, 6), access('r', PTR, 4, self.stats),
                 access('w', rtab+2*rp, 2, self.raw[1]), access('w', 0x3e901bb0, 4, 7),
                 access('w', GP+0x7ec, 2, nxt[1])]
        patches = [[(tab+2*sp, 2, self.raw[0]), (GP+0x7e4, 4, 0), (GP+0x7d8, 2, nxt[0])],
                   [(rtab+2*rp, 2, self.raw[1]), (0x3e901bb0, 4, 7), (GP+0x7ec, 2, nxt[1])]]
        if stats:
            a, b = self.stats+0x18, self.stats+0x4c
            sbody += [sec('r', a, 4, 9, 0x84004d54), sec('w', a, 4, 10, 0x84004d58)]
            rbody += [access('r', b, 4, 0xffffffff), access('w', b, 4, 0)]
            patches[0].append((a, 4, 10))
            patches[1].append((b, 4, 0))
        sbody += [['wrap', 0x84004d5a, 3 if swapped else 0x4000],
                  access('w', GP+0x7d8, 2, nxt[0], 0x84004d6e)]
        if selected:
            sbody = [['select', 0x84059800, 0, self.raw[0]], ['body', 0x8405981c, self.raw[0]]] + sbody

        self.doc = {}
        for order in ('SR', 'RS'):
            guest, run = 'vector-guest-'+order, 'vector-run-'+order
            calls = [[0x10004, 0x10008], [0x10014, 0x10018]]
            self.pins['runs'][order] = dict(guest=guest, run=run, calls=calls)
            mem, rows, cuts = [x.copy() for x in init], [], []

            def snapshot(i):
                cuts.append([i, guest, run, [x.hex() for x in mem]])

            for i, kind in enumerate(order):
                j = 0 if kind == 'S' else 1
                entry, site, acquired, tail, lock, _ = (ss, rs)[j]
                origin, link = calls[i]
                req, status, rel = ports[j]
                slot = (0x1d, 0x14)[j]
                snapshot(len(rows))
                step = [['enter', origin, entry, link, self.raw[j], abi.copy()],
                        ['acquire', site, 0x840064b4, acquired, lock],
                        access('r', lock, 4, slot), access('w', req, 4, 0x240),
                        access('r', status, 4, 0x10200, 0x840064f4),
                        ['acquired', acquired, acquired, 0] + ([self.raw[j]] if j == 0 else [])]
                step += [x.copy() for x in (sbody, rbody)[j]]
                step += [['release', tail, 0x8400651c, link, lock, abi.copy()], access('r', lock, 4, slot),
                         access('w', rel, 4, 0x200, 0x84006554), ['return', link, link, 0, abi.copy()]]
                rows.extend([k, *row] for k, row in enumerate(step, len(rows)))
                for patch in patches[j]:
                    self.set(mem, *patch)
                snapshot(len(rows)-1)
            self.doc[order] = dict(code=code, order=order, guest=guest, run=run, hart=2, rows=rows, cuts=cuts)

    def set(self, buffers, a, n, x):
        for base, buf in zip(self.bases, buffers):
            if base <= a and a+n <= base+len(buf):
                buf[a-base:a-base+n] = x.to_bytes(n, 'little')
                return
        raise AssertionError('bad test vector address')

    def change_cut(self, order, i, a, n, x):
        cut = self.doc[order]['cuts'][i][3]
        buffers = [bytearray.fromhex(h) for h in cut]
        self.set(buffers, a, n, x)
        cut[:] = [buf.hex() for buf in buffers]

    def pinned_buffers(self):
        # Test the pin gate without writing any files or issuing capture attestations.
        data = [json.dumps(self.doc[k]).encode() for k in ('SR', 'RS')]
        for k, buf in zip(('SR', 'RS'), data):
            self.pins['runs'][k]['sha256'] = sha256(buf).hexdigest()
        return data

    def verify(self):
        return v.verify_pair(self.pins, *self.pinned_buffers())


class CompositionTests(unittest.TestCase):
    def test_native_wrap_both_orders_and_distinct_stat_words(self):
        f = Vectors()
        result = f.verify()
        self.assertEqual(result['write_bytes'], {'S': 12, 'R': 12})
        sr = f.doc['SR']['cuts']
        self.assertNotEqual(result['mid_sha256']['SR'], result['mid_sha256']['RS'])
        self.assertEqual(result['final_sha256'], sha256(b''.join(map(bytes.fromhex, sr[3][3]))).hexdigest())

    def test_selector_null_stats_swapped_arenas_and_wrapped_residents(self):
        self.assertEqual(Vectors(stats=False, selected=True, swapped=True).verify()['write_bytes'],
                         {'S': 8, 'R': 8})

    def test_missing_second_phase_and_missing_selected_body_mark(self):
        f = Vectors()
        doc = f.doc['RS']
        del doc['rows'][doc['cuts'][1][0]+1:]
        with self.assertRaisesRegex(v.Reject, 'missing phase'):
            f.verify()
        f = Vectors(selected=True)
        f.verify()  # Includes the selected path with a pre-wrap value of 0x4000.
        next(r for r in f.doc['SR']['rows'] if r[1] == 'body')[1] = 'unobserved'
        with self.assertRaisesRegex(v.Reject, 'unexpected body'):
            f.verify()

    def test_wrong_release_owner_and_wrong_acquire_argument(self):
        f = Vectors()
        rel = [r for r in f.doc['RS']['rows'] if r[1] == 'release'][1]
        rel[4] = f.pins['runs']['RS']['calls'][0][1]  # wrong caller link, same hart
        with self.assertRaisesRegex(v.Reject, 'unexpected release'):
            f.verify()
        f = Vectors()
        next(r for r in f.doc['SR']['rows'] if r[1] == 'acquire')[5] = f.pins['regular'][4]
        with self.assertRaisesRegex(v.Reject, 'unexpected acquire'):
            f.verify()

    def test_stats_cross_write_rejected_even_with_correct_postimages(self):
        f = Vectors()
        row = next(r for r in f.doc['SR']['rows'] if r[1] == 'w' and r[3] == f.stats+0x18)
        row[3] = f.stats+0x4c
        with self.assertRaisesRegex(v.Reject, 'unexpected w row'):
            f.verify()

    def test_shared_stats_pointer_is_an_observation_not_even_an_idempotent_store(self):
        f = Vectors()
        next(r for r in f.doc['RS']['rows'] if r[1] == 'r' and r[3] == PTR)[1] = 'w'
        with self.assertRaisesRegex(v.Reject, 'unexpected r row'):
            f.verify()

    def test_interstage_guard_change_and_stale_stage_entry(self):
        f = Vectors()
        for i in (2, 3):  # second step still has a locally consistent image
            f.change_cut('SR', i, f.bases[1], 1, 0)
        with self.assertRaisesRegex(v.Reject, 'interstage bytes'):
            f.verify()
        f = Vectors()
        cuts = f.doc['SR']['cuts']
        cuts[2][3] = cuts[0][3].copy()
        with self.assertRaisesRegex(v.Reject, 'interstage bytes'):
            f.verify()

    def test_spliced_provenance_cut_anchor_and_unpinned_edit(self):
        f = Vectors()
        f.doc['SR']['cuts'][2][1:3] = f.doc['RS']['cuts'][2][1:3]
        with self.assertRaisesRegex(v.Reject, 'pinned guest/run'):
            f.verify()
        f = Vectors()
        f.doc['SR']['cuts'][2][0] += 1
        with self.assertRaisesRegex(v.Reject, 'misanchored cut'):
            f.verify()
        f = Vectors()
        sr, rs = f.pinned_buffers()
        with self.assertRaisesRegex(v.Reject, 'receipt bytes not pinned'):
            v.verify_pair(f.pins, sr+b' ', rs)

    def test_full_postimage_and_common_seed(self):
        f = Vectors()
        for i in (1, 2):  # seam equality alone cannot excuse a write outside the footprint
            f.change_cut('SR', i, f.bases[2], 1, 0)
        with self.assertRaisesRegex(v.Reject, 'full postimage mismatch'):
            f.verify()
        f = Vectors()
        for i in range(4):
            f.change_cut('RS', i, f.bases[2], 1, 0)
        with self.assertRaisesRegex(v.Reject, 'different initial bytes'):
            f.verify()

    def test_held_back_token_and_no_room(self):
        f = Vectors()
        f.change_cut('SR', 0, f.bases[1]+0x100+2*(f.prod[0]-1), 2, f.raw[0])
        with self.assertRaisesRegex(v.Reject, 'already resident'):
            f.verify()
        f = Vectors()
        f.change_cut('SR', 0, 0x3e901ba4, 2, 0)
        with self.assertRaisesRegex(v.Reject, 'does not have room'):
            f.verify()

    def test_no_alias_or_cross_dependency_even_if_final_bytes_could_match(self):
        f = Vectors()
        f.pins['stats'] = 0x3e901bb0-0x18
        with self.assertRaisesRegex(v.Reject, 'aliased'):
            f.verify()
        a, b = v.Step([], (), {7}, {0, 1}), v.Step([], (), {9}, {1, 2})
        with self.assertRaisesRegex(v.Reject, 'overlapping ordinary byte writes'):
            v.disjoint(a, b)
        b.writes, b.reads = {2, 3}, {1, 9}
        with self.assertRaisesRegex(v.Reject, 'cross-stage read dependency'):
            v.disjoint(a, b)


if __name__ == '__main__':
    unittest.main()
