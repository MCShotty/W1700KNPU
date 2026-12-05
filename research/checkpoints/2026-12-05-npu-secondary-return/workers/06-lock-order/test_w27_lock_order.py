"""Synthetic receipt unit fixtures only; no image, recorder, engine, or external input."""
from copy import deepcopy
import unittest

from w27_lock_order import Invalid, compare_prefix, validate

P, ACQ, REL = 0x84004d00, 0x840064b4, 0x8400651c
SELECT, BODY, HART_HELPER = 0x84059800, 0x8405981c, 0x84008000
RAM, GP, SEM = 0x3e900000, 0x3e9013a8, 0x1ec03000
LOCK, PTR, STAT = 0x3e901ba8, 0x3e901f08, 0x3e902018
CUR, TAB, TOTAL, TABLE = GP+0x7d8, GP+0x7e0, GP+0x7e4, 0x46240008
MASK = 0xffffffff


def jal(pc, target, rd):
    d = (target-pc) & 0x1fffff
    return ((d & 0x100000) << 11) | ((d & 0x7fe) << 20) | ((d & 0x800) << 9) | (d & 0xff000) | (rd << 7) | 0x6f


def reg(x, **changes):
    out = x.copy()
    for k, value in changes.items():
        out[int(k[1:])] = value
    return out


def sample(cut='complete', *, child=False, stats=True, hart=0, model=False, old=0x3fff, far=False):
    # Unknown helper PCs and ordinary unsampled instructions here are unit-fixture
    # placeholders, not assertions about native images or events from a real run.
    raw, guard = 0xa5c30003, 8
    initial = {RAM: bytearray(0x3000), SEM: bytearray(0x1000), TABLE-guard: bytearray(b'Z'*(32768+2*guard))}

    def put(regions, a, n, v):
        for b, data in regions.items():
            if b <= a and a+n <= b+len(data):
                data[a-b:a-b+n] = v.to_bytes(n, 'little')
                return
        raise AssertionError('bad unit-fixture address')

    sel, arg = 0xa3, hart << 8
    request = SEM+0x18c
    status = SEM+0x400*(hart % 4)+12
    release = status+0x200
    for a, n, v in ((TAB, 4, TABLE), (CUR, 2, old), (TOTAL, 4, MASK), (PTR, 4, STAT-0x18 if stats else 0),
                    (STAT, 4, MASK), (LOCK, 4, sel), (status, 4, 0x10000 | arg), (TABLE+2, 2, 2)):
        put(initial, a, n, v)

    visits, accesses, modeled, bounds = [], [], [], {}

    def visit(pc, word=None, x=None):
        visits.append([pc, word, x])

    def mem(label, pc, mode, a, n, v, x, word=None, **changes):
        if word is None:
            word = {('r', 2): 0x75783, ('r', 4): 0x72783, ('w', 2): 0xf71023, ('w', 4): 0xf72023}[mode, n]
            changes = dict(r14=a, r15=v if mode == 'w' else 0)
        bounds[label] = len(visits)
        accesses.append([len(visits), mode, a, n, v])
        visit(pc, word, reg(x, **changes))

    def identity(call, x):
        visit(call, jal(call, HART_HELPER, 1), x)
        csr = reg(x, r1=call+4)
        if model:
            modeled.append(len(visits))
        visit(HART_HELPER, 0xf1402573, csr)
        result = reg(csr, r10=hart)
        visit(HART_HELPER+4, 0x8082, result)
        visit(call+4, None, result)

    caller = 0x46510000 if far else 0x84001000
    resume = caller+(8 if far else 4)
    start = [0]+list(range(1, 32))
    start = reg(start, r2=0x46442e00, r3=GP, r10=raw)
    if far:
        delta = P+0x0e-caller
        upper = (delta+0x800) & 0xfffff000
        visit(caller, upper | 0x297, start)  # AUIPC t0
        visit(caller+4, ((delta & 0xfff) << 20) | 0x280e7, reg(start, r5=(caller+upper) & MASK))
        entry = reg(start, r1=resume, r5=(caller+upper) & MASK)
    else:
        visit(caller, jal(caller, P+0x0e, 1), start)
        entry = reg(start, r1=resume)
    visit(P+0x0e, None, entry)
    for off in (0x10, 0x12, 0x14, 0x18, 0x1c):
        visit(P+off)
    frame = reg(entry, r2=entry[2]-16, r8=raw, r10=LOCK)
    visit(P+0x1e, jal(P+0x1e, ACQ, 1), frame)
    acq = reg(frame, r1=P+0x22)
    visit(ACQ, None, acq)
    identity(0x840064bc, acq)
    mem('acq-select', 0x840064c4, 'r', LOCK, 4, sel, acq)
    mem('request', 0x840064e8, 'w', request, 4, 0x40 | arg, acq)
    mem('status', 0x840064f4, 'r', status, 4, 0x10000 | arg, acq)
    section = reg(acq, r10=0)
    visit(0x84006512, 0x8082, section)
    if child:
        visit(P+0x22, jal(P+0x22, SELECT, 0), section)
        visit(SELECT, None, section)
        visit(SELECT+8, 0x2811, reg(section, r10=raw))  # C.JAL +0x14
        body = reg(section, r1=SELECT+10, r10=raw)
        visit(BODY, None, body)
    else:
        visit(P+0x22, 0x7e018793, section)
        body = section

    # Exact native order, including four input loads before the table SH.
    data = {
        0x26: ('tab-read', 'r', TAB, 4, TABLE, 0x4394, dict(r15=TAB)),
        0x2c: ('cur-read', 'r', CUR, 2, old, 0x7d81d783, {}),
        0x30: ('total-read', 'r', TOTAL, 4, MASK, 0x4318, dict(r14=TOTAL)),
        0x40: ('ptr', 'r', PTR, 4, STAT-0x18 if stats else 0, 0x4210, dict(r12=PTR)),
        0x44: ('table', 'w', TABLE+2*old, 2, 3, 0x869023, dict(r8=raw, r13=TABLE+2*old)),
        0x4c: ('total', 'w', TOTAL, 4, 0, 0x7ee1a223, dict(r14=0)),
        0x54: ('stat-read', 'r', STAT, 4, MASK, 0x4e18, dict(r12=STAT-0x18)),
        0x58: ('stat', 'w', STAT, 4, 0, 0xce18, dict(r12=STAT-0x18, r14=0)),
    }
    order = (0x26, 0x28, 0x2c, 0x30, 0x32, 0x36, 0x38, 0x3c, 0x40, 0x42, 0x44,
             0x48, 0x4a, 0x4c, 0x50, 0x52) + ((0x54, 0x56, 0x58) if stats else ())
    for j, off in enumerate(order):
        if off in data:
            label, mode, a, n, v, w, regs = data[off]
            mem(label, BODY+4*(j+1) if child else P+off, mode, a, n, v, body, w, **regs)
        elif not child:
            visit(P+off)
    if child:
        glue = reg(body, r10=old+1)
        visit(BODY+0x60, 0x8082, glue)
        visit(SELECT+10, None, glue)
        epi = reg(glue, r15=old+1)
        visit(SELECT+12, jal(SELECT+12, P+0x5a, 0), epi)
    else:
        epi = reg(body, r15=old+1)
    visit(P+0x5a, None, epi)
    for off in (0x5c, 0x60, 0x64, 0x68, 0x6a, 0x6c):
        visit(P+off)
    new = (old+1) % 0x4000
    mem('cursor', P+0x6e, 'w', CUR, 2, new, entry, 0x7cf19c23, r15=new)
    for off in (0x72, 0x76, 0x7a):
        visit(P+off)
    rel = reg(entry, r10=LOCK)
    visit(P+0x7c, jal(P+0x7c, REL, 0), rel)
    visit(REL, None, rel)
    identity(0x84006524, rel)
    mem('rel-select', 0x8400652e, 'r', LOCK, 4, sel, rel)
    mem('release', 0x8400653c, 'w', release, 4, arg, rel)
    returned = reg(entry, r10=0)
    visit(0x84006544, 0x8082, returned)
    visit(resume, None, returned)
    last = len(visits)-1 if cut == 'complete' else bounds[cut]
    accesses = [row for row in accesses if row[0] < last]
    after = deepcopy(initial)
    for _, mode, a, n, v in accesses:
        if mode == 'w':
            put(after, a, n, v)
    return dict(variant='w27' if child else 'native', cut=cut, ret=0 if cut == 'complete' else None,
                hart=hart, hart_model='mhartid' if model else None, modeled=[i for i in modeled if i < last],
                visits=visits[:last+1], accesses=accesses, guard=guard, held_id=3, resident_slots=[1],
                regions=[[a, b.hex(), after[a].hex()] for a, b in initial.items()])


class OrderTests(unittest.TestCase):
    def test_normal_and_all_applicable_cuts(self):
        for case in (dict(old=5, stats=False), dict(hart=4, far=True), dict(child=True, hart=7, model=True)):
            complete = sample(**case)
            self.assertEqual(validate(complete)['observed_status_reads'], 1)
            expected = {'status': 2, 'table': 7, 'cursor': 11, 'release': 13}
            if case.get('stats', True):
                expected['stat'] = 10
            else:
                expected.update(cursor=9, release=11)
            for cut, n in expected.items():
                with self.subTest(case=case, cut=cut):
                    partial = compare_prefix(sample(cut, **case), complete)
                    self.assertEqual(partial, dict(cut=cut, complete=False, observed_status_reads=int(cut != 'status'), accesses=n))

    def test_pre_status_seed_is_not_an_observation(self):
        receipt = sample()
        receipt['accesses'].pop(2)  # Status bytes and claimed success unchanged.
        with self.assertRaises(Invalid):
            validate(receipt)
        receipt = sample('status')
        receipt['visits'].insert(-1, deepcopy(receipt['visits'][-1]))
        with self.assertRaises(Invalid):
            validate(receipt)

    def test_premature_stat_read_with_same_final_bytes(self):
        receipt = sample(child=True)
        rows = receipt['accesses']
        i, j = rows[7][0], rows[9][0]  # Table SH versus stat LW.
        visits = receipt['visits']
        visits[i][1:], visits[j][1:] = visits[j][1:], visits[i][1:]
        rows[7][1:], rows[9][1:] = rows[9][1:], rows[7][1:]
        with self.assertRaises(Invalid):
            validate(receipt)

    def test_no_pending_effect_or_fabricated_return(self):
        prefix = sample('table')
        prefix['regions'][-1][2] = sample()['regions'][-1][2]
        with self.assertRaises(Invalid):
            validate(prefix)
        prefix = sample('release')
        prefix['accesses'].append(sample()['accesses'][-1])
        with self.assertRaises(Invalid):
            validate(prefix)
        prefix = sample('release')
        prefix['ret'] = 0
        with self.assertRaises(Invalid):
            validate(prefix)
        receipt = sample()
        receipt['visits'].pop()  # Even the release store is not a caller return.
        with self.assertRaises(Invalid):
            validate(receipt)

    def test_edges_frames_and_model_are_evidence(self):
        for pc in (P+0x1e, P+0x7c):
            receipt = sample()
            witness = next(v for v in receipt['visits'] if v[0] == pc)
            witness[1] ^= 1 << 7  # Wrong link destination on the original transfer.
            with self.assertRaises(Invalid):
                validate(receipt)
        receipt = sample()
        receipt['visits'][-1][2][8] ^= 1
        with self.assertRaises(Invalid):
            validate(receipt)
        receipt = sample(hart=7, model=True)
        receipt['modeled'].append(receipt['accesses'][2][0])
        with self.assertRaises(Invalid):
            validate(receipt)
        receipt = sample(hart=7, model=True)
        receipt['visits'][receipt['modeled'][0]+1][2][5] ^= 1
        with self.assertRaises(Invalid):
            validate(receipt)

    def test_guard_residency_and_fixture_bound_prefix(self):
        receipt = sample('status')
        receipt['resident_slots'].append(0x3fff)
        with self.assertRaises(Invalid):
            validate(receipt)
        receipt = sample()
        row = receipt['regions'][-1]
        row[2] = '00'+row[2][2:]
        with self.assertRaises(Invalid):
            validate(receipt)
        with self.assertRaises(Invalid):
            compare_prefix(sample('table', old=5), sample(old=6))


if __name__ == '__main__':
    unittest.main()
