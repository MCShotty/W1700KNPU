"""Focused unittest fixtures; no native execution, hardware, or firmware writes."""
from copy import deepcopy
import os
from pathlib import Path
import unittest

import verify_rro_c9b0 as v

B = v.BASE
CURSOR = (0x3e904580, 0x3e902ac8, 0x3e904598)
MMIO_PTR = (0x3e90395c, 0x3e902a80, 0x3e904630)
GEN = (0x3e9021dc, 0x3e903958, 0x3e904584)
DESC_PTR = (0x3e902a94, 0x3e902aa4, 0x3e904638)
ID_TABLE = (0x3e902ad0, 0x3e902cfc, 0x3e9021f8)
BATCH = (0x3e9045f8, 0x3e901fd0, 0x3e902cee)
DEPTH = (256, 512, 1024)
STATS, POOL = 0x40004000, 0x12340000  # Inert test values, not a device map.
DIRECT, PAIR, COMPUTED, CSHORT, BELOW = B+0x2000, B+0x2100, B+0x2110, B+0xc870, B+0x2120


class Sketch:
    """In-memory listing-based test code. The CLI must reject its image digest."""
    def __init__(self):
        self.bytes = bytearray(0xd000)
        self.pc = B

    def put(self, w, n=4):
        i = self.pc-B
        self.bytes[i:i+n] = w.to_bytes(n, 'little')
        self.pc += n

    def imm(self, opcode, f, d, r, n):
        self.put(((n & 4095) << 20) | (r << 15) | (f << 12) | (d << 7) | opcode)

    def addi(self, d, r, n, f=0):
        self.imm(0x13, f, d, r, n)

    def lw(self, d, r, n=0, f=2):
        self.imm(0x03, f, d, r, n)

    def sw(self, r, a, n=0, f=2):
        n &= 4095
        self.put(((n >> 5) << 25) | (r << 20) | (a << 15) | (f << 12) | ((n & 31) << 7) | 0x23)

    def upper(self, d, n, op=0x37):
        self.put((n & 0xfffff000) | (d << 7) | op)

    def au(self, d, target):
        delta = target-self.pc
        upper = (delta+2048) & ~4095
        self.upper(d, upper, 0x17)
        return delta-upper

    def pointer(self, d, target):
        self.addi(d, d, self.au(d, target))

    def abs_load_byte(self, dest, reg, addr):
        self.lw(dest, reg, self.au(reg, addr), 4)

    def abs_store(self, src, reg, addr, f):
        self.sw(src, reg, self.au(reg, addr), f)

    def j(self, rd, target):
        n = (target-self.pc) & 0x1fffff
        self.put(((n >> 20) << 31) | ((n & 0x7fe) << 20) | ((n & 0x800) << 9)
                 | (n & 0xff000) | (rd << 7) | 0x6f)

    def br(self, f, a, b, target):
        n = (target-self.pc) & 0x1fff
        self.put(((n & 0x1000) << 19) | ((n & 0x7e0) << 20) | (b << 20) | (a << 15)
                 | (f << 12) | ((n & 0x1e) << 7) | ((n & 0x800) >> 4) | 0x63)

    def ci(self, f, rd, n, q=1):
        self.put((f << 13) | ((n & 32) << 7) | (rd << 7) | ((n & 31) << 2) | q, 2)

    def cs(self, r, n):
        self.put(0xc002 | ((n & 60) << 7) | ((n & 192) << 1) | (r << 2), 2)

    def clsp(self, r, n):
        self.put(0x4002 | ((n & 32) << 7) | (r << 7) | ((n & 28) << 2) | ((n & 192) >> 4), 2)

    def cmem(self, write, r, a, n=0):
        self.put((0xc000 if write else 0x4000) | ((n & 56) << 7) | ((n & 4) << 4)
                 | ((n & 64) >> 1) | ((a-8) << 7) | ((r-8) << 2), 2)

    def cr(self, d, s, add=False):
        self.put(0x8002 | (int(add) << 12) | (d << 7) | (s << 2), 2)

    def cshift(self, sub, d, n):
        self.put(0x8001 | (sub << 10) | ((d-8) << 7) | (n << 2), 2)

    def cj(self, target, link=False):
        n = (target-self.pc) & 0xfff
        self.put((0x2001 if link else 0xa001) | ((n & 0x800) << 1) | ((n & 0x10) << 7)
                 | ((n & 0x300) << 1) | ((n & 0x400) >> 2) | ((n & 0x40) << 1)
                 | ((n & 0x80) >> 1) | ((n & 0x0e) << 2) | ((n & 0x20) >> 3), 2)

    def cb(self, a, target, ne=False):
        n = (target-self.pc) & 0x1ff
        self.put((0xe001 if ne else 0xc001) | ((n & 0x100) << 4) | ((n & 0x18) << 7)
                 | ((a-8) << 7) | ((n & 0xc0) >> 1) | ((n & 6) << 2) | ((n & 0x20) >> 3), 2)


def sketch():
    w = Sketch()
    w.pc = DIRECT
    w.j(1, v.ENTRY)
    w.pc = PAIR
    w.imm(0x67, 0, 0, 5, w.au(5, v.ENTRY)+1)  # Mask bit zero; tail leaves RA alone.
    w.pc = COMPUTED
    w.imm(0x67, 0, 1, 6, 0)
    w.pc = CSHORT
    w.cj(v.ENTRY, link=True)
    w.pc = BELOW
    w.j(1, v.CUT)
    w.pc = v.ENTRY
    w.put(0x7139, 2)  # c.addi16sp sp,-64
    for r, slot in ((0, 4), (1, 60), (8, 56), (9, 52), *zip(range(18, 26), range(48, 16, -4))):
        w.cs(r, slot)
    w.sw(0, 2, 3, 0)
    for reg, addr in zip((14, 13, 11, 12), v.FLAGS):
        w.pointer(reg, addr)
    for reg in (14, 13, 11, 12):
        w.cmem(False, 15, reg)
        w.cb(15, B+0xc9ee)
    w.cs(0, 4)
    w.clsp(15, 4)
    w.ci(3, 14, 0x18)
    w.addi(14, 14, 0x69f)
    w.br(6, 14, 15, B+0xca26)
    w.lw(15, 2, 3, 4)
    w.ci(0, 15, 1)
    w.addi(15, 15, 255, 7)
    w.sw(15, 2, 3, 0)
    w.clsp(15, 4)
    w.ci(0, 15, 1)
    w.cs(15, 4)
    w.clsp(15, 4)
    w.br(7, 14, 15, B+0xca0c)
    w.pointer(11, B+0x1be98)
    w.pointer(10, B+0x1c700)
    w.ci(3, 9, 2)
    w.j(1, v.PRINTF)
    for k in range(3):
        w.pointer(24-2*k, CURSOR[k])
        w.pointer(23-2*k, MMIO_PTR[k])
    w.addi(9, 9, 0x400)
    w.ci(3, 18, 12)
    for k, h in enumerate(v.HELPERS):
        p = v.LAP+0x30*k
        assert w.pc == p
        w.lw(15, 24-2*k)
        w.lw(14, 23-2*k)
        w.cr(8, 9)
        w.cs(15, 8)
        w.lw(25, 14, 12)
        w.cj(p+0x20)
        w.ci(0, 8, -1)
        w.ci(0, 8, 16, 2)
        w.j(1, h)
        w.cshift(0, 8, 16)
        w.clsp(15, 8)
        w.cb(8, p+0x28)
        w.put(0x002c, 2)  # c.addi4spn a1,sp,8
        w.cr(10, 25)
        w.br(1, 25, 15, p+0x12)
        w.abs_store(15, 14, CURSOR[k], 2)
    w.addi(15, 18, 0x350)
    w.ci(0, 15, -1)
    w.cs(15, 12)
    w.cb(15, B+0xcb06, ne=True)
    w.cj(v.LAP)
    assert w.pc == v.WORKER_END

    for k, h in enumerate(v.HELPERS):
        w.pc = h
        at = lambda off: B+off+(h-v.HELPERS[0])
        w.ci(0, 2, -16)
        for reg, slot in ((8, 8), (9, 4), (1, 12)):
            w.cs(reg, slot)
        w.cr(9, 11)
        w.cmem(False, 8, 11)
        w.cj(v.ALLOC, link=True)
        w.cr(13, 10)
        w.ci(2, 15, -1)
        w.ci(2, 10, 1)
        w.br(0, 13, 15, at(0xc094))
        w.pointer(15, 0x3e901f04)
        w.cmem(False, 14, 15)
        w.lw(15, 14, 0x144+4*k)
        w.ci(0, 15, 1)
        w.sw(15, 14, 0x144+4*k)
        w.abs_load_byte(12, 12, GEN[k])
        w.cb(8, at(0xbffc), ne=True)
        w.ci(0, 12, 1)
        w.cshift(2, 12, 15)  # c.andi
        w.abs_store(12, 15, GEN[k], 0)
        w.pointer(15, 0x3e902ce4)
        w.cmem(False, 14, 15)
        w.pointer(11, DESC_PTR[k])
        w.cmem(False, 11, 11)
        w.addi(15, 13, 7, 1)
        w.cr(15, 14, True)
        w.addi(16, 8, 1, 1)
        w.addi(14, 8, 4, 1)
        w.ci(0, 15, 2, 2)
        w.pointer(10, ID_TABLE[k])
        w.cr(14, 11, True)
        w.cr(10, 16, True)
        w.upper(11, 0x80000000)
        w.cshift(0, 15, 2)
        w.sw(13, 10, 0, 1)
        w.put(0x8fcd, 2)  # c.or a5,a1
        w.ci(0, 13, 16, 2)
        w.ci(0, 12, 28, 2)
        for reg, off in ((15, 0), (13, 8), (12, 12)):
            w.cmem(True, reg, 14, off)
        w.upper(15, 0x800000)
        w.addi(15, 15, 0x100)
        w.cmem(True, 15, 14, 4)
        w.addi(15, 8, 1)
        w.addi(14, 0, DEPTH[k]-1)
        w.br(7, 14, 15, at(0xc09e))
        w.sw(0, 9)
        w.addi(8, 0, DEPTH[k]-1)
        w.abs_load_byte(15, 15, BATCH[k])
        w.ci(0, 15, 1)
        w.addi(15, 15, 255, 7)
        w.abs_store(15, 14, BATCH[k], 0)
        w.ci(0, 15, 24, 2)
        w.cshift(1, 15, 24)
        w.ci(2, 10, 0)
        w.br(5, 15, 0, at(0xc094))
        w.pointer(15, MMIO_PTR[k])
        w.cmem(False, 15, 15)
        w.cmem(True, 8, 15, 8)
        w.abs_store(0, 15, BATCH[k], 0)
        for reg, slot in ((1, 12), (8, 8), (9, 4)):
            w.clsp(reg, slot)
        w.ci(0, 2, 16)
        w.cr(1, 0)
        w.cmem(True, 15, 9)
        w.cb(15, at(0xc060), ne=True)
        w.addi(8, 0, DEPTH[k]-1)
        w.cj(at(0xc060))
        assert w.pc == v.HELPER_ENDS[k]
    return bytes(w.bytes)


def record(t, kind, pc, **fields):
    t['events'].append(dict(kind=kind, pc=pc, **fields))


def mem(t, kind, pc, addr, value, width=4, **labels):
    record(t, kind, pc, addr=addr, width=width, value=value, **labels)


def edge(t, pc, dest, kind='branch', **fields):
    record(t, kind, pc, next=dest, **fields)


def external(t, pc, dest, link, result):
    edge(t, pc, dest, 'external', link=link, resume=link, a0=result)


def startup(pin, zero=None, bound=False):
    # Samples of ordinary hypothetical data, not assignments to device memory.
    t = {'sha256': pin, 'entry': {'pc': v.ENTRY, 'sp': B+0x35e00}, 'events': []}
    if bound:
        t['entry'].update(ra=DIRECT+4, prev={'pc': DIRECT, 'next': v.ENTRY})
    for k, addr in enumerate(v.FLAGS):
        pc = B+0xc9ee+4*k
        value = 0 if k == zero else (1, 3, v.MASK, 0x80000000)[k]
        mem(t, 'load', pc, addr, value)
        edge(t, pc+2, pc+4 if value else B+0xc9ee)
        if not value:
            return t
    edge(t, B+0xca08, B+0xca0c)
    edge(t, B+0xca22, B+0xca26, 'run', taken=99999)
    external(t, B+0xca38, v.PRINTF, B+0xca3c, 0)
    return t


def helper_events(t, k, mmio, idx, result, batch=1):
    delta = v.HELPERS[k]-v.HELPERS[0]
    pc = lambda off: B+off+delta
    call = B+0xca88+0x30*k
    edge(t, call, v.HELPERS[k], 'call', link=call+4, stage='helper-attempt')
    external(t, pc(0xbfc6), v.ALLOC, pc(0xbfc8), result)
    edge(t, pc(0xbfce), pc(0xc094 if result == v.MASK else 0xbfd2))
    if result != v.MASK:
        gen, desc = 5, 0x40010000+0x5000*k
        mem(t, 'load', pc(0xbfda), 0x3e901f04, STATS)
        stat = STATS+0x144+4*k
        mem(t, 'load', pc(0xbfdc), stat, 17)
        mem(t, 'store', pc(0xbfe2), stat, 18)
        mem(t, 'load', pc(0xbfea), GEN[k], gen, 1)
        edge(t, pc(0xbfee), pc(0xbffc if idx else 0xbff0))
        if idx == 0:
            gen += 1
            mem(t, 'store', pc(0xbff8), GEN[k], gen, 1)
        mem(t, 'load', pc(0xc004), 0x3e902ce4, POOL)
        mem(t, 'load', pc(0xc00e), DESC_PTR[k], desc)
        slot = desc + 16*idx
        mem(t, 'store', pc(0xc032), ID_TABLE[k]+2*idx, result & 0xffff, 2)
        mem(t, 'store', pc(0xc03c), slot, 0x80000000 | ((POOL+128*result) & 0x3fffffff))
        mem(t, 'store', pc(0xc03e), slot+8, (result << 16) & v.MASK)
        mem(t, 'store', pc(0xc040), slot+12, (gen << 28) & v.MASK)
        mem(t, 'store', pc(0xc04a), slot+4, 0x800100, stage='cpu-queued')
        nowrap = idx+1 < DEPTH[k]
        edge(t, pc(0xc054), pc(0xc09e if nowrap else 0xc058))
        if nowrap:
            edge(t, pc(0xc0a0), pc(0xc060))
        mem(t, 'load', pc(0xc064), BATCH[k], batch, 1)
        new = (batch+1) & 255
        mem(t, 'store', pc(0xc072), BATCH[k], new, 1)
        edge(t, pc(0xc07c), pc(0xc080 if new & 0x80 else 0xc094))
        if new & 0x80:
            mem(t, 'load', pc(0xc088), MMIO_PTR[k], mmio)
            mem(t, 'store', pc(0xc08a), mmio+8, idx, stage='doorbell-write')
            mem(t, 'store', pc(0xc090), BATCH[k], 0, 1)
    edge(t, pc(0xc09c), call+4, 'return', stage='allocator-failed' if result == v.MASK else 'helper-return')


def lap(t, cursors=(0, 511, 7), plans=((), (), ()), batches=(1, 127, 1), targets=None):
    output = []
    for k in range(3):
        p, idx, plan, mmio = v.LAP+0x30*k, cursors[k], plans[k], 0x40001000+0x100*k
        target = (idx+sum(x != v.MASK for x in plan)) % DEPTH[k] if targets is None else targets[k]
        mem(t, 'load', p, CURSOR[k], idx)
        mem(t, 'load', p+4, MMIO_PTR[k], mmio)
        mem(t, 'load', p+12, mmio+12, target)
        edge(t, p+0x10, p+0x20, 'jump')
        for used, result in enumerate(plan, 1):
            assert idx != target and used <= 0x2400
            edge(t, p+0x24, p+0x12)
            helper_events(t, k, mmio, idx, result, batches[k])
            idx = (idx+1) % DEPTH[k] if result != v.MASK else idx
            edge(t, p+0x1e, p+0x28 if used == 0x2400 else p+0x20)
        if len(plan) != 0x2400:
            assert idx == target
            edge(t, p+0x24, p+0x28)
        mem(t, 'store', p+0x2c, CURSOR[k], idx, stage='cursor-writeback')
        output.append(idx)
    edge(t, B+0xcb0a, B+0xcb0c, 'run', taken=49999)
    edge(t, B+0xcb0c, v.LAP, 'jump')
    return tuple(output)


class VerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = sketch()
        cls.pin = v.sha(cls.code)  # Unit API only; cannot pass CLI check_pin.
        cls.p = v.Program(cls.code)

    def run_check(self, t, code=None):
        code = self.code if code is None else code
        return v.TraceCheck(self.p, self.code, code, v.sha(code), t).verify()

    def test_independent_branch_words(self):
        for pc, n, word, op, a, b, dest in (
            (B+0xc9f0, 2, 0xdffd, 'beq', 15, 0, B+0xc9ee),
            (B+0xcb0a, 2, 0xfff5, 'bne', 15, 0, B+0xcb06),
            (B+0xcb0c, 2, 0xb79d, 'jal', 0, 0, v.LAP),
            (B+0xca96, 4, 0xfefc97e3, 'bne', 25, 15, B+0xca84),
            (B+0x100, 4, 0x008000ef, 'jal', 0, 0, B+0x108),
        ):
            with self.subTest(pc=hex(pc)):
                i = v.decode(word.to_bytes(n, 'little'), pc, pc)
                self.assertEqual((i.size, i.op, i.a, i.b, i.target, i.end), (n, op, a, b, dest, pc+n))
        self.assertTrue(v.branch('bgeu', v.MASK, 0))
        self.assertFalse(v.branch('bge', v.MASK, 0))

    def test_cfg_proof_and_bad_backedge(self):
        self.assertEqual([g['address'] for g in self.p.gates], list(v.FLAGS))
        self.assertEqual(len(self.p.worker), 120)
        self.assertEqual(len(self.p.repeat), 56)
        self.assertTrue(set(v.FLAG_LOADS).isdisjoint(self.p.post))
        s = Sketch()
        s.bytes, s.pc = bytearray(self.code), B+0xcb0c
        s.cj(B+0xc9ee)
        with self.assertRaisesRegex(v.VerifyError, 're-enters startup'):
            v.Program(bytes(s.bytes))
        s.pc = v.LAP+0x10
        s.cj(v.LAP+0x25 & ~1)  # A 32-bit branch starts at +0x24; next mutate to its upper half.
        s.pc = v.LAP+0x10
        s.cj(v.LAP+0x26)
        with self.assertRaisesRegex(v.VerifyError, 'escapes local CFG'):
            v.Program(bytes(s.bytes))

    def test_pin_refuses_test_code(self):
        for pin in (v.ORIGINAL, v.SELECTED):
            with self.assertRaisesRegex(v.VerifyError, 'SHA-256 mismatch'):
                v.check_pin(self.code, pin)

    def test_each_zero_restarts_whole_gate(self):
        for k, addr in enumerate(v.FLAGS):
            with self.subTest(flag=hex(addr)):
                t = startup(self.pin, k, bound=True)
                mem(t, 'load', B+0xc9ee, v.FLAGS[0], 0)
                edge(t, B+0xc9f0, B+0xc9ee)
                r = self.run_check(t)
                self.assertEqual(r['next_local_pc'], B+0xc9ee)
                self.assertEqual(r['initial_zero_branches'][addr], 2 if k == 0 else 1)
                self.assertEqual(set(r['initial_flag_reads']), set(v.FLAGS[:k+1]))
                self.assertFalse(r['local_admitted'])
                self.assertEqual(r['cpu_events'], [])
                self.assertTrue(r['entry']['bound'])

    def test_retry_then_admit_then_recur_at_lap_not_gate(self):
        t = startup(self.pin, 3, bound=True)
        t['events'] += startup(self.pin)['events']
        lap(t)
        mem(t, 'sample', v.LAP, v.FLAGS[-1], 0)
        lap(t, plans=((v.MASK, 7), (8,), (9,)))
        r = self.run_check(t)
        self.assertEqual((r['lap_backedges'], r['next_local_pc']), (2, v.LAP))
        self.assertEqual(r['initial_flag_reads'], dict.fromkeys(v.FLAGS, 2))
        self.assertTrue(r['local_admitted'])
        sample, = r['samples_not_cpu_reads']
        self.assertTrue(sample['after_local_admission'])
        self.assertEqual(sample['value'], 0)
        self.assertEqual(r['external_retirement'], 'not-established')
        stages = [c['stage'] for c in r['cpu_events']]
        self.assertEqual((stages.count('helper-attempt'), stages.count('allocator-failed'),
                          stages.count('cpu-queued'), stages.count('doorbell-write')), (4, 1, 3, 1))
        self.assertTrue(all(x['record'] > sample['record'] for x in r['cpu_events'] if x['stage'] == 'cpu-queued'))
        coverage = {x['pc']: x for x in r['branch_coverage']}
        self.assertEqual((coverage[B+0xca22]['taken'], coverage[B+0xca22]['fallthrough']), (99999, 1))
        self.assertEqual((coverage[B+0xcb0a]['taken'], coverage[B+0xcb0a]['fallthrough']), (99998, 2))
        self.assertEqual((coverage[B+0xca96]['taken'], coverage[B+0xca96]['fallthrough']), (2, 2))
        self.assertEqual([x['value'] for x in r['cpu_events'] if x['pc'] == B+0xcace], [511, 0])

    def test_empty_lap_and_budget_exhaustion(self):
        t = startup(self.pin)
        lap(t)
        e = self.run_check(t)
        self.assertEqual([x['stage'] for x in e['cpu_events']], ['cursor-writeback']*3)
        t = startup(self.pin)
        lap(t, plans=((v.MASK,)*0x2400, (), ()), targets=(1, 511, 7))
        r = self.run_check(t)
        stages = [x['stage'] for x in r['cpu_events']]
        self.assertEqual(stages.count('allocator-failed'), 0x2400)
        self.assertNotIn('cpu-queued', stages)
        self.assertEqual(r['lap_backedges'], 1)
        c = next(x for x in r['branch_coverage'] if x['pc'] == B+0xca90)
        self.assertEqual((c['taken'], c['fallthrough']), (1, 0x23ff))

    def test_predecessors_bind_bytes_and_real_link_semantics(self):
        for site, size in ((DIRECT, 4), (CSHORT, 2)):
            t = startup(self.pin, zero=0)
            t['entry'].update(ra=site+size, prev={'pc': site, 'next': v.ENTRY})
            self.assertEqual(self.run_check(t)['entry']['status'], 'bound-direct')
            t['entry']['ra'] += 2
            with self.assertRaisesRegex(v.VerifyError, 'entry RA'):
                self.run_check(t)
        t = startup(self.pin, zero=0)
        value = B+0xd100  # PAIR AUIPC at B+0x2100, plus 0xb000.
        t['entry'].update(ra=B+0x100, prev={'pc': PAIR+4, 'next': v.ENTRY, 'before_ra': B+0x100,
                                           'setup_pc': PAIR, 'rs1_value': value})
        self.assertEqual(self.run_check(t)['entry']['status'], 'bound-adjacent-constant')
        self.assertIn(PAIR+4, {i['pc'] for i in v.direct_sites(self.code)})
        self.assertNotIn(BELOW, {i['pc'] for i in v.direct_sites(self.code)})
        t['entry']['prev']['rs1_value'] += 2
        with self.assertRaisesRegex(v.VerifyError, 'adjacent JALR setup'):
            self.run_check(t)

    def test_unobserved_or_computed_predecessor_is_not_bound(self):
        t = startup(self.pin)
        t['entry']['ra'] = DIRECT+4  # RA alone is not predecessor evidence.
        r = self.run_check(t)
        self.assertTrue(r['local_admitted'])
        self.assertEqual(r['entry']['status'], 'predecessor-unobserved')
        t['entry'].update(ra=COMPUTED+4, prev={'pc': COMPUTED, 'next': v.ENTRY, 'rs1_value': v.ENTRY+1})
        self.assertEqual(self.run_check(t)['entry']['status'], 'computed-predecessor-unresolved')
        t['claims'] = {'predecessor_bound': True}
        with self.assertRaisesRegex(v.VerifyError, 'unsupported predecessor_bound'):
            self.run_check(t)

    def test_below_gate_or_wrong_predecessor_rejected(self):
        t = startup(self.pin, zero=0)
        t['entry']['pc'] = v.LAP
        with self.assertRaisesRegex(v.VerifyError, 'not an interior PC'):
            self.run_check(t)
        t['entry'].update(pc=v.ENTRY, ra=BELOW+4, prev={'pc': BELOW, 'next': v.ENTRY})
        with self.assertRaisesRegex(v.VerifyError, 'not c9b0'):
            self.run_check(t)

    def test_checks_caller_in_active_image_and_not_changed_body(self):
        s = Sketch()
        s.bytes, s.pc = bytearray(self.code), DIRECT
        s.j(1, v.CUT)
        alternate = bytes(s.bytes)
        t = startup(v.sha(alternate), bound=True)
        with self.assertRaisesRegex(v.VerifyError, 'not c9b0'):
            self.run_check(t, alternate)
        t = startup(self.pin, bound=True)
        with self.assertRaisesRegex(v.VerifyError, 'different CODE'):
            self.run_check(t, alternate)
        s.bytes[v.ENTRY-B] ^= 4
        alternate = bytes(s.bytes)
        with self.assertRaisesRegex(v.VerifyError, 'body is not the original'):
            self.run_check(startup(v.sha(alternate)), alternate)
        s.bytes[v.ENTRY-B] ^= 4
        s.bytes[v.HELPERS[0]-B] ^= 4
        alternate = bytes(s.bytes)
        t = startup(v.sha(alternate))
        lap(t, plans=((3,), (), ()))
        with self.assertRaisesRegex(v.VerifyError, 'helper body was changed'):
            self.run_check(t, alternate)

    def test_no_skipping_branch_recheck_or_mislabeling_retired(self):
        t = startup(self.pin, zero=3)
        t['events'][-1]['next'] = v.CUT
        with self.assertRaisesRegex(v.VerifyError, 'wrong next'):
            self.run_check(t)
        t = startup(self.pin)
        t['events'][9]['taken'] -= 1
        with self.assertRaisesRegex(v.VerifyError, 'wrong taken'):
            self.run_check(t)
        t = startup(self.pin)
        lap(t, plans=((), (5,), ()))
        r = self.run_check(t)
        self.assertEqual(r['entry']['status'], 'predecessor-unobserved')
        u = deepcopy(t)
        u['claims'] = {'initial_gate_recurs': True}
        with self.assertRaisesRegex(v.VerifyError, 'cannot recur'):
            self.run_check(u)
        u = deepcopy(t)
        u['events'][-1]['next'] = B+0xc9ee
        mem(u, 'load', B+0xc9ee, v.FLAGS[0], 1)
        with self.assertRaisesRegex(v.VerifyError, 'wrong next'):
            self.run_check(u)
        for stage in ('helper-attempt', 'cpu-queued', 'doorbell-write'):
            with self.subTest(stage=stage):
                u = deepcopy(t)
                next(e for e in u['events'] if e.get('stage') == stage)['stage'] = 'retired'
                with self.assertRaisesRegex(v.VerifyError, 'retirement is not established'):
                    self.run_check(u)
        u = deepcopy(t)
        call = next(e for e in u['events'] if e['kind'] == 'call')
        call['stage'] = 'cpu-queued'
        with self.assertRaisesRegex(v.VerifyError, 'wrong claimed stage'):
            self.run_check(u)
        u = deepcopy(t)
        call = next(e for e in u['events'] if e['kind'] == 'call')
        call['link'] += 2
        with self.assertRaisesRegex(v.VerifyError, 'wrong link'):
            self.run_check(u)
        u = deepcopy(t)
        idx = next(k for k, e in enumerate(u['events']) if e.get('stage') == 'cpu-queued')
        u['events'].pop(idx-1)
        with self.assertRaisesRegex(v.VerifyError, 'expected store'):
            self.run_check(u)


class RetainedImageTests(unittest.TestCase):
    def original(self):
        path = os.environ.get('RRO_ORIGINAL_CODE')
        if not path:
            p = Path('.local/npu-quiescence/firmware/en7581_MT7996_npu_rv32.bin')
            if not p.is_file():
                self.skipTest('retained original CODE not configured')
        else:
            p = Path(path)
        code = p.read_bytes()
        v.check_pin(code, v.ORIGINAL)
        return code

    def test_original_bytes_with_synthetic_observations(self):
        code = self.original()
        p = v.Program(code)
        for zero in range(4):
            t = startup(v.ORIGINAL, zero)
            self.assertFalse(v.TraceCheck(p, code, code, v.ORIGINAL, t).verify()['local_admitted'])
        t = startup(v.ORIGINAL)
        lap(t)
        mem(t, 'sample', v.LAP, v.FLAGS[-1], 0)
        lap(t, plans=((v.MASK, 7), (8,), (9,)))
        r = v.TraceCheck(p, code, code, v.ORIGINAL, t).verify()
        self.assertEqual(r['lap_backedges'], 2)
        self.assertEqual(sum(e['stage'] == 'cpu-queued' for e in r['cpu_events']), 3)
        self.assertEqual(r['entry']['status'], 'predecessor-unobserved')

    def test_selected_bytes_if_configured(self):
        path = os.environ.get('RRO_SELECTED_CODE')
        if not path:
            self.skipTest('retained s8 selected CODE not configured')
        original, selected = self.original(), Path(path).read_bytes()
        v.check_pin(selected, v.SELECTED)
        i = v.decode(selected, v.HOOK)
        self.assertEqual((i.op, i.size, i.target), ('jal', 4, v.COLD_GATE))
        t = startup(v.SELECTED)
        lap(t)
        if v.same_body(original, selected, v.ENTRY, v.WORKER_END):
            self.assertEqual(v.TraceCheck(v.Program(original), original, selected, v.SELECTED, t).verify()['lap_backedges'], 1)
        else:
            with self.assertRaisesRegex(v.VerifyError, 'not the original'):
                v.TraceCheck(v.Program(original), original, selected, v.SELECTED, t)


if __name__ == '__main__':
    unittest.main()
