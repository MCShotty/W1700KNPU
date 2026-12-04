"""Focused C.LW controls and raw TX7 execution tests (local W22_TX7)."""
import os
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from unicorn import UC_PROT_READ, UC_PROT_EXEC, UC_HOOK_MEM_READ

import sem_port_native as sem


def r(pc, addr, size, value):
    return sem.Access(pc, "r", addr, size, value)


def w(pc, addr, size, value):
    return sem.Access(pc, "w", addr, size, value)


class LoadControls(unittest.TestCase):
    CODE = 0x47000000
    DEST_SEED = 0x7333beef
    MEM_SEED = 0x1234abcd

    def fixture(self):
        vm = sem._new_vm(arg0=0x2468ace0)
        vm.mem_map(self.CODE, sem.PAGE, UC_PROT_READ | UC_PROT_EXEC)
        # Hand-built test instructions: c.lw a1,92(a3); c.jr ra.
        sem.write_le(vm, self.CODE, 2, 0x4eec)
        sem.write_le(vm, self.CODE + 2, 2, 0x8082)
        vm.reg_write(sem.X[13], sem.PORT)
        vm.reg_write(sem.X[11], self.DEST_SEED)
        sem.write_le(vm, sem.PORT + 92, 4, self.MEM_SEED)
        return vm

    def test_decode_clw_fields(self):
        for word, want in (
            (0x4084, sem.CLW(9, 9, 0)), (0x4110, sem.CLW(12, 10, 0)),
            (0x4244, sem.CLW(9, 12, 4)), (0x4484, sem.CLW(9, 9, 8)),
            (0x40a4, sem.CLW(9, 9, 64)), (0x4eec, sem.CLW(11, 13, 92)),
            (0x5c7c, sem.CLW(15, 8, 124)),
        ):
            with self.subTest(word=hex(word)):
                self.assertEqual(sem.decode_c_lw(word), want)
        self.assertEqual(sem.decode_c_lw(0x4244).address(0xfffffffc), 0)
        for word in (0xceec, 0x4502, 0x4eed, 0x14eec):  # store, LWSP, wrong quadrant, too wide
            with self.subTest(reject=hex(word)):
                self.assertIsNone(sem.decode_c_lw(word))

    def test_distinct_rd_and_rs1_nonzero_offset_pending_versus_zero_reply(self):
        addr = sem.PORT + 92
        decoded = sem.CLW(11, 13, 92)
        vm = self.fixture()
        trace = sem._call(vm, self.CODE, 7, sem.Reply(self.CODE, addr, None))
        self.assertEqual((trace.pc, trace.last_pc, trace.a0), (self.CODE, self.CODE, None))
        self.assertEqual(trace.pending, sem.PendingRead(self.CODE, addr, decoded, self.DEST_SEED))
        self.assertEqual((trace.events, trace.port_reads, trace.readback), ((), 0, None))
        self.assertEqual(vm.reg_read(sem.X[11]), self.DEST_SEED)
        self.assertEqual(sem.read_le(vm, addr, 4), self.MEM_SEED)

        vm = self.fixture()
        trace = sem._call(vm, self.CODE, 7, sem.Reply(self.CODE, addr, 0))
        self.assertEqual((trace.pc, trace.last_pc, trace.a0), (sem.RETURN_PC, self.CODE + 2, 0x2468ace0))
        self.assertEqual((trace.pending, trace.readback), (None, sem.CompletedRead(self.CODE, addr, decoded, 0)))
        self.assertEqual((trace.events, trace.port_reads), ((r(self.CODE, addr, 4, 0),), 1))
        self.assertEqual(vm.reg_read(sem.X[11]), 0)

    def test_wrong_effective_address_stops_before_load(self):
        for base, dest, expected in (
            (sem.PORT, self.DEST_SEED, sem.PORT),  # would pass if uimm were ignored
            (sem.PORT + 4, sem.PORT, sem.PORT + 92),  # would pass if rd supplied the base
        ):
            with self.subTest(base=hex(base), expected=hex(expected)):
                vm = self.fixture()
                vm.reg_write(sem.X[13], base)
                vm.reg_write(sem.X[11], dest)
                reads = []
                vm.hook_add(UC_HOOK_MEM_READ, lambda _u, _op, a, _n, _v, _d: reads.append(a))
                with self.assertRaisesRegex(sem.AuditError, "withheld load did not reach the modeled port address"):
                    sem._call(vm, self.CODE, 7, sem.Reply(self.CODE, expected, None))
                self.assertEqual((vm.reg_read(sem.PC), vm.reg_read(sem.X[11]), reads), (self.CODE, dest, []))

    def test_reject_unpinned_raw(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "not-tx7.bin"
            path.write_bytes(b"unrelated synthetic input")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                sem.RawTX7(path)


HARTS = (0, 7)
SELECTORS = (0xa5a50003, 0xab00001f)  # slots 3 and 31, with unrelated high bits
SCENES = (
    ("live", sem.Ring(), 4, 0x123, False),
    ("live-wrap", sem.Ring(current=127, boundary=12, ticket=0x8001), 0, 0xffff8001, False),
    ("empty", sem.Ring(boundary=4), 3, 0xffffffff, True),
    ("empty-wrap", sem.Ring(current=127, boundary=0), 127, 0xffffffff, True),
)
S0_IN = 0x1beb0098


def generic_prefix(s0_pc, ra_pc, selector_pc, selector):
    return (w(s0_pc, sem.SP - 8, 4, S0_IN), w(ra_pc, sem.SP - 4, 4, sem.RETURN_PC),
            r(selector_pc, sem.SELECTOR, 4, selector))


def restore(ra_pc, s0_pc):
    return (r(ra_pc, sem.SP - 4, 4, sem.RETURN_PC), r(s0_pc, sem.SP - 8, 4, S0_IN))


def counts(traces):
    return len(traces), sum(t.port_reads for t in traces), sum(t.port_writes for t in traces)


class RawTX7Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if "W22_TX7" not in os.environ:
            raise unittest.SkipTest("W22_TX7 not set (local pinned raw CODE needed)")
        cls.tx7 = sem.RawTX7(os.environ["W22_TX7"])

    def assert_return(self, trace, ret_pc, a0, hart_pc, hart):
        self.assertEqual((trace.pc, trace.last_pc, trace.a0), (sem.RETURN_PC, ret_pc, a0))
        self.assertIsNone(trace.pending)
        self.assertEqual(trace.hart_reads, ((hart_pc, hart),))
        self.assertGreater(trace.code_hooks, 0)

    def assert_pop(self, pop, selector, hart, word, ring, cursor, a0, empty):
        slot, owner = (selector & 31) << 2, hart << 8
        read_addr = 0x1ec03000 | slot
        release = w(0x84004cc6 if empty else 0x84004cb0, 0x1ec03200 | slot, 4, owner)
        call = pop.call
        self.assert_return(call, 0x84004cca if empty else 0x84004cb2, a0, 0x84004c16, hart)
        self.assertEqual(call.port_events, (
            w(0x84004c40, 0x1ec03180 | slot, 4, owner | 0x40),
            r(0x84004c44, read_addr, 4, word), release,
        ))
        self.assertEqual(call.readback, sem.CompletedRead(0x84004c44, read_addr, sem.CLW(14, 14, 0), word))
        prefix = (r(0x84004c22, sem.SELECTOR, 4, selector), *call.port_events[:2],
                  r(0x84004c4a, sem.CURSOR, 2, ring.current), r(0x84004c52, sem.LIMIT, 4, ring.limit),
                  r(0x84004c72, sem.BOUNDARY, 2, ring.boundary), r(0x84004c76, sem.STATS_PTR, 4, sem.STATS))
        start = sem.RingState(ring.current, sem.INITIAL_TOTAL, sem.INITIAL_OK, sem.INITIAL_EMPTY)
        self.assertEqual(pop.before, start)
        if empty:
            branch = (r(0x84004cb6, sem.EMPTY_COUNT, 4, start.empty),
                      w(0x84004cba, sem.EMPTY_COUNT, 4, start.empty + 1))
            after = sem.RingState(cursor, start.total, start.ok, start.empty + 1)
        else:
            branch = (r(0x84004c80, sem.TOTAL, 4, 0xffffffff), w(0x84004c84, sem.TOTAL, 4, 0),
                      r(0x84004c8a, sem.OK_COUNT, 4, start.ok), w(0x84004c8e, sem.OK_COUNT, 4, start.ok + 1),
                      r(0x84004c94, sem.TABLE_PTR, 4, sem.TABLE),
                      r(0x84004c9a, sem.TABLE + 2 * ring.current, 2, ring.ticket),
                      w(0x84004ca2, sem.CURSOR, 2, cursor))
            after = sem.RingState(cursor, 0, start.ok + 1, start.empty)
        self.assertEqual(call.events, prefix + branch + (release,))
        self.assertEqual(pop.after, after)

    def test_native_port_sequences_and_caller_results(self):
        pops, tries, releases = [], [], []
        for hart, selector in product(HARTS, SELECTORS):
            slot, bank, owner = (selector & 31) << 2, (hart & 3) << 10, hart << 8
            with self.subTest(routine="release", hart=hart, slot=slot // 4):
                # An independent ordinary release call, not a continuation after a failed try.
                trace = self.tx7.release(hart, selector)
                releases.append(trace)
                self.assert_return(trace, 0x8400655a, 0, 0x84004212, hart)
                store = w(0x84006554, 0x1ec03200 | bank | slot, 4, owner)
                self.assertEqual(trace.port_events, (store,))
                self.assertIsNone(trace.readback)
                self.assertEqual(trace.events, generic_prefix(0x8400651e, 0x84006520, 0x84006528, selector)
                                 + restore(0x8400654a, 0x8400654c) + (store,))

            for label, word, result in (
                ("matching", 0xa5010043 | owner, 0),
                ("absent", 0, 0xffffffff),
                ("valid-bit-clear", 0xa5000043 | owner, 0xffffffff),
                ("wrong-owner", 0xa5010043 | ((hart ^ 1) << 8), 0xffffffff),
            ):
                with self.subTest(routine="acquire", hart=hart, slot=slot // 4, reply=label):
                    trace = self.tx7.try_acquire(hart, selector, word)
                    tries.append(trace)
                    self.assert_return(trace, 0x84006516, result, 0x84004212, hart)
                    addr = 0x1ec03000 | bank | slot
                    ports = (w(0x840064f2, 0x1ec03180 | slot, 4, owner | 0x40),
                             r(0x840064f4, addr, 4, word))
                    self.assertEqual(trace.port_events, ports)
                    self.assertEqual(trace.readback, sem.CompletedRead(0x840064f4, addr, sem.CLW(15, 14, 0), word))
                    self.assertEqual(trace.events, generic_prefix(0x840064b6, 0x840064b8, 0x840064c0, selector)
                                     + ports + restore(0x84006510, 0x84006512))
                for scene, ring, cursor, a0, empty in SCENES:
                    with self.subTest(routine="inline", hart=hart, slot=slot // 4, reply=label, scene=scene):
                        pop = self.tx7.pop(hart, selector, word, ring)
                        pops.append(pop.call)
                        self.assert_pop(pop, selector, hart, word, ring, cursor, a0, empty)

        self.assertEqual(counts(pops), (64, 64, 128))
        self.assertEqual(counts(tries), (16, 16, 16))
        self.assertEqual(counts(releases), (4, 0, 4))

    def test_withheld_response_stops_before_native_load(self):
        stalled = []
        for hart, selector in zip(HARTS, SELECTORS):
            slot, bank, owner = (selector & 31) << 2, (hart & 3) << 10, hart << 8
            request_addr = 0x1ec03180 | slot
            for generic in (False, True):
                with self.subTest(hart=hart, generic=generic):
                    if generic:
                        trace = self.tx7.try_acquire(hart, selector, None)
                        pc, addr = 0x840064f4, 0x1ec03000 | bank | slot
                        pending = sem.PendingRead(pc, addr, sem.CLW(15, 14, 0), sem.PORT)
                        store = w(0x840064f2, request_addr, 4, owner | 0x40)
                        prefix = generic_prefix(0x840064b6, 0x840064b8, 0x840064c0, selector)
                        hart_pc = 0x84004212
                    else:
                        pop = self.tx7.pop(hart, selector, None)
                        trace = pop.call
                        self.assertEqual(pop.before, sem.RingState(3, sem.INITIAL_TOTAL, sem.INITIAL_OK, sem.INITIAL_EMPTY))
                        self.assertEqual(pop.after, pop.before)
                        pc, addr = 0x84004c44, 0x1ec03000 | slot
                        pending = sem.PendingRead(pc, addr, sem.CLW(14, 14, 0), addr)
                        store = w(0x84004c40, request_addr, 4, owner | 0x40)
                        prefix = (r(0x84004c22, sem.SELECTOR, 4, selector),)
                        hart_pc = 0x84004c16
                    stalled.append(trace)
                    self.assertEqual((trace.pc, trace.last_pc, trace.a0), (pc, pc, None))
                    self.assertEqual((trace.pending, trace.readback), (pending, None))
                    self.assertEqual(trace.hart_reads, ((hart_pc, hart),))
                    self.assertEqual(trace.events, prefix + (store,))
                    self.assertEqual(trace.port_events, (store,))
        self.assertEqual(counts(stalled), (4, 0, 4))


if __name__ == "__main__":
    unittest.main()
