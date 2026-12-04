"""Pure synthetic unit fixtures; no Unicorn, loader, checkout, device, or replay."""
import unittest

from cold_observer import RESET_PC, ResetTap, irq_window
from cold_pair import View, bind_cold, canonical, digest, overlay, wrapper_bind
from cold_trace import (BRIDGE, CEILING, GATE, GATE_CALL, GATE_RESUME, HELPERS, NATIVE_CALLS,
                        PUBLIC, RX, SLOT, START, STOCK_S0, Trace, need, transfer)

BASE, SRAM = 0x84000000, 0x3e900000
STATE, ADM = SRAM+0x6000, SRAM+0x6104
POLL, WINDOW = 0x840400b2, 0x84047400
CALLER_SP, CALLER_RA, CALLER_S0 = SRAM+0x4000, 0x84001110, SRAM+0x120
NOP = b'\x01\x00'


def jal(pc, dest, rd=1):
    d = (dest-pc) & 0x1fffff
    w = (0x6f | rd << 7 | (d >> 20) << 31 | (d >> 1 & 1023) << 21 |
         (d >> 11 & 1) << 20 | (d & 0xff000))
    return w.to_bytes(4, 'little')


class Fake:
    def __init__(self):
        self.r = [0]*32
        self.hart, self.pc = 0, 0
        self.bytes = {}
        self.regions = [(BASE, CEILING-1, 7), (SRAM, SRAM+0x7fff, 3)]

    def mem_regions(self):
        return iter(self.regions)

    def mem_read(self, addr, n):
        if not any(lo <= addr and addr+n-1 <= hi for lo, hi, _ in self.regions):
            raise AssertionError(f'Unexpected host buffer probe at {addr:#x}')
        return bytes(self.bytes.get(addr+i, 0) for i in range(n))

    def put(self, addr, raw):
        self.bytes.update((addr+i, v) for i, v in enumerate(raw))

    def word(self, addr, value):
        self.put(addr, value.to_bytes(4, 'little'))


class TestTrace(unittest.TestCase):
    def setup_trace(self, *, candidate=False):
        self.vm = vm = Fake()
        self.trace = Trace(vm, hart=lambda: vm.hart, x=lambda i: vm.r[i], pc=lambda: vm.pc,
                           state=STATE, admission=ADM, ram=((BASE, CEILING), (SRAM, SRAM+0x8000)),
                           poll=POLL, window=WINDOW, linked=(BRIDGE, BRIDGE+0x80) if candidate else None,
                           c_entry=BRIDGE+0x20 if candidate else None)
        self.trace.switch('reset', 'test fixture start')
        return self.trace

    def fire(self, pc, raw=NOP):
        self.vm.put(pc, raw)
        self.vm.pc = pc
        self.trace.on_code(self.vm, pc, len(raw))

    def prologue(self, native=True):
        vm = self.vm
        vm.r[1], vm.r[2], vm.r[8] = CALLER_RA, CALLER_SP, CALLER_S0
        self.fire(PUBLIC)
        vm.r[2] -= 16
        self.fire(PUBLIC+2)
        vm.word(vm.r[2]+12, vm.r[1])
        self.fire(PUBLIC+4)
        vm.word(vm.r[2]+8, vm.r[8])
        self.fire(SLOT, jal(SLOT, NATIVE_CALLS[SLOT] if native else BRIDGE, int(native)))

    def helper(self, site, result, *, emitted=True, resume=True):
        dst = NATIVE_CALLS[site]
        if emitted:
            self.fire(site, jal(site, dst))
        self.vm.r[1] = site+4
        self.fire(dst)
        self.vm.r[10] = result
        if resume:
            self.fire(site+4)

    def gate(self):
        self.vm.r[8] = STOCK_S0
        self.fire(GATE_CALL, jal(GATE_CALL, GATE))
        self.vm.r[1] = GATE_RESUME
        self.fire(GATE)

    def finish(self):
        self.trace.cut('synthetic observation interval ended')
        return self.trace.report()

    def test_native_abi_diagnostic_lookup_paths_and_real_continuation_correlation(self):
        self.setup_trace()
        self.prologue()
        vm, trace = self.vm, self.trace
        self.helper(SLOT, 0x21, emitted=False)
        vm.r[8] = STOCK_S0
        self.helper(0x8400e342, 0x45)
        vm.r[10:13] = [0x300, 1, 3]
        self.helper(0x8400e34c, 0)
        self.helper(0x8400e3b6, 0x11)  # naturally selected prefix diagnostic PC in the fixture
        vm.r[10:13] = [0x301, 1, 4]
        self.helper(0x8400e3c0, 0x999)
        self.helper(0x8400e36e, 0x32)
        self.helper(0x8400e372, 0x61)
        self.helper(0x8400e376, 0xaabbccdd, resume=False)
        trace.on_read(vm, None, RX[0], 4, 0)  # An off-gate read must not count toward samples.
        self.gate()
        vm.pc = GATE+0x20
        for addr in RX:
            trace.on_read(vm, None, addr, 4, 0)
        trace.on_read(vm, None, RX[0], 2, 0)  # Not a 32-bit sample event.
        vm.r[10] = 0
        self.fire(GATE_RESUME)
        self.fire(0x8400e380)
        vm.r[8] = CALLER_S0
        self.fire(0x8400e382)
        vm.r[1] = CALLER_RA
        self.fire(0x8400e38a)
        trace.on_write(vm, None, START, 4, 1)
        vm.word(START, 1)
        vm.r[2] += 16
        self.fire(0x8400e3a0, jal(0x8400e3a0, 0x840048f4, 0))
        self.fire(0x840048f4)
        result = self.finish()
        row, = result['invocations']
        gate = row['gate']
        self.assertEqual(row['points']['prefix_slot']['wrapper_saved'], {'ra': CALLER_RA, 's0': CALLER_S0})
        self.assertEqual(row['helpers'][0]['return']['a'][0], 0x21)
        self.assertEqual([h['name'] for h in row['helpers']].count('diag'), 1)
        self.assertEqual(gate['entry']['ra'], GATE_RESUME)
        self.assertEqual(gate['entry']['a'][0], 0xaabbccdd)
        self.assertEqual(gate['continuation']['a'][0], 0)
        self.assertEqual(gate['outcome'], 'returned-to-e37e')
        self.assertEqual(list(gate['rx_word_read_hooks'].values()), [1, 1])
        self.assertEqual(list(result['rx_word_read_hooks_all_contexts'].values()), [2, 1])
        self.assertEqual(row['native_start_store']['value'], 1)
        self.assertTrue(all(row['abi_checks'].values()))

    def test_candidate_no_link_bridge_c_entry_and_dynamic_helper_return(self):
        self.setup_trace(candidate=True)
        self.prologue(native=False)
        vm = self.vm
        c = BRIDGE+0x20
        self.fire(BRIDGE, jal(BRIDGE, c))
        vm.r[1] = BRIDGE+4
        self.fire(c)
        vm.r[2] -= 16
        vm.r[8] = 7  # Actual first-helper s0 can differ; don't excuse it or set it to stock in the observer.
        vm.r[6] = 0x8400d1a0
        self.fire(c+2, b'\xe7\x00\x03\x00')  # jalr ra,0(t1)
        vm.r[1] = c+6
        self.fire(0x8400d1a0)
        vm.r[10] = 123
        self.fire(c+6)
        vm.r[2] += 16
        vm.r[8] = STOCK_S0
        self.fire(BRIDGE+4, jal(BRIDGE+4, GATE_CALL, 0))
        self.gate()
        result = self.finish()
        row, = result['invocations']
        self.assertEqual(row['points']['bridge_entry']['ra'], CALLER_RA)
        self.assertEqual(row['transfers']['bridge_entry']['rd'], 0)
        self.assertEqual(row['transfers']['gate_jal']['source'], BRIDGE+4)
        self.assertEqual(row['c_call']['return']['pc'], BRIDGE+4)
        self.assertEqual(row['helpers'][0]['return']['pc'], c+6)
        self.assertEqual(row['helpers'][0]['return']['a'][0], 123)
        self.assertFalse(row['abi_checks']['first_helper_incoming_s0'])
        self.assertFalse(row['abi_checks']['prefix_order_through_gate_call'])  # fixture omitted other helpers
        self.assertEqual(row['gate']['outcome'], 'entered-no-proven-park-or-return')

    def test_closed_park_requires_same_lane_guest_evidence_and_no_continuation(self):
        self.setup_trace()
        self.prologue()
        self.gate()
        vm, trace = self.vm, self.trace
        vm.word(STATE, 1)
        vm.hart, vm.r[11] = 3, 3
        self.fire(POLL)
        self.fire(GATE_RESUME)  # Different hart cannot finish this gate.
        vm.hart, vm.r[11] = 0, 0
        self.fire(POLL)
        trace.on_write(vm, None, STATE+20, 4, 1)
        vm.word(STATE+20, 1)
        result = self.finish()
        row, = result['invocations']
        self.assertEqual(result['pc_hits_all_contexts']['barrier_poll_any_context'], 2)
        self.assertEqual(row['gate']['poll_for_role_0']['count'], 1)
        self.assertEqual(row['gate']['outcome'], 'closed-park-observed-no-return')
        self.assertNotIn('continuation', row['gate'])
        self.assertEqual(list(row['gate']['rx_word_read_hooks'].values()), [0, 0])
        self.assertEqual(list(result['rx_map_at_install'].values()), [False, False])

    def test_irq_window_stays_distinct_from_barrier_park_and_from_later_call(self):
        self.setup_trace()
        self.prologue()
        self.gate()
        self.fire(WINDOW)
        self.fire(WINDOW)
        self.trace.switch('later', 'context boundary')
        self.fire(GATE_RESUME)
        row, = self.finish()['invocations']
        self.assertEqual(row['gate']['outcome'], 'gate-wait-loop-observed-no-return')
        self.assertNotIn('continuation', row['gate'])

    def test_pc_coverage_without_invocation_is_not_wrapper_evidence(self):
        self.setup_trace()
        self.fire(GATE)
        self.fire(GATE_RESUME)
        result = self.finish()
        self.assertEqual(result['invocations'], [])
        self.assertEqual(result['pc_hits_all_contexts']['gate_entry'], 1)


class TestResetBoundary(unittest.TestCase):
    def test_exact_reset_return_and_same_run_adoption(self):
        vm = Fake()
        trace = Trace(vm, hart=lambda: vm.hart, x=lambda i: vm.r[i], pc=lambda: vm.pc,
                      state=STATE, admission=ADM, ram=((SRAM, SRAM+0x8000),), poll=POLL)
        plan, identity = b'p'*48, b'i'*8
        addresses = (SRAM+0x6200, SRAM+0x6300, SRAM+0x63a0)
        for addr, raw in zip(addresses, (plan, plan, identity)):
            vm.put(addr, raw)
        tap = ResetTap(vm, trace, plan=plan, identity=identity, boot_plan=addresses[0],
                       plan_cell=addresses[1], session_cell=addresses[2])
        seen = []

        def reset(arg):
            seen.append(arg)
            vm.pc = RESET_PC
            return RESET_PC

        vm.reset = reset
        token = object()
        self.assertEqual(tap.reset(token), RESET_PC)
        self.assertEqual(seen, [token])
        self.assertEqual(tap.first['status'], 'proved')
        self.assertTrue(tap.first['adoption']['session']['matches'])
        self.assertEqual(tap.first['after']['pc'], RESET_PC)
        self.assertEqual(tap.first['after']['coverage']['public'], 0)

        vm.reset = lambda: GATE
        other = ResetTap(vm, trace, plan=plan, identity=identity, boot_plan=addresses[0],
                         plan_cell=addresses[1], session_cell=addresses[2])
        self.assertEqual(other.reset(), GATE)
        self.assertEqual(other.first['returned_pc'], GATE)
        self.assertEqual(other.first['status'], 'not-proved')
        self.assertEqual(other.first['after']['pc'], RESET_PC)  # backend PC is recorded independently

        stop = RuntimeError('synthetic reset failure')

        def failed():
            raise stop

        vm.reset = failed
        partial = ResetTap(vm, trace, plan=plan, identity=identity, boot_plan=addresses[0],
                           plan_cell=addresses[1], session_cell=addresses[2])
        with self.assertRaises(RuntimeError) as seen_error:
            partial.reset()
        self.assertIs(seen_error.exception, stop)
        self.assertEqual(partial.first['status'], 'not-proved')
        self.assertIsNone(partial.first['returned_pc'])


class TestPublication(unittest.TestCase):
    def setUp(self):
        def put(buff, pc, raw):
            i = pc-BASE
            buff[i:i+len(raw)] = raw
        self.put = put
        baseline = bytearray(CEILING-BASE)
        for pc, dst in {**NATIVE_CALLS, GATE_CALL: GATE}.items():
            put(baseline, pc, jal(pc, dst))
        self.code = bytes(baseline)
        candidate = bytearray(baseline)
        put(candidate, SLOT, jal(SLOT, BRIDGE, 0))
        self.body = b'\x13\0\0\0'*4
        put(candidate, BRIDGE, self.body)
        self.new = bytes(candidate)
        self.link = dict(body_bytes=len(self.body), body_sha256=digest(self.body),
                         symbols=dict(w17_enter=BRIDGE, w17_setup_prefix=BRIDGE+8))
        self.base = View(self.code, b'livebase', {'data_raw': digest(b'raw!base')})
        self.left = View(b'older_code', b'oldlbase', {'data_raw': digest(b'oldrbase')})
        self.raw = ((self.left.code, b'oldrbase'), (self.code, b'raw!base'), (self.new, b'raw!next'), {})
        self.proof = {'fixture': 'checked publisher result'}

    def bind(self, left, data=b'livenext', saved=None):
        def data_check(off, b_raw, b_live, raw, live):
            need(b_raw[:off] == raw[:off] and b_live[:off] == live[:off] and raw[off:] == live[off:]
                 and b_live != live, 'Not a matched loader descriptor')
        return bind_cold(raw_result=self.raw, published_result=((left, (self.new, data)), self.proof),
                         saved=saved, baseline=self.base, primary_left=self.left, base=BASE, descriptor=4,
                         link=self.link, check_live_data=data_check)

    def test_publisher_left_identity_resolves_without_substituting_selected(self):
        baseline, candidate = self.bind((self.left.code, self.left.data), saved=canonical(self.proof))
        self.assertIs(baseline, self.base)
        self.assertEqual(candidate.identity['cold_build_left_role'], 'selected_not_used_as_primary')
        self.assertTrue(candidate.identity['saved_cold_pair_matched'])
        self.assertEqual(candidate.c_entry, BRIDGE+8)
        baseline, candidate = self.bind((self.base.code, self.base.data))
        self.assertIn('cold_build.published', baseline.identity['via'])
        self.assertFalse(candidate.identity['saved_cold_pair_matched'])
        with self.assertRaises(ValueError):
            self.bind((self.base.code, b'raw!base'))
        with self.assertRaises(ValueError):
            self.bind((self.left.code, self.left.data), data=b'livebase')
        with self.assertRaises(ValueError):
            self.bind((self.left.code, self.left.data), saved=b'not the fresh receipt')

    def test_overlay_refuses_native_gate_and_changes_after_exact_section(self):
        self.assertEqual(overlay(self.code, self.new, BASE, self.link), (BRIDGE, BRIDGE+len(self.body)))
        wrong_gate = bytearray(self.new)
        self.put(wrong_gate, GATE_CALL, jal(GATE_CALL, 0x8400f832))
        with self.assertRaises(ValueError):
            wrapper_bind(wrong_gate, BASE, candidate=True)
        with self.assertRaises(ValueError):
            overlay(self.code, wrong_gate, BASE, None)
        outside = bytearray(self.new)
        outside[BRIDGE-BASE+len(self.body)] = 1
        with self.assertRaises(ValueError):
            overlay(self.code, outside, BASE, self.link)

    def test_control_transfer_and_optional_window_pin(self):
        self.assertEqual(transfer(SLOT, jal(SLOT, 0x8400d1a0)), (0x8400d1a0, 1))
        self.assertEqual(transfer(BRIDGE, b'\x82\x92', lambda i: 0x8400fab3 if i == 5 else 0), (0x8400fab2, 1))
        buf = bytearray(self.code)
        self.put(buf, WINDOW-4, (0x30079073).to_bytes(4, 'little'))
        self.put(buf, WINDOW, NOP)
        self.assertIsNone(irq_window({}, buf, BASE))
        self.assertEqual(irq_window({'w1700k_cold_ring_irq_window': WINDOW}, buf, BASE), WINDOW)


if __name__ == '__main__':
    unittest.main()
