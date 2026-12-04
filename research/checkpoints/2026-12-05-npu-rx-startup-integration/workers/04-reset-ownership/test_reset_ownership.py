"""Synthetic observations only. No emulator, device, or captured binary is needed."""
import unittest
from dataclasses import replace

from reset_ownership import Capture, Sites, TraceError, verify, watched_memory

# Test-only linked PCs, wait, ring and stack. These are not W18 image pins.
S = Sites(0x86001000, 0x86001200, 0x86001400, 0x86001600, 0x84047104)
GET, WRAP, GATE = 0x84005200, 0x8400e330, 0x84047000
BASE, POOL, MMIO = 0xa5c24000, 0x3e902ab8, 0x1fb50900
WORD, PACKET_PC = 0xffffffff, 0x86001a00


def synthetic(*, base=BASE, stack=0x84102000, refused=(), seed=0):
    rows = []

    def edge(phase, fn, *, pc=None, a0=0, sp=stack, ra=0x84000174, **tags):
        rows.append(dict(phase=phase, hart=0, function=fn, address=fn if pc is None else pc,
                         a0=a0, sp=sp, ra=ra, **tags))

    def bus(phase, addr, value):
        rows.append(dict(phase=phase, hart=0, function=S.rx, address=addr, width=4, value=value))

    def call(fn, arg, result, link, sp):
        edge('enter', fn, a0=arg, ra=link, sp=sp)
        edge('return', fn, pc=link, a0=result, ra=link, sp=sp)

    edge('reset', 0x8400420a, sp=0, ra=0)
    edge('enter', WRAP)
    edge('enter', S.id_ctor, ra=0x8400e344, sp=stack-16)
    # Interleave a lookup pair in the constructor; no assumed 3/4 order.
    call(S.lookup, 4, 0x3e963200, S.id_ctor+0x24, stack-48)
    edge('return', S.id_ctor, pc=0x8400e344, a0=5, ra=0x8400e344, sp=stack-16)
    call(S.lookup, 3, 0x3e963800, 0x8400e358, stack-16)
    edge('enter', S.rx, ra=0x8400e372, sp=stack-16)
    bus('read', 0x1fb54710, 0x4321)
    bus('write', 0x1fb54710, 0x80004321)
    call(GET, 0x182, base, S.rx+0x24, stack-64)
    for bank in range(2):
        reg = MMIO + 16 * bank
        bus('write', reg, (base + 0x8000 * bank) & 0x1fffffff)
        bus('read', reg+4, 0x87654321)
        bus('write', reg+4, 0x87654400)
    # Observe readiness through a poll; later pointer checks need the fresh reads.
    bus('read', POOL, 0)
    bus('read', POOL, 0x92000000)
    fail_count = ok_count = seed
    for bank in range(2):
        arena, anchor, reg = base + 0x8000*bank, 0x3e901f28 + 4*bank, MMIO + 16*bank
        bus('write', anchor, arena)
        for slot in range(1024):
            ordinal = bank*1024 + slot
            if slot:
                bus('read', anchor, arena)
            ticket = WORD if ordinal in refused else 0x3701 + 7*ordinal
            tags = dict(ring=bank, slot=slot)
            link = S.rx+0x70
            edge('enter', S.allocator_body, ra=link, sp=stack-64, **tags)
            edge('return', S.allocator_body, pc=link, a0=ticket, ra=link, sp=stack-64, **tags)
            if ticket == WORD:
                bus('read', 0x3e9046d4, fail_count)
                fail_count = (fail_count + 1) & WORD
                bus('write', 0x3e9046d4, fail_count)
            else:
                pool = 0x94000000 + 0x02000000*bank
                desc = arena + 32*slot
                old = 0x87654321 ^ (ordinal << 16)
                bus('read', POOL, pool)
                bus('read', desc+4, old)
                bus('read', 0x3e9046dc, ok_count)
                bus('write', desc+8, 0x80000000 | ((pool + ticket*2048) % (1 << 30)))
                ok_count = (ok_count + 1) & WORD
                bus('write', 0x3e9046dc, ok_count)
                bus('write', desc+4, (old & 0x7fff0000) + 2048)
        bus('write', reg+8, 1023)
        bus('write', reg+12, 0)
    bus('read', 0x1fb50a04, 0x210)
    bus('write', 0x1fb50a04, 0x214)
    edge('return', S.rx, pc=0x8400e372, ra=0x8400e372, sp=stack-16)
    edge('gate_call', WRAP, pc=0x8400e37a, a0=9, sp=stack-16)
    edge('enter', GATE, a0=9, ra=0x8400e37e, sp=stack-16)
    edge('wait', GATE, pc=S.wait, ra=0x84047026, sp=stack-80)
    rows.append(dict(phase='sample', parked=[1, 0, 0, 0, 0, 0, 0, 0], admission=0))
    rows.append(dict(phase='sample', parked=[1]*8, admission=0))
    return rows


def at(rows, **fields):
    return next(i for i, e in enumerate(rows) if all(e.get(k) == v for k, v in fields.items()))


def change(rows, i, **fields):
    return rows[:i] + [dict(rows[i], **fields)] + rows[i+1:]


class ResetOwnershipTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good = synthetic()

    def test_healthy_uses_actual_getter_result_and_returns(self):
        out = verify(iter(self.good), S)
        self.assertEqual(out['status'], 'healthy')
        self.assertEqual(out['id_end']['a0'], 5)
        self.assertEqual(out['lookup_returns'], {3: [0x3e963800], 4: [0x3e963200]})
        self.assertEqual(out['ring_base'], BASE)
        self.assertEqual(out['allocator_returns'], 2048)
        self.assertEqual(out['installed'], [1024, 1024])
        self.assertEqual(out['posted'], [1024, 1024])
        self.assertTrue(out['all_slots_posted'] and out['rx_enabled'] and out['rx_returned'])
        self.assertTrue(out['gate_entered'] and out['gate_wait_seen'] and out['closed_park'])
        self.assertEqual(out['park_samples'], 2)
        self.assertEqual(out['packet_execution'], 'not-monitored')

    def test_partial_is_not_posted_or_released_by_inference(self):
        for phase, stage, returns in (('enter', 'awaiting-allocator-return', 0),
                                      ('return', 'allocator-returned', 1)):
            end = at(self.good, phase=phase, function=S.allocator_body)
            out = verify(self.good[:end+1], S)
            self.assertEqual((out['status'], out['allocator_returns']), ('partial', returns))
            self.assertEqual(out['current_slot']['stage'], stage)
            self.assertEqual(out['posted'], [None, None])
        ptr = at(self.good, phase='write', address=BASE+8)
        out = verify(self.good[:ptr+1], S)
        self.assertEqual(out['current_slot']['stage'], 'pointer-written')
        self.assertEqual(out['installed'], [0, 0])
        count = at(self.good, phase='write', address=MMIO+8)
        out = verify(self.good[:count+1], S)
        self.assertEqual(out['installed'], [1024, 0])
        self.assertEqual(out['publication'], ['count-written', 'none'])
        self.assertEqual(out['posted'], [None, None])
        self.assertIn('0x1fb5090c', out['next_expected'])
        out = verify(self.good[:-1], S)
        self.assertEqual(out['posted'], [1024, 1024])
        self.assertEqual(out['status'], 'partial')
        self.assertFalse(out['closed_park'])

    def test_refusal_completes_attempts_but_not_all_slots(self):
        refused = (0, 1024, 2047)
        rows = synthetic(refused=refused, seed=WORD-1)
        out = verify(rows, S)
        self.assertEqual(out['status'], 'refused')
        self.assertEqual(out['allocator_returns'], 2048)
        self.assertEqual(out['refused_ordinals'], list(refused))
        self.assertEqual(out['posted'], [1023, 1022])
        self.assertEqual(out['publication'], ['paired', 'paired'])
        self.assertTrue(out['rx_returned'] and out['closed_park'])
        self.assertFalse(out['all_slots_posted'])
        fail_store = at(rows, phase='write', address=0x3e9046d4)
        stray = self.good[at(self.good, phase='write', address=BASE+8)]
        with self.assertRaises(TraceError):
            verify(rows[:fail_store+1] + [stray] + rows[fail_store+1:], S)

    def test_mixed_runs_and_hart_are_not_repaired(self):
        foreign = synthetic(base=BASE + 0x40000, stack=0x84212000)
        ret = at(self.good, phase='return', function=S.allocator_body)
        with self.assertRaisesRegex(TraceError, 'entry sp/ra'):
            verify(self.good[:ret] + foreign[ret:], S)
        ptr = at(self.good, phase='write', address=BASE+8)
        with self.assertRaisesRegex(TraceError, 'expected write'):
            verify(self.good[:ptr] + foreign[ptr:], S)
        with self.assertRaisesRegex(TraceError, 'hart'):
            verify(change(self.good, ret, hart=3), S)
        with self.assertRaisesRegex(TraceError, 'after the natural gate wait'):
            verify(self.good + foreign, S)

    def test_changed_order_and_corrupt_post_are_rejected(self):
        for i, j in ((at(self.good, phase='write', address=BASE+8),
                      at(self.good, phase='write', address=BASE+4)),
                     (at(self.good, phase='write', address=MMIO+8),
                      at(self.good, phase='write', address=MMIO+12))):
            with self.subTest(i=i, j=j):
                swapped = list(self.good)
                swapped[i], swapped[j] = swapped[j], swapped[i]
                with self.assertRaises(TraceError):
                    verify(swapped, S)
        ptr = at(self.good, phase='write', address=BASE+8)
        for fields in (dict(width=2), dict(value=self.good[ptr]['value'] ^ 0x800), dict(slot=1)):
            with self.subTest(fields=fields), self.assertRaises(TraceError):
                verify(change(self.good, ptr, **fields), S)

    def test_id_end_lookup_and_selected_call_requirements(self):
        i = at(self.good, phase='return', function=S.id_ctor)
        with self.assertRaisesRegex(TraceError, 'expected return'):
            verify(self.good[:i] + self.good[i+1:], S)
        i = at(self.good, phase='enter', function=S.lookup, a0=4)
        with self.assertRaisesRegex(TraceError, 'selectors 3 and 4'):
            verify(self.good[:i] + self.good[i+2:], S)
        i = at(self.good, phase='enter', function=GET)
        with self.assertRaisesRegex(TraceError, 'a0=0x182'):
            verify(change(self.good, i, a0=0x181), S)
        i = at(self.good, phase='enter', function=S.allocator_body)
        with self.assertRaisesRegex(TraceError, 'expected enter'):
            verify(change(self.good, i, function=0x84004c16, address=0x84004c16), S)

    def test_duplicate_and_encoded_alias(self):
        first = at(self.good, phase='return', function=S.allocator_body, slot=0, ring=0)
        second = at(self.good, phase='return', function=S.allocator_body, slot=1, ring=0)
        raw = self.good[first]['a0']
        with self.assertRaisesRegex(TraceError, 'duplicate live allocator ID'):
            verify(change(self.good, second, a0=raw), S)
        with self.assertRaisesRegex(TraceError, 'overlapping encoded packet windows'):
            verify(change(self.good, second, a0=raw + (1 << 19)), S)

    def test_natural_gate_link_and_no_return(self):
        i = at(self.good, phase='enter', function=GATE)
        with self.assertRaisesRegex(TraceError, 'natural wrapper JAL'):
            verify(change(self.good, i, ra=0x8400e380), S)
        with self.assertRaisesRegex(TraceError, 'park bits'):
            verify(change(self.good, len(self.good)-1, admission=1), S)
        for pc in (0x8400e37e, 0x8400e38a):
            late = dict(self.good[i], phase='pc', address=pc)
            with self.assertRaisesRegex(TraceError, 'gate returned or worker start'):
                verify(self.good + [late], S)

    def test_coordinator_adapter_and_packet_probe_scope(self):
        sites = replace(S, packet_entries=(PACKET_PC,))
        capture = Capture(sites)
        for e in self.good:
            phase = e['phase']
            if phase == 'sample':
                capture.park_sample(e)
            elif phase in ('read', 'write'):
                self.assertTrue(watched_memory(e['address'], e['width'], capture.ring_base))
                capture.memory(e['hart'], e['function'], phase, e['address'], e['width'], e['value'])
            else:
                callback = capture.reset if phase == 'reset' else capture.code
                callback(e['hart'], e['address'], e['a0'], e['sp'], e['ra'])
        out = capture.finish()
        self.assertEqual(out['status'], 'healthy')
        self.assertEqual(out['ring_base'], BASE)
        self.assertEqual(out['posted'], [1024, 1024])
        self.assertEqual(out['packet_execution'], 'no-watched-entry-hit')
        with self.assertRaises(RuntimeError):
            capture.reset(0, 0x8400420a, 0, 0, 0)
        # A synthetic hook hit is a separate observation, not a mocked IRQ or DMA.
        hit = dict(phase='packet', hart=3, function=PACKET_PC, address=PACKET_PC, sp=0, ra=0, a0=0)
        out = verify(self.good + [hit], sites)
        self.assertEqual(out['packet_execution'], 'observed')
        self.assertEqual(out['packet_hits'], {PACKET_PC: 1})
        self.assertTrue(out['all_slots_posted'])
        with self.assertRaisesRegex(TraceError, 'configured entry probe'):
            verify(self.good + [hit], S)


if __name__ == '__main__':
    unittest.main()
