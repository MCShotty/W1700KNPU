"""Pure-Python contract fixtures. Nothing in this file is executed firmware evidence."""
import struct
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import rx_cpu as cpu
import rx_replay as rx
import w19_reference as w19


def fixture(name, mode='standalone'):
    # Literal ordered fixture for replay tests, not produced by the replayer.
    c = rx.CASES[name]
    route = rx.Route(rx.NATIVE, rx.NATIVE_END, 0x80010004,
                     0x80010000 if mode == 'reset' else None)
    tape = rx.new_tape(mode, route)
    tape['closed'] = True
    rows = tape['events']
    mem = cpu.initial_images(c)

    def ev(tag, *fields):
        rows.append([len(rows), 0, tag, *fields])

    def read(a):
        for (base, size), b in zip(cpu.AREAS, mem):
            if base <= a <= base+size-4:
                v, = struct.unpack_from('<I', b, a-base)
                ev('r', a, 4, v)
                return v
        raise AssertionError('fixture read outside areas')

    def write(a, v):
        ev('w', a, 4, v)
        cpu.set_word(mem, a, v)

    def call(fn, val, *args, provision=False):
        link = route.entry+4
        ev('helper-in', fn, link, list(args))
        if provision:
            cpu.set_word(mem, rx.POOL_WORD, rx.POOL)
            ev('provide', rx.POOL_WORD, rx.POOL)
        ev('helper-out', fn, link, val)

    if route.site is not None:
        ev('site', route.site, route.entry, route.link)
    sp = 0x80010f80
    ev('rx-in', route.entry, route.link, sp)
    write(rx.PRE, read(rx.PRE) | 0x80000000)
    call(rx.GET, rx.RING, 0x182)
    for ring in range(2):
        reg = rx.REGS + 0x10*ring
        write(reg, (rx.RING+0x8000*ring) & 0x1fffffff)
        write(reg+4, (read(reg+4) & 0xffffe000) | 0x400)
    for delay in range(c.delays):
        read(rx.POOL_WORD)
        call(rx.WAIT, rx.WAIT_RET, 100, provision=delay+1 == c.delays)
    read(rx.POOL_WORD)
    misses = set(c.refused)
    for ring in range(2):
        rb, save = rx.RING+ring*0x8000, rx.SAVED_BASE+4*ring
        write(save, rb)
        for i in range(1024):
            desc = (read(save) if i else rb) + 32*i
            k = ring*1024+i
            if k in misses:
                call(rx.FREE, 0xffffffff)
                write(rx.FAILED, (read(rx.FAILED)+1) & 0xffffffff)
                call(rx.DIAG, 0x51500bad, 0x8401bc24, 0xffffffff, i)
            else:
                id_ = (0x3701 + 7*k) & 65535
                call(rx.FREE, id_)
                pool = read(rx.POOL_WORD)
                h = read(desc+4)
                count = read(rx.FILLED)
                write(desc+8, ((pool+id_*0x800) & 0x3fffffff) | 0x80000000)
                write(rx.FILLED, (count+1) & 0xffffffff)
                write(desc+4, (h & 0x7fff0000) | 0x800)
        write(rx.REGS+16*ring+8, 1023)
        write(rx.REGS+16*ring+12, 0)
    write(rx.ENABLE, read(rx.ENABLE) | 4)
    ev('rx-out', route.link, 0, sp)
    return tape, mem


def renumber(tape):
    for i, e in enumerate(tape['events']):
        e[0] = i


class ReplayTest(unittest.TestCase):
    def reject(self, kind, tape, case=None):
        with self.assertRaises(rx.EvidenceError) as cm:
            rx.replay(tape, case)
        self.assertEqual(cm.exception.kind, kind, str(cm.exception))

    def test_all_scenarios_and_real_w19_anchors(self):
        for name, case in rx.CASES.items():
            with self.subTest(name=name):
                tape, mem = fixture(name)
                out = rx.replay(tape, case)
                self.assertEqual(out.summary['allocation_calls'], 2048)
                self.assertEqual(out.summary['refused'], list(case.refused))
                self.assertEqual(len(out.summary['wait_calls']), case.delays)
                self.assertEqual(out.slots[1024].ring_index, (1, 0))
                for r, (producer, consumer) in enumerate(out.summary['ring_publish_seq']):
                    self.assertLess(max(out.slots[1024*r+1023].writes), producer)
                    self.assertLess(producer, consumer)
                    self.assertLess(consumer, out.summary['enable_seq'])
                memory = cpu.check_images(case, mem)
                if case.w19:
                    w19.compare(name, out, memory, 'contract fixture')

    def test_wrap_delays_and_retained_even_if_already_looks_issued(self):
        name = 'delayed-pool-and-wrap'
        tape, mem = fixture(name)
        case = rx.CASES[name]
        result = rx.replay(tape, case)
        self.assertEqual([c['wraps'] for c in result.summary['counters'].values()], [1, 1])
        self.assertEqual(result.slots[0].id, rx.U32)
        old = cpu.initial_images(case)[1]
        self.assertEqual(old[cpu.PAGE:cpu.PAGE+32], mem[1][cpu.PAGE:cpu.PAGE+32])
        self.assertEqual(struct.unpack_from('<I', old, cpu.PAGE+8)[0], rx.packet(rx.POOL, rx.ticket(0)))
        mem[1][cpu.PAGE+31] ^= 1
        with self.assertRaisesRegex(rx.EvidenceError, 'retained descriptor differs'):
            cpu.check_images(case, mem)
        tape['events'] = [e for e in tape['events'] if e[2] != 'provide']
        renumber(tape)
        self.reject('absent', tape, case)

    def test_missing_causal_data(self):
        self.reject('absent', dict(failed_counter=0, filled_counter=2048, native_a0=0))
        tape, _ = fixture('first')
        case = rx.CASES['first']
        rows = tape['events']
        i = next(i for i, e in enumerate(rows) if e[2:4] == ['helper-out', rx.FREE])
        del rows[i]
        self.reject('absent', tape, case)        # dropped ordinal
        renumber(tape)
        self.reject('absent', tape, case)        # missing resume even if ordinals were repaired
        tape, _ = fixture('all-issued', 'reset')
        tape['events'].pop()
        self.reject('absent', tape)              # incomplete window is not an all-issued reset

    def test_ambiguous_windows_and_links(self):
        case = rx.CASES['first']
        tape, _ = fixture('first')
        rows = tape['events']
        rows[2][0] = rows[1][0]
        self.reject('ambiguous', tape, case)
        renumber(tape)
        out = next(e for e in rows if e[2:4] == ['helper-out', rx.FREE])
        out[4] += 2
        self.reject('ambiguous', tape, case)
        out[4] -= 2
        out[1] = 1
        self.reject('ambiguous', tape, case)
        out[1] = 0
        rows.insert(1, rows[0].copy())
        renumber(tape)
        self.reject('ambiguous', tape, case)

    def test_effect_order_and_width_are_not_final_state_equivalence(self):
        name = 'end-of-first'
        tape, mem = fixture(name)
        rows = tape['events']
        early = next(i for i, e in enumerate(rows) if e[2:4] == ['helper-in', rx.FREE])
        pub = next(i for i, e in enumerate(rows) if e[2:4] == ['w', rx.REGS+8])
        rows.insert(early, rows.pop(pub))
        renumber(tape)
        cpu.check_images(rx.CASES[name], mem)    # same complete snapshot
        self.reject('mismatch', tape, rx.CASES[name])
        tape, _ = fixture('first')
        tape['events'][1][4] = 2
        self.reject('mismatch', tape, rx.CASES['first'])

    def test_diagnostic_is_ring_local_and_failure_has_no_descriptor_access(self):
        name = 'start-of-second'
        case = rx.CASES[name]
        tape, _ = fixture(name)
        rows = tape['events']
        i = next(i for i, e in enumerate(rows) if e[2:4] == ['helper-in', rx.DIAG])
        rows[i][5][2] = 1024
        self.reject('mismatch', tape, case)
        rows[i][5][2] = 0
        rows.insert(i, [i, 0, 'r', rx.RING+rx.RING_BYTES+4, 4, 0])
        renumber(tape)
        self.reject('mismatch', tape, case)

    def test_reset_never_grants_counterfactual_coverage(self):
        tape, _ = fixture('all-issued', 'reset')
        result = rx.replay(tape)
        self.assertIsNone(result.summary['counters']['failed']['first_read'])
        v = rx.reset_verdict(result, result)
        self.assertEqual(v['refusal_slots_observed'], [])
        self.assertIn('FREE refused', v['unobserved_branches'])
        self.assertIn('pool wait', v['unobserved_branches'])
        self.assertFalse(v['controlled_failures_tested'])
        tape['closed'] = False
        self.reject('absent', tape)
        tape.update(closed=True, events=[])
        empty = rx.replay(tape)
        self.assertEqual(empty.summary, dict(status='not-reached'))
        self.assertIsNone(rx.reset_verdict(empty, empty)['caller_effects_match'])
        with self.assertRaisesRegex(rx.EvidenceError, 'only one side'):
            rx.reset_verdict(result, empty)

    def test_binding_decodes_only_declared_supported_calls(self):
        self.assertEqual(cpu.edge(struct.pack('<I', 0x008000ef), rx.BASE),
                         cpu.Edge(rx.BASE, rx.BASE+4, rx.BASE+8))
        self.assertEqual(cpu.edge(struct.pack('<II', 0x00000097, 0xffc080e7), rx.BASE+4),
                         cpu.Edge(rx.BASE, rx.BASE+8, rx.BASE-4))
        with self.assertRaisesRegex(rx.EvidenceError, 'need JAL'):
            cpu.edge(bytes(4), rx.BASE)
        with TemporaryDirectory() as td:
            p = Path(td) / 'fixture'
            p.write_bytes(b'fixture')
            self.assertEqual(cpu.pinned(p, rx.digest(b'fixture')), b'fixture')
            p.write_bytes(b'another fixture')
            with self.assertRaisesRegex(rx.EvidenceError, 'allowlist'):
                cpu.pinned(p, rx.digest(b'fixture'))


if __name__ == '__main__':
    unittest.main()
