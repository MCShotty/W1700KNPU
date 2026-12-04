"""Pure tests: no builds, firmware, loader artifacts, guest, or Unicorn needed."""
from contextlib import redirect_stdout
from io import StringIO
from types import SimpleNamespace
import unittest

from prefix_contract import (
    BASE, BODY, CASES, CEILING, CODE, DETOUR, ENTRY, FMT0, FMT1, FRAME, FUNCTION,
    GATE, JOIN, NATIVE_WIDTHS, RET, RETURN_PAD, SERVICES, START, TX0, TX1, PrefixError,
    check_callback_return, check_gate_edge, check_join, check_timeline, frame_bytes,
    initial_regs, jump, timeline,
)
from prefix_images import bind_cold_positive, check_overlay, check_view, digest, mapping_base, same_receipt
from prefix_rv32 import At, check_internal_return, check_link, helper_s0_delta, main, with_words


class Instructions(unittest.TestCase):
    def test_targets_and_diagnostics(self):
        self.assertEqual(jump(DETOUR, bytes.fromhex('efe0bfe6')), (1, 0x8400D1A0))
        self.assertEqual(jump(DETOUR, bytes.fromhex('6f70a42c')), (0, BODY))
        self.assertEqual(jump(JOIN, bytes.fromhex('ef807348')), (1, GATE))
        self.assertEqual((FMT0, FMT1, FUNCTION), (0x8401CD1C, 0x8401CD4C, 0x8401C370))
        self.assertNotIn(JOIN + 4, NATIVE_WIDTHS)
        self.assertNotIn(0x8400E38A, NATIVE_WIDTHS)  # native start-word store
        self.assertNotIn(GATE, SERVICES)
        self.assertNotIn(RETURN_PAD, SERVICES)

    def test_indirect_and_compressed(self):
        r = (0, 0x84055701, *([0] * 30))
        self.assertEqual(jump(0, RET, r), (0, 0x84055700))
        self.assertEqual(jump(0, bytes.fromhex('8280'), r), (0, 0x84055700))  # c.jr ra
        self.assertEqual(jump(0, bytes.fromhex('8290'), r), (1, 0x84055700))  # c.jalr ra
        self.assertEqual(jump(0x100, bytes.fromhex('0920')), (1, 0x102))     # c.jal +2
        self.assertIsNone(jump(0, bytes.fromhex('0290'), r))                  # c.ebreak

    def test_physical_link_and_continuation(self):
        before = initial_regs(CASES['both-found'])
        source = At(DETOUR, bytes.fromhex('efe0bfe6'), before)
        target = At(0x8400D1A0, b'', (0, DETOUR + 4, *before[2:]))
        check_link(source, target, 1)
        with self.assertRaises(PrefixError):
            check_link(source, At(target.pc, b'', before), 1)
        reenter = At(source.next_pc, b'', target.regs)
        check_internal_return(source, reenter)
        with self.assertRaises(PrefixError):
            check_internal_return(source, At(source.next_pc + 2, b'', target.regs))


class Schedule(unittest.TestCase):
    def test_all_four(self):
        cases = {
            'both-found': (True, True, []), 'tx0-missing': (False, True, [0x8401CD1C]),
            'tx1-missing': (True, False, [0x8401CD4C]), 'both-missing': (False, False, [0x8401CD1C, 0x8401CD4C]),
        }
        self.assertEqual(set(CASES), set(cases))
        for name, (found0, found1, formats) in cases.items():
            with self.subTest(name=name):
                case = CASES[name]
                t = timeline(case)
                check_timeline(case, t)
                mem = [e for e in t if e[0] in ('r', 'w')]
                self.assertEqual([(op, a, n) for op, a, n, _ in mem],
                                 [('r', BASE, 4), ('w', TX0, 4), ('r', BASE, 4), ('w', TX1, 4)])
                self.assertEqual([bool(mem[1][3]), bool(mem[3][3])], [found0, found1])
                self.assertEqual(mem[0][3], case.cell(2))
                self.assertEqual(mem[2][3], case.cell(3 if found0 else 4))
                self.assertNotEqual(mem[0][3], mem[2][3])
                self.assertEqual([e for e in t if e[:2] == ('enter', 'lookup')],
                                 [('enter', 'lookup', mem[0][3], 1, 3), ('enter', 'lookup', mem[2][3], 1, 4)])
                self.assertEqual([e for e in t if e[:2] == ('enter', 'diag')],
                                 [('enter', 'diag', fmt, FUNCTION, 0) for fmt in formats])
                self.assertEqual(len([e for e in t if e[0] == 'return']), 7 + len(formats))
                self.assertEqual(t[-1], ('return', 'rx_init', case.final_a0))

    def test_reject_wrong_order_data_args_and_returns(self):
        case = CASES['both-missing']
        t = list(timeline(case))
        diag0 = t.index(('enter', 'diag', FMT0, FUNCTION, 0))
        read1 = t.index(('r', BASE, 4, case.cell(4)))
        store0 = t.index(('w', TX0, 4, 0))
        reordered = list(t)
        reordered[diag0], reordered[store0] = reordered[store0], reordered[diag0]
        for bad in (
            reordered,
            t[:read1] + [('r', BASE, 4, case.cell(2))] + t[read1 + 1:],
            t[:diag0] + [('enter', 'diag', FMT1, FUNCTION, 0)] + t[diag0 + 1:],
            t[:store0] + [('w', TX1, 4, 0)] + t[store0 + 1:],
            t[:store0] + [('w', TX0, 2, 0)] + t[store0 + 1:],
            t[:-1], t + [('w', START, 4, 1)], t + [('return', 'gate', 0)],
        ):
            with self.assertRaises(PrefixError):
                check_timeline(case, bad)


class AbiAndBoundary(unittest.TestCase):
    def test_rejoin_and_gate_link(self):
        case = CASES['both-found']
        initial = initial_regs(case)
        regs = list(initial)
        regs[2], regs[8], regs[10] = FRAME, BASE, case.final_a0
        regs = tuple(regs)
        saved = frame_bytes(initial)
        raw = bytes.fromhex('ef807348')
        linked = (0, JOIN + 4, *regs[2:])
        check_join(initial, regs, saved, case.final_a0)
        check_gate_edge(raw, regs, linked, GATE)
        for index in (2, 3, 4, 8, 9, 10, 27):
            corrupted = list(regs)
            corrupted[index] ^= 1
            with self.assertRaises(PrefixError):
                check_join(initial, corrupted, saved, case.final_a0)
        with self.assertRaises(PrefixError):
            check_join(initial, regs, bytes(1) + saved[1:], case.final_a0)
        for insn, after, target in ((bytes.fromhex('6f807348'), linked, GATE), (raw, regs, GATE),
                                    (raw, linked, JOIN + 4), (raw, (*linked[:10], 0, *linked[11:]), GATE)):
            with self.assertRaises(PrefixError):
                check_gate_edge(insn, regs, after, target)

    def test_mutable_volatile_but_not_fixed_state(self):
        case = CASES['both-missing']
        before = initial_regs(case)
        after = list(before)
        clobbers = case.clobber(4, None)
        for i, v in clobbers.items():
            after[i] = v
        check_callback_return(before, after, clobbers)
        for i in (1, 2, 8, 12):
            bad = list(after)
            bad[i] ^= 1
            with self.assertRaises(PrefixError):
                check_callback_return(before, bad, clobbers)

    def test_report_helper_s0_difference(self):
        e = dict(kind='helper-entry', ordinal=1, service='first', s0=0x51A00008)
        ref, cold = dict(edges=[e]), dict(edges=[dict(e, s0=BASE)])
        self.assertEqual(helper_s0_delta(ref, ref), [])
        self.assertEqual(helper_s0_delta(ref, cold), [dict(ordinal=1, helper='first', native_s0=e['s0'], trial_s0=BASE)])


class Binding(unittest.TestCase):
    @staticmethod
    def positive(code, raw, live):
        return dict(code=digest(code), data=digest(raw), copied=digest(code), runtime_data=digest(live),
                    result=0, checked_pair=True, exposed=True, published=True, requests=2, copies=2)

    def test_coherent_publication_row_not_raw_or_mixed(self):
        good = self.positive(b'code', b'raw', b'live')
        other = self.positive(b'other-code', b'other-raw', b'other-live')
        row = dict(rows=[good, other])
        pins = bind_cold_positive(row, (b'code', b'live'), 'test')
        check_view((b'code', b'live'), pins, 'test')
        for pair in ((b'code', b'raw'), (b'code', b'other-live'), (b'other-code', b'live')):
            with self.assertRaises(PrefixError):
                bind_cold_positive(row, pair, 'test')
            with self.assertRaises(PrefixError):
                check_view(pair, pins, 'test')
        for bad in (dict(good, published=False), dict(good, result=False), dict(good, copies=0),
                    dict(good, code=other['code'])):
            with self.assertRaises(PrefixError):
                bind_cold_positive(bad, (b'code', b'live'), 'test')
        with self.assertRaises(PrefixError):
            bind_cold_positive([good, dict(good, data=other['data'])], (b'code', b'live'), 'test')
        with self.assertRaises(PrefixError):
            same_receipt(dict(build={'elf': 'diff'}, loader=row), dict(build={'elf': 'bound'}, loader=row), 'test')

    def test_exact_overlay_and_halfword_extent(self):
        s, b = DETOUR - CODE, BODY - CODE
        primary = bytearray(CEILING - CODE + 4)
        primary[s:s + 4] = bytes.fromhex('efe0bfe6')
        cold = bytearray(primary)
        cold[s:s + 4] = bytes.fromhex('6f70a42c')
        cold[b:b + 4] = bytes.fromhex('13000000')  # only first byte differs, whole 32-bit insn is resident
        pins = (digest(cold), digest(b'raw'), digest(b'live'))
        meta = dict(body_bytes=4, body_sha256=digest(cold[b:b + 4]), site=DETOUR, entry=BODY, code=pins[0])
        self.assertEqual(check_overlay(primary, cold, meta, pins)[0], 4)
        self.assertEqual(check_overlay(primary, cold, {}, pins)[0], 4)
        for addr in (ENTRY, JOIN, GATE, 0x8400E38A, BODY - 2, CEILING):
            changed = bytearray(cold)
            changed[addr - CODE] ^= 1
            with self.assertRaises(PrefixError):
                check_overlay(primary, changed, meta, pins)
        for wrong in (dict(meta, body_bytes=2), dict(meta, body_sha256='x'), dict(meta, entry=BODY + 2)):
            with self.assertRaises(PrefixError):
                check_overlay(primary, cold, wrong, pins)
        primary[b] = 1
        with self.assertRaises(PrefixError):
            check_overlay(primary, cold, meta, pins)

    def test_data_mapping_and_fixture_write_scope(self):
        base = 0x3E900000  # pure fixture mapping, not evidence of loader allocation
        self.assertEqual(mapping_base(SimpleNamespace(CODE=CODE, DATA=base), None)[0], base)
        with self.assertRaises(PrefixError):
            mapping_base(SimpleNamespace(CODE=CODE), None)
        with self.assertRaises(PrefixError):
            mapping_base(SimpleNamespace(CODE=CODE, DATA=base), base - 4096)
        blob = bytes([0xA5]) * 0x5000
        c = CASES['both-found']
        changed = with_words(blob, base, c.final_words())
        self.assertEqual(changed[START - base:START - base + 4], b'\xA5' * 4)
        self.assertEqual(changed[TX1 - base:TX1 - base + 4], c.lookup4.to_bytes(4, 'little'))

    def test_list_needs_no_project_or_unicorn(self):
        out = StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(['--list', '--checkpoint', 'not-needed']), 0)
        self.assertEqual(out.getvalue().splitlines(), list(CASES))


if __name__ == '__main__':
    unittest.main()
