"""Pure decoder/admission tests and an opt-in real checked-cache Linux qualification."""
import os
from pathlib import Path
import unittest

from primary_linux_checks import HandoffError
from primary_linux_match import verify
from primary_linux_match_core import (HELPERS, PUBLIC, Insn, Jump, check_call, check_pairs,
                                      check_return, decode, digest, instructions)


class DecodeTests(unittest.TestCase):
    def test_receipt_jal_and_instruction_boundaries(self):
        raw = bytes.fromhex('6fa0b460')  # public detour from the receipt, independent of a linker
        jal = decode(raw, PUBLIC, PUBLIC)
        self.assertEqual(jal.jump(lambda _: self.fail('JAL should not read a register')), Jump(0x84055200, 0))
        ops = instructions(bytes.fromhex('5d71') + raw + bytes.fromhex('8280'), PUBLIC)
        self.assertEqual([(op.pc, op.size) for op in ops], [(PUBLIC, 2), (PUBLIC+2, 4), (PUBLIC+6, 2)])
        for bad in (b'\x03\x00', b'\x01', b'\x1f\x00\x00\x00'):
            with self.subTest(bad=bad), self.assertRaises(HandoffError):
                instructions(bad, PUBLIC)

    def test_native_jal_and_nonrelaxed_call(self):
        target = HELPERS['rxp_publish']
        native = Insn(0x8400a570, 4, 0x34e050ef)  # jal ra,0x8400f8be
        self.assertEqual(native.jump(lambda _: 0), Jump(target, 1))
        # Toy JALR, not candidate firmware bytes. x1 must be read BEFORE it is
        # overwritten by the call; masking bit zero is architectural.
        link = Insn(0x84055242, 4, 0x200080e7)  # jalr ra,0x200(ra)
        jump = link.jump({1: 0x8400f6bf}.__getitem__)
        ret = Insn(link.pc+4, 2, 0x8082)
        worker = {op.pc: op for op in (link, ret)}
        self.assertEqual(jump, Jump(target, 1, 1))
        check_call(link, jump, target, ret.pc, worker)
        for bad_jump, bad_ra, bad_worker in ((Jump(target, 0, 1), ret.pc, worker),
                                              (jump, ret.pc+2, worker), (jump, ret.pc, {ret.pc: ret}),
                                              (Jump(target+2, 1, 1), ret.pc, worker)):
            with self.assertRaises(HandoffError):
                check_call(link, bad_jump, target, bad_ra, bad_worker)

    def test_compressed_jumps_and_real_return(self):
        self.assertEqual(Insn(PUBLIC, 2, 0x2009).jump(lambda _: 0), Jump(PUBLIC+2, 1))
        self.assertEqual(Insn(PUBLIC, 2, 0xbffd).jump(lambda _: 0), Jump(PUBLIC-2, 0))
        self.assertIsNone(Insn(PUBLIC, 2, 0x9002).jump(lambda _: 0))  # C.EBREAK
        self.assertEqual(Insn(PUBLIC, 2, 0x9082).jump(lambda _: 0x9001), Jump(0x9000, 1, 1))
        for n, bits in ((2, 0x8082), (4, 0x00008067)):
            op = Insn(PUBLIC, n, bits)
            jump = op.jump({1: 0x9000}.__getitem__)
            check_return(jump, 0x9000, 0x9000)
            with self.assertRaises(HandoffError):
                check_return(jump, 0x9000, 0x9002)
        with self.assertRaises(HandoffError):
            check_return(Jump(0x9000, 0), 0x9000, 0x9000)   # direct jump is not a return witness
        with self.assertRaises(HandoffError):
            check_return(None, 0x9000, 0x9000)

    def test_width_and_signedness(self):
        self.assertEqual(Insn(PUBLIC, 4, 0x00055503).access(), ('lhu', 2))
        self.assertEqual(Insn(PUBLIC, 4, 0x00051503).access(), ('lh', 2))
        self.assertEqual(Insn(PUBLIC, 4, 0x00a54503).access(), ('lbu', 1))
        self.assertEqual(Insn(PUBLIC, 2, 0xc000).access(), ('sw', 4))
        self.assertEqual(Insn(PUBLIC, 2, 0x4000).access(), ('lw', 4))
        self.assertIsNone(Insn(PUBLIC, 2, 0x8082).access())


class PairTests(unittest.TestCase):
    def test_whole_ordered_tuple(self):
        pairs = ((b'original code', b'original live data'), (b'new code', b'new live data'))
        pins = tuple(tuple(map(digest, pair)) for pair in pairs)
        check_pairs(pairs, pins)
        for wrong in (pairs[:1], pairs + pairs[:1], pairs[::-1],
                      (pairs[0], (pairs[1][0], pairs[0][1])),
                      (pairs[0], (pairs[1][0], pairs[1][1][:-1] + b'X')),
                      (pairs[0], (pairs[1][0] + b'X', pairs[1][1])),
                      (pairs[0], (pairs[1][0], bytearray(pairs[1][1])))):
            with self.subTest(wrong=wrong), self.assertRaises(HandoffError):
                check_pairs(wrong, pins)


@unittest.skipUnless(os.environ.get('PRIMARY_LINUX_PRIMARY_CACHE'), 'set PRIMARY_LINUX_PRIMARY_CACHE for offline CPU runs')
class MatchedQualification(unittest.TestCase):
    def test_selected_and_primary_to_native_linux(self):
        report = verify(Path(os.environ['PRIMARY_LINUX_PRIMARY_CACHE']))
        self.assertEqual(report['loader_views']['primary']['worker_bytes'], 460)
        self.assertFalse(report['real_client'] or report['irq_injected'] or report['mac80211_acceptance'])
        self.assertEqual({(r['view'], r['head'], r['marker']) for r in report['trials']},
                         {(v, h, m) for v in ('selected', 'primary') for h in (37, 511) for m in (0, 1)})
        self.assertEqual(len(report['trials']), 8)
        self.assertNotEqual(*report['marker_ethernet_sha256'].values())
        for row in report['trials']:
            with self.subTest(view=row['view'], head=row['head'], marker=row['marker']):
                rv = row['rv32']
                entries = [PUBLIC, 0x84055200] if row['view'] == 'primary' else [PUBLIC]
                self.assertEqual(rv['calls']['owned']['entries'], entries)
                self.assertEqual(rv['calls']['unowned']['entries'], entries)
                self.assertEqual(rv['early_pending']['pending_target'], HELPERS['rxp_publish'])
                for name, call in rv['helpers'].items():
                    self.assertEqual(call['target'], HELPERS[name])
                    self.assertEqual(call['continuation'], call['instruction_pc']+call['instruction_bytes'])
                    self.assertEqual(call['return']['at'], call['continuation'])
                self.assertEqual(rv['cuts']['published']['producer'], (row['head']+1) % 512)
                negative = [p for p in row['linux'] if p['result'] == 'retained']
                self.assertEqual(len(negative), 5)
                for p in negative:
                    self.assertEqual((p['frontier'], p['services'], p['credit']), ('mt76_npu_fill_rx_queue', [], []))
                delivered, = (p for p in row['linux'] if p['result'] == 'skb')
                self.assertEqual(delivered['frontier'], 'ieee80211_rx_list')
                self.assertEqual(delivered['credit'], [(row['head']+1) % 512])
                skb = delivered['skb']
                self.assertEqual((skb['typed'][3]-skb['head'], skb['bytes']), (32, 64))
                self.assertEqual(skb['ethernet_sha256'], report['marker_ethernet_sha256'][row['marker']])


if __name__ == '__main__':
    unittest.main()
