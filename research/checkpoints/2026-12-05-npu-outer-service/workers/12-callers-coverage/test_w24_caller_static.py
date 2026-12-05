"""Instruction-level tests use literal/locally encoded bytes and no guest runtime."""
import unittest

from w24_caller_static import BASE, EvidenceError, Image, Window, require_edge


def jal(pc, target, rd=1):
    i = (target - pc) & 0x1fffff
    return (((i >> 20) << 31) | ((i >> 1 & 1023) << 21) | ((i >> 11 & 1) << 20)
            | ((i >> 12 & 255) << 12) | (rd << 7) | 0x6f)


def jalr(rd, rs, imm):
    return ((imm & 0xfff) << 20) | (rs << 15) | (rd << 7) | 0x67


def pair(pc, target, rs=1):
    delta = target - pc
    hi = (delta + 0x800) & ~0xfff
    return ((hi & 0xfffff000) | (rs << 7) | 0x17, jalr(1, rs, delta - hi))


def cli(rd, imm):
    i = imm & 63
    return 0x4001 | ((i & 32) << 7) | (rd << 7) | ((i & 31) << 2)


def addi(rd, rs, imm):
    return ((imm & 4095) << 20) | (rs << 15) | (rd << 7) | 0x13


def branch(pc, target, lhs, rhs, f3):
    i = (target - pc) & 8191
    return ((i >> 12) << 31) | ((i >> 5 & 63) << 25) | (rhs << 20) | (lhs << 15) | (
        f3 << 12) | ((i >> 1 & 15) << 8) | ((i >> 11 & 1) << 7) | 0x63


def word_bytes(word, size=4):
    return word.to_bytes(size, 'little')


class CallerDecoderTest(unittest.TestCase):
    def setUp(self):
        self.pc = BASE + 0x102

    def window(self, *words):
        raw = bytes(self.pc - BASE) + b''.join(words)
        return Window(Image(raw), self.pc, BASE + len(raw))

    def test_signed_jal_and_width_not_pc_alignment(self):
        pc, target = self.pc, BASE + 2
        win = self.window(word_bytes(jal(pc, target)))
        got = require_edge(win, pc, target, 1, 'JAL', pc + 4)
        self.assertEqual((got.kind, got.word.size), ('jal', 4))
        with self.assertRaisesRegex(EvidenceError, 'instruction boundary'):
            win.edge(pc + 2)

    def test_rv32_compressed_link_and_tail(self):
        # C.JAL with immediate +2; C.J with immediate +2; C.JALR x5; C.EBREAK.
        pc = self.pc
        win = self.window(bytes.fromhex('092009a082920290'))
        self.assertEqual((win.edge(pc).kind, win.edge(pc).target, win.edge(pc).link),
                         ('c.jal', pc + 2, pc + 2))
        self.assertEqual((win.edge(pc + 2).target, win.edge(pc + 2).link), (pc + 4, None))
        self.assertIsNone(win.edge(pc + 4).target)
        self.assertEqual(win.edge(pc + 4).link, pc + 6)
        self.assertIsNone(win.edge(pc + 6))

    def test_jalr_signed_low_and_clear_lsb(self):
        pc = BASE + 0x2002
        dst = BASE + 0x862
        raw = bytes(pc - BASE) + b''.join(map(word_bytes, pair(pc, dst | 1)))
        win = Window(Image(raw), pc, pc + 8)
        got = require_edge(win, pc + 4, dst, 1, 'paired call', pc + 8)
        self.assertEqual(got.materializer.pc, pc)

    def test_no_target_from_nonmatching_register_or_callsite_claim(self):
        pc = self.pc
        upper, _ = pair(pc, BASE)
        win = self.window(word_bytes(upper), word_bytes(jalr(1, 6, 0)))
        self.assertIsNone(win.edge(pc + 4).target)
        with self.assertRaisesRegex(EvidenceError, 'no proven'):
            require_edge(win, pc + 4, BASE, 1, 'claimed call', pc + 8)

    def test_no_target_if_materializer_can_be_bypassed(self):
        pc = self.pc
        upper, lower = pair(pc + 4, BASE + 8)
        win = self.window(word_bytes(branch(pc, pc + 8, 10, 0, 0)),
                          word_bytes(upper), word_bytes(lower))
        self.assertIsNone(win.edge(pc + 8).target)

    def test_argument_def_use_and_c_width(self):
        pc = self.pc
        win = self.window(word_bytes(cli(10, 1), 2), word_bytes(cli(11, 31), 2),
                          word_bytes(addi(11, 11, 97)), word_bytes(jal(pc + 8, BASE)))
        got = win.arguments(pc + 8)
        self.assertEqual((got['a0']['value'], got['a1']['value']), (1, 128))
        self.assertEqual([(row['pc'], row['op']) for row in got['a1']['definitions']],
                         [(pc + 4, 'addi'), (pc + 2, 'c.li')])

    def test_argument_source_is_not_guessed_across_branch_or_load(self):
        pc = self.pc
        lw_a1_sp = 0x00412583
        win = self.window(word_bytes(cli(10, 1), 2), word_bytes(branch(pc + 2, pc + 10, 10, 0, 0)),
                          word_bytes(lw_a1_sp), word_bytes(jal(pc + 10, BASE)))
        # A branch entering directly at the call bypasses subsequent writes.
        self.assertEqual(win.arguments(pc + 10)['a1']['definitions'], [])
        win = self.window(word_bytes(lw_a1_sp), word_bytes(jal(pc + 4, BASE)))
        self.assertIsNone(win.arguments(pc + 4)['a1']['value'])
        self.assertEqual(win.arguments(pc + 4)['a1']['definitions'][0]['op'], 'load')

    def test_truncated_or_unsupported_instruction(self):
        with self.assertRaisesRegex(EvidenceError, 'out-of-image'):
            self.window(bytes.fromhex('6f00'))
        with self.assertRaisesRegex(EvidenceError, 'unsupported instruction length'):
            self.window(bytes.fromhex('1f00'))


if __name__ == '__main__':
    unittest.main()
