"""Instruction parcels with fixed encodings, independent of the ELF fixtures."""

import struct
import unittest

from rv32 import DecodeError, branch_taken, decode_block, known_result


class InstructionTests(unittest.TestCase):
    def test_mixed_width_calls_and_return(self):
        data = struct.pack('<HHIH', 0x3ffd, 0x9282, 0xfff280e7, 0x8082)
        decoded = list(decode_block(0x1002, data).values())
        self.assertEqual([(i.pc, i.size, i.op, i.rd, i.rs1, i.imm, i.next_pc) for i in decoded], [
            (0x1002, 2, 'jal', 1, 0, -2, 0x1004),   # RV32 C.JAL -2
            (0x1004, 2, 'jalr', 1, 5, 0, 0x1006),   # C.JALR t0
            (0x1006, 4, 'jalr', 1, 5, -1, 0x100a),  # JALR ra,-1(t0)
            (0x100a, 2, 'jalr', 0, 1, 0, 0x100c),   # C.JR ra
        ])

    def test_signed_direct_displacements(self):
        data = struct.pack('<IHH', 0x800000ef, 0xbffd, 0xdc7d)
        jal, cj, cb = decode_block(0x2000, data).values()
        self.assertEqual((jal.op, jal.imm, jal.rd), ('jal', -(1 << 20), 1))
        self.assertEqual((cj.op, cj.imm, cj.rd), ('jal', -2, 0))  # C.J -2
        self.assertEqual((cb.op, cb.imm, cb.rs1, cb.rs2), ('beq', -2, 8, 0))  # C.BEQZ s0,-2

    def test_auipc_wraparound_and_prologue(self):
        auipc = decode_block(0xfffffffe, b'\x01\x00')[0xfffffffe]
        self.assertEqual(auipc.next_pc, 0)  # C.NOP, top parcel in RV32
        auipc, slli = decode_block(0xfffffff8, struct.pack('<II', 0x00001297, 0x00251713)).values()
        self.assertEqual((auipc.op, auipc.rd, known_result(auipc, None, None)), ('auipc', 5, 0xff8))
        self.assertEqual((slli.op, slli.rd, slli.rs1, slli.imm), ('slli', 14, 10, 2))
        self.assertEqual(known_result(slli, 0xffffffff, None), 0xfffffffc)

    def test_signed_branch_and_unsigned_immediate_compare(self):
        self.assertTrue(branch_taken('blt', 0x80000000, 2))
        self.assertFalse(branch_taken('bltu', 0x80000000, 2))
        sltiu = decode_block(0, struct.pack('<I', 0xfff53293))[0]  # sltiu t0,a0,-1
        self.assertEqual((sltiu.op, sltiu.imm), ('sltiu', -1))
        self.assertEqual(known_result(sltiu, 0xfffffffe, None), 1)
        self.assertEqual(known_result(sltiu, 0xffffffff, None), 0)

    def test_reject_truncation_and_unsupported_control(self):
        for data in (b'\x01', b'\x6f\x00', b'\x1f\x00', b'\x00\x00',
                     b'\x02\x90', b'\x73\x00\x00\x00'):
            with self.subTest(data=data.hex()), self.assertRaises(DecodeError):
                decode_block(0x1000, data)
        with self.assertRaises(DecodeError):
            decode_block(0x1001, b'\x01\x00')


if __name__ == '__main__':
    unittest.main()
