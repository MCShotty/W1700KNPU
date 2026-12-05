"""Decoder tests using inline encoding vectors derived from s1 and s2.

These are hand-encoded test inputs, not bytes read from a firmware image.
"""

import unittest

from rx_empty_diag import (
    DecodeError, EMPTY_VA, EXIT_VA, HELPER_VA, STATUS_VA,
    decode_at, decode_caller_guard, decode_helper,
)

HELPER = bytes.fromhex(
    "19 c5 "  # +14: c.beqz a0, zero return
    "41 11 "  # c.addi sp,-16
    "7d 15 "  # c.addi a0,-1
    "2a c6 "  # c.swsp a0,12(sp)
    "75 fd "  # -4: c.bnez a0, decrement
    "41 01 "  # c.addi sp,16
    "82 80 "  # c.jr ra, nonzero path
    "82 80"   # one possible final ret encoding
)
STATUS = bytes.fromhex("83 2c 4d 00  63 d9 0c 16")
GUARD = bytes.fromhex(
    "97 a7 8f ba  93 87 c7 69  98 43  85 47 "  # form flag VA; lw; li 1
    "e3 18 f7 f2  13 05 60 09  ef 10 f0 31  15 b7"  # bne; li 0x96; jal; c.j
)


def view(*spans):
    """Return a file-byte reader over a few immutable, disjoint spans."""
    def read_at(address, length):
        for base, data in spans:
            offset = address - base
            if 0 <= offset < len(data):
                return data[offset:offset + length]
        return b""
    return read_at


class HelperDecodingTests(unittest.TestCase):
    def test_control_flow_arithmetic_and_stack_width(self):
        entry, alloc, sub, store, loop, restore, ret, zero = decode_helper(
            view((HELPER_VA, HELPER))
        )
        self.assertEqual(entry.op, "c.beqz")
        self.assertEqual(entry.regs, (10,))
        self.assertEqual(entry.successors, (0x8400bad8, 0x8400bae4))
        self.assertEqual((alloc.op, alloc.regs, alloc.imm), ("c.addi", (2,), -16))
        self.assertEqual((sub.op, sub.regs, sub.imm), ("c.addi", (10,), -1))
        self.assertEqual((store.pc, store.op, store.regs, store.imm),
                         (0x8400badc, "c.swsp", (10, 2), 12))
        self.assertEqual((store.size, store.mem_bytes, alloc.imm + store.imm), (2, 4, -4))
        self.assertEqual(loop.op, "c.bnez")
        self.assertEqual(loop.regs, (10,))
        self.assertEqual(loop.successors, (0x8400bae0, 0x8400bada))
        self.assertEqual((restore.regs, restore.imm), ((2,), 16))
        self.assertEqual([(i.pc, i.size, i.successors) for i in (ret, zero)],
                         [(0x8400bae2, 2, ()), (0x8400bae4, 2, ())])
        self.assertTrue(all(i.mem_bytes == 0 for i in (entry, alloc, sub, loop, restore, ret, zero)))

    def test_terminal_ret_alias_and_truncated_encoding(self):
        start = HELPER[:-2]
        full_ret = bytes.fromhex("67 80 00 00")
        insns = decode_helper(view((HELPER_VA, start + full_ret)))
        self.assertEqual((insns[-1].op, insns[-1].size), ("ret", 4))
        self.assertEqual(insns[0].target, insns[-1].pc)
        with self.assertRaisesRegex(DecodeError, "two file bytes"):
            decode_helper(view((HELPER_VA, start + full_ret[:2])))

    def test_different_stack_slot_is_not_the_observed_helper(self):
        changed = HELPER[:6] + bytes.fromhex("2a c8") + HELPER[8:]
        read_at = view((HELPER_VA, changed))
        store = decode_at(read_at, 0x8400badc)
        self.assertEqual((store.op, store.imm, store.mem_bytes), ("c.swsp", 16, 4))
        with self.assertRaisesRegex(DecodeError, "listing mismatch at 0x8400badc"):
            decode_helper(read_at)


class CallerDecodingTests(unittest.TestCase):
    def test_reads_and_guard_edges(self):
        guard = decode_caller_guard(view((STATUS_VA, STATUS), (EMPTY_VA, GUARD)))
        load_status, branch_status = guard.status_path
        self.assertEqual((load_status.op, load_status.regs, load_status.imm,
                          load_status.mem_bytes), ("lw", (25, 26), 4, 4))
        self.assertEqual((branch_status.op, branch_status.regs), ("bge", (25, 0)))
        self.assertEqual(branch_status.successors, (0x84009e36, EMPTY_VA))
        _, _, load_flag, equal_to, skip, arg, call, resume = guard.empty_path
        self.assertEqual(guard.flag_va, 0x3e904640)
        self.assertEqual((load_flag.op, load_flag.size, load_flag.mem_bytes), ("c.lw", 2, 4))
        self.assertEqual((equal_to.regs, equal_to.imm), ((15,), 1))
        self.assertEqual((skip.op, skip.regs, skip.successors),
                         ("bne", (14, 15), (0x84009fb4, EXIT_VA)))
        self.assertEqual((arg.op, arg.regs, arg.imm), ("addi", (10, 0), 0x96))
        self.assertEqual((call.op, call.regs, call.successors), ("jal", (1,), (HELPER_VA,)))
        self.assertEqual(call.end, resume.pc)
        self.assertEqual(resume.successors, (EXIT_VA,))

    def test_rejects_byte_status_load(self):
        # funct3=4 (lbu) in place of funct3=2 (lw).
        byte_load = bytes.fromhex("83 4c 4d 00") + STATUS[4:]
        with self.assertRaises(DecodeError):
            decode_caller_guard(view((STATUS_VA, byte_load), (EMPTY_VA, GUARD)))


if __name__ == "__main__":
    unittest.main()
