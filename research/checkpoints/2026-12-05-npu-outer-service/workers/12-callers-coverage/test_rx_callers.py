"""No firmware file is needed; these literal encodings are synthetic vectors."""
from hashlib import sha256
import unittest
from unittest.mock import patch

from rx_callers import (BASE, HART2_ENTRY, WORKER, ValidationError, attest_code,
                        check_sites, compare_caller_window, decode)

# Fixed encodings at documented VAs. Not bytes presented as a captured image.
VECTORS = {pc: bytes.fromhex(raw) for pc, raw in {
    0x8400ECBA: "95 44",
    0x8400ED64: "01 45", 0x8400ED68: "09 3e", 0x8400ED6A: "63 14 94 06",
    0x8400EDD2: "93 05 a4 ff", 0x8400EDD6: "01 45", 0x8400EDD8: "ef a0 df fc",
    0x8400ED1C: "05 45", 0x8400ED20: "a9 3e", 0x8400ED22: "63 13 94 06",
    0x8400ED88: "93 05 a4 ff", 0x8400ED8C: "05 45", 0x8400ED8E: "ef b0 6f 81",
}.items()}


def reader(vectors=VECTORS):
    by_address = {pc + i: b for pc, raw in vectors.items() for i, b in enumerate(raw)}

    def read(pc, n):
        return bytes(by_address[pc + i] for i in range(n))
    return read


def synthetic_image():
    code = bytearray(HART2_ENTRY - BASE)
    for pc, raw in VECTORS.items():
        offset = pc - BASE
        code[offset:offset + len(raw)] = raw
    return bytes(code)


class CallerTests(unittest.TestCase):
    def test_direct_jumps_and_width_specific_links(self):
        cases = (
            (0x8400ED20, "c.jal", 2, 0x8400E87A, 0x8400ED22),
            (0x8400ED68, "c.jal", 2, 0x8400E87A, 0x8400ED6A),
            (0x8400ED8E, "jal", 4, 0x84009DA4, 0x8400ED92),
            (0x8400EDD8, "jal", 4, 0x84009DA4, 0x8400EDDC),
        )
        for pc, op, width, target, link in cases:
            with self.subTest(pc=hex(pc)):
                insn = decode(VECTORS[pc], pc)
                self.assertEqual((insn.op, insn.width, insn.rd, insn.target, insn.link),
                                 (op, width, 1, target, link))

    def test_guard_and_contiguous_rx_argument_setup(self):
        for pc, target, band in ((0x8400ED6A, 0x8400EDD2, 0), (0x8400ED22, 0x8400ED88, 1)):
            branch = decode(VECTORS[pc], pc)
            self.assertEqual((branch.op, branch.rs1, branch.rs2, branch.target), ("bne", 8, 9, target))
            a1 = decode(VECTORS[target], target)
            self.assertEqual((a1.op, a1.rd, a1.rs1, a1.imm), ("addi", 11, 8, -6))
            a0_pc = target + a1.width
            a0 = decode(VECTORS[a0_pc], a0_pc)
            self.assertEqual((a0.op, a0.rd, a0.imm, a0.pc + a0.width), ("c.li", 10, band, target + 6))
        # The sparse reader would fail if checking these instructions read
        # through the gap/fallthrough, the callee, or any undocumented bytes.
        self.assertEqual(check_sites(reader()), {f"{pc:#010x}": raw.hex() for pc, raw in VECTORS.items()})

    def test_valid_indirect_encodings_have_no_guessed_target(self):
        for pc, raw, op, reg, link in (
            (0x8400ED8E, "e7 80 02 00", "jalr", 5, 0x8400ED92),
            (0x8400ED20, "82 90", "c.jalr", 1, 0x8400ED22),
            (0x8400ED20, "82 80", "c.jr", 1, None),
        ):
            with self.subTest(op=op):
                encoded = bytes.fromhex(raw)
                insn = decode(encoded, pc)
                self.assertEqual((insn.op, insn.rs1, insn.link, insn.target), (op, reg, link, None))
                vectors = dict(VECTORS)
                vectors[pc] = encoded
                with self.assertRaisesRegex(ValidationError, "unresolved indirect"):
                    check_sites(reader(vectors))

    def test_right_target_without_ra_or_with_swapped_setup_is_not_accepted(self):
        vectors = dict(VECTORS)
        vectors[0x8400EDD8] = bytes.fromhex("6f a0 df fc")  # jal x0, same target
        tail = decode(vectors[0x8400EDD8], 0x8400EDD8)
        self.assertEqual(tail.target, 0x84009DA4)
        self.assertIsNone(tail.link)
        with self.assertRaisesRegex(ValidationError, "8400edd8"):
            check_sites(reader(vectors))
        vectors = dict(VECTORS)
        vectors[0x8400EDD6], vectors[0x8400ED8C] = vectors[0x8400ED8C], vectors[0x8400EDD6]
        with self.assertRaisesRegex(ValidationError, "8400edd6"):
            check_sites(reader(vectors))

    def test_decode_refuses_misaligned_short_and_long_and_wraps_rv32(self):
        with self.assertRaisesRegex(ValidationError, "even"):
            decode(b"\x01\x45", 1)
        with self.assertRaisesRegex(ValidationError, "truncated"):
            decode(b"\xef\xa0", 0x8400EDD8)
        with self.assertRaisesRegex(ValidationError, "longer"):
            decode(b"\x1f\x00\x00\x00", 0x8400EDD8)
        insn = decode(bytes.fromhex("ef 00 40 00"), 0xFFFFFFFC)  # jal ra,+4
        self.assertEqual((insn.target, insn.link), (0, 0))

    def test_whole_pin_and_window_preservation_are_distinct(self):
        original = synthetic_image()
        changed = bytearray(original)
        changed[0x84009DA4 - BASE] ^= 1  # outside checked caller window
        candidate = bytes(changed)
        pin = sha256(original).hexdigest()
        with patch("rx_callers.CODE_SHA256", {"w22": pin, "forward": "0" * 64}):
            self.assertEqual(attest_code("w22", original)["code_sha256"], pin)
            for role, image in (("forward", original), ("w22", candidate)):
                with self.assertRaisesRegex(ValidationError, "whole CODE SHA-256 mismatch"):
                    attest_code(role, image)
            equal = compare_caller_window("w22", original, candidate)
            self.assertEqual(equal["equal_window"], [WORKER, HART2_ENTRY])
            self.assertEqual(equal["proposed_code_sha256"], sha256(candidate).hexdigest())
            self.assertNotEqual(equal["proposed_code_sha256"], equal["reference_code_sha256"])
            changed[0x8400ED66 - BASE] ^= 1  # gap not decoded by s1 slice
            with self.assertRaisesRegex(ValidationError, "window changed"):
                compare_caller_window("w22", original, bytes(changed))


if __name__ == "__main__":
    unittest.main()
