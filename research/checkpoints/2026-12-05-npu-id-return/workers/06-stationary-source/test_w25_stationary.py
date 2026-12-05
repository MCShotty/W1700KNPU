"""Synthetic byte fixtures only; no W24 inputs, toolchain, or guest execution."""

from contextlib import redirect_stdout
import hashlib
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import w25_stationary as w25

_START = 0x84004B96
_NARROW = {
    0x00, 0x02, 0x04, 0x0E, 0x1C, 0x26, 0x28, 0x2A, 0x34, 0x3A,
    0x3C, 0x4E, 0x50, 0x66, 0x68, 0x6A, 0x6C, 0x6E, 0x70, 0x7A,
}


def _i(op, funct3, rd, base, imm):
    return (imm & 0xFFF) << 20 | base << 15 | funct3 << 12 | rd << 7 | op


def _s(funct3, base, src, imm):
    return ((imm & 0xFE0) << 20 | src << 20 | base << 15 | funct3 << 12
            | (imm & 31) << 7 | 0x23)


def _jal(rd, off, target):
    d = target - (_START + off)
    return ((d & 0x100000) << 11 | (d & 0x7FE) << 20 | (d & 0x800) << 9
            | (d & 0xFF000) | rd << 7 | 0x6F)


def _ci(reg, imm, quadrant=1):
    return (imm & 0x20) << 7 | reg << 7 | (imm & 31) << 2 | quadrant


def _cstack(reg, imm, store=False):
    if store:
        return 0xC002 | (imm & 0x3C) << 7 | (imm & 0xC0) << 1 | reg << 2
    return 0x4002 | (imm & 0x20) << 7 | (imm & 0x1C) << 2 | (imm & 0xC0) >> 4 | reg << 7


def _cmem(funct3, reg, base, imm=0):
    return (funct3 << 13 | (imm & 0x38) << 7 | (base - 8) << 7
            | (imm & 4) << 4 | (imm & 0x40) >> 1 | (reg - 8) << 2)


def _shape():
    # Encode only the fields under test, independently of the verifier tables.
    # Unchecked arithmetic is replaced by c.nop or nop; this is not a put routine.
    halves = {
        0x00: _ci(2, -16), 0x02: _cstack(8, 8, True),
        0x04: 0x8002 | 8 << 7 | 10 << 2, 0x0E: _cstack(1, 12, True),
        0x1C: _cmem(2, 15, 15), 0x26: _cmem(2, 11, 12),
        0x34: _cmem(2, 12, 12), 0x3A: _ci(13, 1, 2),
        0x3C: 0x9002 | 13 << 7 | 11 << 2, 0x4E: _cmem(2, 11, 11),
        0x66: 0xC581,  # c.beqz a1,+8
        0x68: _cmem(2, 15, 11, 0x4C), 0x6A: _ci(15, 1),
        0x6C: _cmem(6, 15, 11, 0x4C), 0x6E: _cstack(8, 8),
        0x70: _cstack(1, 12), 0x7A: _ci(2, 16),
    }
    words = {
        0x10: _jal(1, 0x10, 0x840064B4), 0x14: _i(3, 5, 13, 3, 0x7EC),
        0x18: _i(0x13, 0, 15, 3, -0x7E8), 0x22: _i(0x13, 0, 12, 3, 0x7DC),
        0x52: _s(1, 13, 8, 0), 0x62: _s(1, 3, 14, 0x7EC),
        0x7C: _jal(0, 0x7C, 0x8400651C),
    }
    for off, reg, target in (
        (0x06, 10, 0x3E901BC4), (0x2C, 12, 0x3E901BB0),
        (0x42, 11, 0x3E901F08), (0x5A, 15, 0x3E901BB0), (0x72, 10, 0x3E901BC4),
    ):
        delta = target - (_START + off)
        high = (delta + 0x800) & ~0xFFF
        low = delta - high
        words[off] = (high & 0xFFFFFFFF) | reg << 7 | 0x17
        words[off + 4] = _s(2, reg, 13, low) if off == 0x5A else _i(0x13, 0, reg, reg, low)
    off, blob = 0, bytearray()
    while off < 0x80:
        if off in _NARROW:
            blob.extend(halves.get(off, 1).to_bytes(2, "little"))
            off += 2
        else:
            blob.extend(words.get(off, 0x13).to_bytes(4, "little"))
            off += 4
    return bytes(blob)


def _change(code, off, width, bits):
    return code[:off] + bits.to_bytes(width, "little") + code[off + width:]


class StationaryTests(unittest.TestCase):
    def test_native_boundaries_and_control_words(self):
        got = w25.verify(_shape())
        self.assertEqual(len(got), 42)
        self.assertEqual({pc - _START for pc, width, _ in got if width == 2}, _NARROW)
        by_pc = {pc: (width, bits) for pc, width, bits in got}
        self.assertEqual(by_pc[0x84004BA6], (4, 0x10F010EF))
        self.assertEqual(by_pc[0x84004BAA], (4, 0x7EC1D683))
        self.assertEqual(by_pc[0x84004BFC], (2, 0xC581))
        self.assertEqual(got[-1], (0x84004C12, 4, 0x10B0106F))
        self.assertEqual(got[-1][0] + got[-1][1], 0x84004C16)

    def test_length_parcels(self):
        self.assertEqual(list(w25.walk(bytes.fromhex("0100 1300 0100"))),
                         [(_START, 2, 1), (_START + 2, 4, 0x00010013)])
        for short in (b"\x01", b"\x13\x00", b"\x13\x00\x00"):
            with self.subTest(short=short), self.assertRaisesRegex(ValueError, "truncated"):
                list(w25.walk(short))
        with self.assertRaisesRegex(ValueError, "longer than 32"):
            list(w25.walk(b"\x1f\x00\x00\x00\x00\x00"))

    def test_reject_wrong_length_or_boundary(self):
        code = _shape()
        for wrong in (code[:-1], code + b"\x00"):
            with self.assertRaisesRegex(ValueError, "128 bytes"):
                w25.verify(wrong)
        with self.assertRaisesRegex(ValueError, "boundaries"):
            w25.verify(_change(code, 0x14, 4, 0x00010001))

    def test_reject_same_width_operand_changes(self):
        code = _shape()
        for off, width, bits in (
            (0x06, 4, 0xBA8FC517),                  # Wrong AUIPC high.
            (0x10, 4, _jal(0, 0x10, 0x840064B4)),  # Acquire loses link.
            (0x10, 4, _jal(1, 0x10, 0x840064B6)),  # Acquire target moved.
            (0x14, 4, _i(3, 1, 13, 3, 0x7EC)),     # LH rather than LHU.
            (0x18, 4, _i(0x13, 0, 15, 3, 0x7E8)), # GP offset sign changed.
            (0x30, 4, _i(0x13, 0, 12, 12, -0x40)), # Low from wrong AUIPC anchor.
            (0x52, 4, _s(2, 13, 8, 0)),            # Slot word instead of halfword.
            (0x5E, 4, _s(1, 15, 13, -0x40)),       # Total halfword instead of word.
            (0x5E, 4, _s(2, 15, 13, -0x12)),       # Wrong S-type low.
            (0x62, 4, _s(2, 3, 14, 0x7EC)),        # Cursor word instead of halfword.
            (0x66, 2, 0xC181),                     # Wrong branch displacement.
            (0x66, 2, 0xE581),                     # Inverted branch.
            (0x6C, 2, _cmem(6, 15, 11, 0x48)),     # Wrong stats field.
            (0x70, 2, 1),                          # No restore of caller ra.
            (0x7C, 4, _jal(1, 0x7C, 0x8400651C)),  # Tail clobbers caller ra.
            (0x7C, 4, _jal(0, 0x7C, 0x8400651A)),  # Tail target moved.
        ):
            with self.subTest(pc=hex(_START + off), bits=hex(bits)):
                with self.assertRaisesRegex(ValueError, hex(_START + off)):
                    w25.verify(_change(code, off, width, bits))

    def test_pin_covers_the_whole_file_and_bounds(self):
        code = _shape()
        image = b"prefix" + code + b"suffix"
        pin = hashlib.sha256(image).hexdigest()
        self.assertEqual(w25.pinned_slice(image, 6, pin), code)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            w25.pinned_slice(b"P" + image[1:], 6, pin)
        for offset in (-1, len(image) - 127):
            with self.assertRaisesRegex(ValueError, "offset"):
                w25.pinned_slice(image, offset, pin)

    def test_full_comparison_checks_unexamined_arithmetic_too(self):
        code = _shape()
        changed = _change(code, 0x1E, 4, _i(0x13, 0, 14, 13, 1))
        w25.verify(changed)  # Same boundaries/critical operands; not identical.
        w25.compare_bytes(code, code)
        # Both words have the same low byte (0x13) at 0x84004bb4.
        with self.assertRaisesRegex(ValueError, "0x84004bb5: byte mismatch"):
            w25.compare_bytes(code, changed)
        with self.assertRaisesRegex(ValueError, "128-byte"):
            w25.compare_bytes(code, code + b"\0")

    def test_cli_with_synthetic_local_files(self):
        code = _shape()
        image = b"prefix" + code
        pin = hashlib.sha256(image).hexdigest()
        with TemporaryDirectory() as tmp:
            raw, assembled = Path(tmp) / "CODE", Path(tmp) / "put.bin"
            raw.write_bytes(image)
            assembled.write_bytes(code)
            with redirect_stdout(StringIO()) as log:
                self.assertEqual(w25.main([str(raw), "--offset", "0x6", "--sha256", pin,
                                           "--assembled", str(assembled)]), 0)
        self.assertIn("42 instruction boundaries", log.getvalue())
        self.assertIn("All 128 bytes identical", log.getvalue())


if __name__ == "__main__":
    unittest.main()
