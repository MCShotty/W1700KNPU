import hashlib
import struct
import unittest
from unittest.mock import patch

import verify_secondary_return as v


def flip(pc, mask):
    i = pc - v.ENTRY
    body = v.EXPECTED_BODY
    return body[:i] + bytes([body[i] ^ mask]) + body[i + 1:]


def elf(body=v.EXPECTED_BODY, *, entry=v.ENTRY, va=v.ENTRY - 2, flags=5,
        zero_fill=False, loads=1, machine=243):
    # Synthetic file only: the body starts two bytes into the normal segment.
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    payload = bytes(2) + body
    header = struct.pack("<16sHHIIIIIHHHHHH", ident, 2, machine, 1, entry, 52,
                         0, 1, 52, 32, loads, 0, 0, 0)
    ph = struct.pack("<8I", 1, 0x100, va, va, len(payload) - (2 if zero_fill else 0),
                     len(payload), flags, 2)
    return (header + ph * loads).ljust(0x100, b"\0") + payload


class SecondaryReturnTests(unittest.TestCase):
    def test_listing_oracle(self):
        self.assertEqual(len(v.EXPECTED_BODY), 114)
        self.assertEqual(len(v.BOUNDARIES), 39)
        self.assertEqual(v.BOUNDARIES[0], (0x84004D0E, 2))
        self.assertEqual(v.BOUNDARIES[-1], (0x84004D7C, 4))
        v.verify_body(v.EXPECTED_BODY)

    def test_extent_and_widths(self):
        for body in (v.EXPECTED_BODY[:-1], v.EXPECTED_BODY + b"\0\0"):
            with self.assertRaisesRegex(ValueError, "exactly 114 bytes"):
                v.verify_body(body)
        with self.assertRaisesRegex(ValueError, "instruction boundaries"):
            v.verify_body(flip(v.ENTRY, 0x02))  # C.ADDI prefix becomes 32-bit.
        with self.assertRaisesRegex(ValueError, "unsupported instruction width"):
            v.verify_body(flip(v.ENTRY, 0x41 ^ 0x1F))

    def test_every_body_byte_is_checked(self):
        for i in range(v.SIZE):
            with self.subTest(offset=i), self.assertRaises(ValueError):
                v.verify_body(flip(v.ENTRY + i, 0x80))

    def test_call_tail_and_pc_relative_targets(self):
        for pc, mask, diagnostic in (
            (0x84004D1E, 0x80, "acquire JAL"),        # change rd
            (0x84004D20, 0x10, "acquire JAL"),        # change immediate
            (0x84004D7C, 0x80, "release JAL tail"),
            (0x84004D7E, 0x10, "release JAL tail"),
            (0x84004D52, 0x08, "optional stats branch"),
            (0x84004D79, 0x01, "PC-relative address pair"),
        ):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ValueError, diagnostic):
                v.verify_body(flip(pc, mask))

    def test_mask_restore_cursor_order(self):
        raw = v.EXPECTED_BODY
        for pc, other, n in ((0x84004D6A, 0x84004D6C, 2),  # RA restore / AND
                             (0x84004D64, 0x84004D6E, 4)):  # NEG / cursor SH
            a, b = pc - v.ENTRY, other - v.ENTRY
            swapped = raw[:a] + raw[b:b + n] + raw[a + n:b] + raw[a:a + n] + raw[b + n:]
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ValueError, "mask/restore/cursor"):
                v.verify_body(swapped)

    def test_parent_pin_covers_bytes_outside_body(self):
        parent = bytes(v.ENTRY - v.CODE_BASE) + v.EXPECTED_BODY + b"\0"
        # Test-only pin for this synthetic byte string; no input can change the CLI pin.
        with patch.object(v, "PARENT_SHA256", hashlib.sha256(parent).hexdigest()):
            self.assertEqual(v.body_from_parent(parent), v.EXPECTED_BODY)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                v.body_from_parent(b"\x01" + parent[1:])

    def test_elf_vma_and_full_comparison(self):
        v.verify_body(v.body_from_elf(elf()))
        with self.assertRaisesRegex(ValueError, "full-body mismatch at 0x84004d23"):
            v.verify_body(v.body_from_elf(elf(flip(0x84004D23, 0x01))))

    def test_reject_invalid_elf_mappings(self):
        for image, diagnostic in (
            (elf()[:10], "truncated header"),
            (elf(machine=3), "ELF32 RISC-V executable"),
            (elf(entry=v.ENTRY + 2), "wrong public entry"),
            (elf(va=v.ENTRY + 2), "not fully file-backed"),
            (elf(flags=4), "not fully file-backed and executable"),
            (elf(zero_fill=True), "not fully file-backed"),
            (elf(loads=2), "no unique PT_LOAD"),
            (elf()[:-1], "invalid PT_LOAD bounds"),
        ):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(ValueError, diagnostic):
                v.body_from_elf(image)


if __name__ == "__main__":
    unittest.main()
