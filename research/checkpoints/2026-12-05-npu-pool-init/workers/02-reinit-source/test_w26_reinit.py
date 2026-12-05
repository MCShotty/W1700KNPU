"""In-memory tests; no toolchain, firmware file, or device required."""

import struct
import unittest

from w26_reinit import (
    CheckError, EXPECTED_BYTES, MAX_ELF_BYTES,
    check_body, check_elf, extract_elf_body,
)

_BASE = 0x84004E1C
# Test fixture encoded from s2, independent of the checker's generated table.
_BODY = bytes.fromhex("""
    4111 17d58fba 1305a5d8 06c6 ef10c068
    17d58fba 130505d7 ef100068 9387017e 9843 9166 8147
    2310f700 8507 0907 e39cd7fe
    17d58fba 1305a5d5 97d78fba 239707d4 239c017c ef10a06b
    b240 17d58fba 130545d3 4101 6f10a06a
""")

_PH = 52
_FILE_BODY = 0x100
_FILE_NAMES = 0x160
_SH = 0x1A0
_BODY_SH = _SH + 40
_NAMES_SH = _SH + 80


def _synthetic_elf():
    """Minimal ELF32 container, not a captured or assembled ELF."""
    names = b"\0.text.reinit_reference\0.shstrtab\0"
    elf = bytearray(_SH + 3 * 40)
    struct.pack_into("<16sHHIIIII6H", elf, 0, b"\x7fELF\x01\x01\x01",
                     2, 243, 1, _BASE, _PH, _SH, 1, 52, 32, 1, 40, 3, 2)
    struct.pack_into("<8I", elf, _PH, 1, _FILE_BODY, _BASE, _BASE,
                     len(_BODY), len(_BODY), 5, 4)
    struct.pack_into("<10I", elf, _BODY_SH, 1, 1, 6, _BASE, _FILE_BODY,
                     len(_BODY), 0, 0, 2, 0)
    struct.pack_into("<10I", elf, _NAMES_SH, names.index(b".shstrtab"),
                     3, 0, 0, _FILE_NAMES, len(names), 0, 0, 1, 0)
    elf[_FILE_BODY:_FILE_BODY + len(_BODY)] = _BODY
    elf[_FILE_NAMES:_FILE_NAMES + len(names)] = names
    return bytes(elf)


class BodyTests(unittest.TestCase):
    def test_full_width_map_and_end(self):
        self.assertEqual(len(_BODY), 0x5A)
        self.assertEqual(EXPECTED_BYTES, _BODY)
        insns = check_body(_BODY, vma=_BASE).instructions
        self.assertEqual(len(insns), 27)
        self.assertEqual([i.pc for i in insns if i.size == 2], [
            0x84004E1C, 0x84004E26, 0x84004E3C, 0x84004E3E, 0x84004E40,
            0x84004E46, 0x84004E48, 0x84004E66, 0x84004E70,
        ])
        pc = _BASE
        for insn in insns:
            self.assertEqual(insn.pc, pc)
            pc += insn.size
        self.assertEqual(pc, 0x84004E76)

    def test_transfer_order_targets_arguments_and_links(self):
        report = check_body(_BODY, vma=_BASE)
        self.assertEqual([(t.pc, t.target, t.argument, t.link) for t in report.transfers], [
            (0x84004E28, 0x840064B4, 0x3E901BA8, 0x84004E2C),
            (0x84004E34, 0x840064B4, 0x3E901B9C, 0x84004E38),
            (0x84004E62, 0x8400651C, 0x3E901BA8, 0x84004E66),
            (0x84004E72, 0x8400651C, 0x3E901B9C, None),
        ])
        at = {i.pc: (i.op, i.operands) for i in report.instructions}
        self.assertEqual(at[0x84004E26], ("c.swsp", (1, 2, 12)))
        self.assertEqual(at[0x84004E66], ("c.lwsp", (1, 2, 12)))
        self.assertEqual(at[0x84004E70], ("c.addi", (2, 16)))
        self.assertEqual(at[0x84004E72], ("jal", (0, 0x8400651C)))

    def test_table_loop_and_two_ordered_halfword_clears(self):
        report = check_body(_BODY, vma=_BASE)
        self.assertEqual((report.absolute_clear, report.gp_clear_offset), (0x3E901BA4, 0x7D8))
        self.assertEqual([(i.pc, i.operands) for i in report.instructions if i.op == "sh"], [
            (0x84004E42, (15, 14, 0)),
            (0x84004E5A, (0, 15, -0x2B2)),
            (0x84004E5E, (0, 3, 0x7D8)),
        ])
        at = {i.pc: (i.op, i.operands) for i in report.instructions}
        self.assertEqual(at[0x84004E38], ("addi", (15, 3, 0x7E0)))
        self.assertEqual(at[0x84004E3C], ("c.lw", (14, 15, 0)))
        self.assertEqual(at[0x84004E3E], ("c.lui", (13, 4)))
        self.assertEqual(at[0x84004E46], ("c.addi", (15, 1)))
        self.assertEqual(at[0x84004E48], ("c.addi", (14, 2)))
        self.assertEqual(at[0x84004E4A], ("bne", (15, 13, 0x84004E42)))

    def test_wrong_shape_at_same_image_length(self):
        for off, replacement in (
            (0x00, "130101ff"),  # same stack adjustment, wrong width
            (0x0C, "6f"),        # first acquire loses link
            (0x14, "1305a5d8"),  # second acquire uses the wrong low immediate
            (0x18, "6f"),        # second acquire loses link
            (0x1C, "9387c17d"),  # use gp+0x7dc instead of gp+0x7e0
            (0x22, "9566"),      # change the fill bound
            (0x26, "2320f700"),  # SW in place of SH
            (0x2E, "e39d"),      # change the back edge
            (0x3E, "239c017c239707d4"),  # swap the two clears
            (0x46, "ef102065"),  # call acquire instead of release
            (0x4A, "a240"),      # restore ra from the wrong stack slot
            (0x56, "ef"),        # tail corrupts the restored ra
        ):
            with self.subTest(offset=off), self.assertRaisesRegex(CheckError, f"0x{_BASE + off:08x}"):
                patch = bytes.fromhex(replacement)
                check_body(_BODY[:off] + patch + _BODY[off + len(patch):], vma=_BASE)

    def test_corruption_at_each_byte(self):
        for off in range(len(_BODY)):
            with self.subTest(offset=off), self.assertRaises(CheckError):
                bad = bytearray(_BODY)
                bad[off] ^= 1
                check_body(bytes(bad), vma=_BASE)

    def test_wrong_window(self):
        with self.assertRaisesRegex(CheckError, "expected VMA"):
            check_body(_BODY, vma=_BASE + 2)
        for bad in (_BODY[:-1], _BODY + b"\0\0"):
            with self.assertRaisesRegex(CheckError, "expected 90 body bytes"):
                check_body(bad, vma=_BASE)


class ElfTests(unittest.TestCase):
    def test_extract_and_check_synthetic_elf(self):
        elf = _synthetic_elf()
        self.assertEqual(extract_elf_body(elf), _BODY)
        self.assertEqual(check_elf(elf), check_body(_BODY, vma=_BASE))
        # Also accept a load starting earlier, with the same file-to-VMA projection.
        earlier = bytearray(elf)
        struct.pack_into("<8I", earlier, _PH, 1, _FILE_BODY - 0x80,
                         _BASE - 0x80, _BASE - 0x80, 0xDA, 0xDA, 5, 4)
        self.assertEqual(extract_elf_body(bytes(earlier)), _BODY)

    def test_elf_has_to_match_placement_and_file_mapping(self):
        for off, value, reason in (
            (24, _BASE + 2, "entry marker"),
            (_BODY_SH + 12, _BASE + 2, "section type, permissions, VMA, or size"),
            (_BODY_SH + 20, 0x5C, "section type, permissions, VMA, or size"),
            (_PH + 4, _FILE_BODY + 4, "matching RX PT_LOAD"),
            (_PH + 16, len(_BODY) - 1, "matching RX PT_LOAD"),
            (_PH + 24, 4, "matching RX PT_LOAD"),
        ):
            with self.subTest(offset=off), self.assertRaisesRegex(CheckError, reason):
                elf = bytearray(_synthetic_elf())
                struct.pack_into("<I", elf, off, value)
                check_elf(bytes(elf))

    def test_ambiguous_load_is_rejected(self):
        elf = bytearray(_synthetic_elf())
        struct.pack_into("<H", elf, 44, 2)  # e_phnum
        elf[_PH + 32:_PH + 64] = elf[_PH:_PH + 32]
        with self.assertRaisesRegex(CheckError, "one PT_LOAD intersecting"):
            check_elf(bytes(elf))

    def test_elf_parser_bounds_and_architecture(self):
        elf = _synthetic_elf()
        for bad in (b"", elf[:51], elf[:-1], bytes(MAX_ELF_BYTES + 1)):
            with self.subTest(size=len(bad)), self.assertRaises(CheckError):
                check_elf(bad)
        for off, fmt, value, reason in (
            (18, "<H", 62, "ELF32 RISC-V"),  # e_machine
            (48, "<H", 257, "table count"),   # e_shnum
            (_BODY_SH + 16, "<I", 0xFFFFFFF0, "reference section is outside"),
            (_NAMES_SH + 16, "<I", 0xFFFFFFF0, "section names is outside"),
        ):
            with self.subTest(offset=off), self.assertRaisesRegex(CheckError, reason):
                bad = bytearray(elf)
                struct.pack_into(fmt, bad, off, value)
                check_elf(bytes(bad))

    def test_valid_envelope_does_not_hide_wrong_body(self):
        elf = bytearray(_synthetic_elf())
        elf[_FILE_BODY + 0x56] = 0xEF  # linked JAL in the tail slot
        self.assertNotEqual(extract_elf_body(bytes(elf)), _BODY)
        with self.assertRaisesRegex(CheckError, "0x84004e72"):
            check_elf(bytes(elf))


if __name__ == "__main__":
    unittest.main()
