"""Standard-library tests; all candidate/fixture bytes are made in memory."""

from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from struct import pack
import unittest
from unittest.mock import patch

import w26_bootref as boot


ENTRY = 0x84004E76


def replace(pc, encoded):
    offset = pc - ENTRY
    return boot.REFERENCE[:offset] + encoded + boot.REFERENCE[offset + len(encoded):]


def word(pc, width=4):
    offset = pc - ENTRY
    return int.from_bytes(boot.REFERENCE[offset:offset + width], "little")


def elf_envelope(payload, *, vma=ENTRY, entry=ENTRY, kind=2):
    """Synthetic section-table envelope, deliberately not a runnable ELF."""
    names = b"\0.shstrtab\0.text.boot_reference\0"
    names_off = 52
    text_off = (names_off + len(names) + 1) & -2
    shoff = (text_off + len(payload) + 3) & -4
    header = pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01", kind, 243, 1,
                  entry, 0, shoff, 1, 52, 0, 0, 40, 3, 1)
    strings = pack("<10I", 1, 3, 0, 0, names_off, len(names), 0, 0, 1, 0)
    text = pack("<10I", len(b"\0.shstrtab\0"), 1, 6, vma, text_off, len(payload), 0, 0, 2, 0)
    body = (header + names).ljust(text_off, b"\0") + payload
    return body.ljust(shoff, b"\0") + bytes(40) + strings + text


class WitnessTests(unittest.TestCase):
    def test_native_calls_and_terminal_ret(self):
        self.assertEqual((boot.START, boot.RET, boot.END, len(boot.REFERENCE)),
                         (ENTRY, 0x84004F48, 0x84004F4A, 212))
        flow = boot.verify_section(boot.REFERENCE)
        self.assertEqual([(t.pc, t.target, t.link) for t in flow if t.op == "c.jal"], [
            (0x84004EC8, 0x84005200, 0x84004ECA),
            (0x84004EEC, 0x84005200, 0x84004EEE),
            (0x84004F2A, 0x84005200, 0x84004F2C),
        ])
        self.assertEqual([word(pc, 2) for pc in (0x84004EC8, 0x84004EEC, 0x84004F2A)],
                         [0x2E25, 0x2E11, 0x2CD9])
        self.assertEqual([word(pc, 2) for pc in (0x84004EBC, 0x84004EC6, 0x84004F2C, 0x84004F2E)],
                         [0xC606, 0xC422, 0x40B2, 0x4422])  # ra/s0 saves, then restores
        self.assertEqual((flow[-1].pc, flow[-1].op, flow[-1].registers), (0x84004F48, "c.jr", (1,)))
        self.assertEqual(boot.REFERENCE[-2:], b"\x82\x80")

    def test_three_loops_and_genuine_wait(self):
        flow = boot.audit_layout(boot.REFERENCE)
        self.assertEqual([(t.pc, t.target, t.registers) for t in flow if t.op == "bne"], [
            (0x84004EDA, 0x84004ED2, (15, 14)),
            (0x84004EFE, 0x84004EF6, (15, 14)),
            (0x84004F24, 0x84004F1E, (14, 15)),
        ])
        for pc, bound in ((0x84004ED0, 0x4000), (0x84004EF4, 0x7000), (0x84004F1A, 0xE000)):
            c = word(pc, 2)
            self.assertEqual(c & 0xF003, 0x6001)  # positive C.LUI
            self.assertEqual(((c >> 2) & 31) << 12, bound)
        self.assertEqual([word(pc) for pc in (0x84004ED2, 0x84004EF6, 0x84004F1E)],
                         [0x00F51023, 0x00F51023, 0x00079023])  # the three SHs
        hi, lo = word(0x84004F02), word(0x84004F06)
        self.assertEqual((hi & 0xFFF, lo & 0xFFFFF), (0x417, 0x40413))  # s0 AUIPC/ADDI
        self.assertEqual((0x84004F02 + (hi & 0xFFFFF000) + (lo >> 20)) & 0xFFFFFFFF, 0x3E90469C)
        self.assertEqual(word(0x84004F0E), 0x06400513)  # a0=100
        self.assertEqual([word(pc, 2) for pc in (0x84004F0A, 0x84004F16)], [0x401C, 0x401C])
        self.assertEqual([(t.pc, t.op, t.target, t.link) for t in flow if 0x84004F0C <= t.pc <= 0x84004F18], [
            (0x84004F0C, "c.bnez", 0x84004F1A, None),
            (0x84004F12, "jal", 0x8400420A, 0x84004F16),
            (0x84004F18, "c.beqz", 0x84004F0E, None),
        ])

    def test_same_size_same_result_is_not_exact(self):
        # C.XOR a0,a0 and C.LI a0,0 both clear a0 and advance by two;
        # at this PC they leave all other effects and control flow alone.
        similar = replace(0x84004F44, bytes.fromhex("29 8d"))
        self.assertEqual(boot.audit_layout(similar), boot.audit_layout(boot.REFERENCE))
        with self.assertRaisesRegex(boot.VerifyError, r"0x84004f44 \(\+0xce\)"):
            boot.verify_section(similar)

    def test_getter_jump_without_link_and_wait_without_retry(self):
        for pc, data, diff in (
            (0x84004EC8, b"\x25\xae", 0x84004EC9),  # C.J: same target, no link
            (0x84004F18, b"\x01\x00", 0x84004F18),  # C.NOP: removes retry
        ):
            with self.subTest(pc=hex(pc)):
                changed = replace(pc, data)
                with self.assertRaisesRegex(boot.VerifyError, "control transfer differs"):
                    boot.audit_layout(changed)
                with self.assertRaisesRegex(boot.VerifyError, f"difference at {hex(diff)}"):
                    boot.verify_section(changed)

    def test_ret_truncation_width_and_trailing_bytes(self):
        without_ret = boot.REFERENCE[:-2]
        for changed, pc in (
            (without_ret, "0x84004f48"),
            (without_ret + bytes.fromhex("67 80 00 00"), "0x84004f48"),  # jalr zero,0(ra)
            (boot.REFERENCE + b"\x01\x00", "0x84004f4a"),
        ):
            with self.subTest(length=len(changed), pc=pc):
                with self.assertRaisesRegex(boot.VerifyError, pc):
                    boot.verify_section(changed)

    def test_every_byte_is_compared(self):
        for offset, byte in enumerate(boot.REFERENCE):
            pc = ENTRY + offset
            with self.subTest(pc=hex(pc)):
                with self.assertRaisesRegex(boot.VerifyError, f"difference at {hex(pc)}"):
                    boot.verify_section(replace(pc, bytes([byte ^ 1])))


class InputTests(unittest.TestCase):
    def test_elf_checks_stationarity_even_if_bytes_match(self):
        payload = boot.REFERENCE
        clean = elf_envelope(payload)
        self.assertEqual(boot.section_from_elf(clean), payload)
        boot.verify_section(boot.section_from_elf(clean))
        for blob, error in ((elf_envelope(payload, vma=ENTRY + 2), "wrong section VMA"),
                            (elf_envelope(payload, entry=ENTRY + 2), "wrong entry"),
                            (elf_envelope(payload, kind=1), "ET_EXEC"),
                            (clean[:-1], "section table is outside")):
            with self.subTest(error=error), self.assertRaisesRegex(boot.VerifyError, error):
                boot.section_from_elf(blob)

    def test_native_pin_covers_whole_image_not_just_span(self):
        code = bytearray(0x5202)
        code[0x4E76:0x4F4A] = boot.REFERENCE
        code = bytes(code)
        with patch.dict(boot.NATIVE_PINS, {"synthetic": sha256(code).hexdigest()}):
            self.assertEqual(boot.native_section("synthetic", code), boot.REFERENCE)
            with self.assertRaisesRegex(boot.VerifyError, "SHA-256"):
                boot.native_section("synthetic", b"\x01" + code[1:])  # edit well outside the span
            with self.assertRaisesRegex(boot.VerifyError, "full bounded raw image"):
                boot.native_section("synthetic", boot.REFERENCE)

    def test_cli_keeps_witness_only_and_candidate_claims_separate(self):
        for args, candidate in (([], None),
                                (["--elf", "synthetic"], {"format": "elf", "exact_to_witness": True,
                                                         "vma_checked": True}),
                                (["--section", "synthetic"], {"format": "section", "exact_to_witness": True,
                                                             "vma_checked": False})):
            output = StringIO()
            blob = elf_envelope(boot.REFERENCE) if "--elf" in args else boot.REFERENCE
            with self.subTest(args=args), patch.object(boot, "_read", return_value=blob) as read:
                with redirect_stdout(output):
                    self.assertEqual(boot.main(args), 0)
                self.assertEqual(read.call_count, int(bool(args)))
                report = json.loads(output.getvalue())
                self.assertEqual(report["candidate"], candidate)
                self.assertIsNone(report["native"])
                self.assertIsNone(report["candidate_exact_to_pinned_native"])


if __name__ == "__main__":
    unittest.main()
