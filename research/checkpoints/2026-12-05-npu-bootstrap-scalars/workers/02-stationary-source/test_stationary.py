"""Static tests only. Full suite requires W30_STOCK_ELF and W30_PARENT_CODE.

For parser-only tests: python -m unittest test_stationary.SyntheticTests
No test runs the target, modifies a local measured artifact or issues messages.
"""

import hashlib
from io import BytesIO
import os
from pathlib import Path
from struct import pack_into
import unittest

from stationary import VerificationError, check, verify


_BASE = 0x84000000
# Deliberately independent of the checker's constants and ELF parser.
_LAYOUT = (
    (b".sc_force", b"w30_force", 0x8400DACE, 100, 0x100),
    (b".sc_band0", b"w30_band0", 0x8400DCC0, 26, 0x180),
)
_PHOFF = 52
_ALT = 0x220
_SHSTR = 0x300
_STR = 0x340
_SYM = 0x380
_SHOFF = 0x3C0


def _fixture(different_at=None):
    """Synthetic ELF and flat blob holding generated test tokens, not RV32 code."""
    elf = bytearray(_SHOFF + 6 * 40)
    rom = bytearray([0xCC]) * (0xDCC0 + 26)
    shstr = b"\0.sc_force\0.sc_band0\0.shstrtab\0.strtab\0.symtab\0"
    strs = b"\0w30_force\0w30_band0\0"
    elf[_SHSTR:_SHSTR + len(shstr)] = shstr
    elf[_STR:_STR + len(strs)] = strs
    pack_into("<16sHHIIIIIHHHHHH", elf, 0, b"\x7fELF\x01\x01\x01", 2, 243, 1,
              0x8400DACE, _PHOFF, _SHOFF, 1, 52, 32, 2, 40, 6, 3)
    for i, (name, sym, pc, count, off) in enumerate(_LAYOUT, 1):
        tokens = bytes((49 * i + 3 * j) % 256 for j in range(count))
        elf[off:off + count] = tokens
        rom[pc - _BASE:pc - _BASE + count] = tokens
        if different_at is not None and different_at[0] == i:
            # An unused decoy in the synthetic fixture, available for redirection.
            j = different_at[1]
            elf[_ALT:_ALT + count] = tokens[:j] + bytes([tokens[j] ^ 0x80]) + tokens[j + 1:]
        pack_into("<8I", elf, _PHOFF + (i - 1) * 32, 1, off, pc, pc, count, count, 5, 2)
        pack_into("<10I", elf, _SHOFF + i * 40, shstr.index(name + b"\0"),
                  1, 6, pc, off, count, 0, 0, 2, 0)
        pack_into("<IIIBBH", elf, _SYM + i * 16, strs.index(sym + b"\0"),
                  pc, count, 0x12, 0, i)
    for i, name, off, length in ((3, b".shstrtab", _SHSTR, len(shstr)),
                                 (4, b".strtab", _STR, len(strs))):
        pack_into("<10I", elf, _SHOFF + i * 40, shstr.index(name + b"\0"),
                  3, 0, 0, off, length, 0, 0, 1, 0)
    pack_into("<10I", elf, _SHOFF + 5 * 40, shstr.index(b".symtab\0"),
              2, 0, 0, _SYM, 3 * 16, 4, 1, 4, 16)
    return elf, rom


def _rom_digests(stream):
    digests = {}
    for name, _, pc, count, _ in _LAYOUT:
        stream.seek(pc - _BASE)
        data = stream.read(count)
        if len(data) != count:
            raise AssertionError("test ROM is missing bytes in an assigned extent")
        digests[name.decode("ascii")] = hashlib.sha256(data).hexdigest()
    return digests


class SyntheticTests(unittest.TestCase):
    def test_complete_native_ranges(self):
        elf, rom = _fixture()
        self.assertEqual(verify(bytes(elf), BytesIO(rom)), _rom_digests(BytesIO(rom)))

    def test_every_byte_matters(self):
        for index, (name, _, pc, count, _) in enumerate(_LAYOUT, 1):
            for delta in range(count):
                with self.subTest(section=name, offset=delta):
                    elf, rom = _fixture((index, delta))
                    # Change just the ELF section and segment metadata to select the decoy.
                    pack_into("<I", elf, _SHOFF + index * 40 + 16, _ALT)
                    pack_into("<I", elf, _PHOFF + (index - 1) * 32 + 4, _ALT)
                    with self.assertRaisesRegex(VerificationError,
                                                f"ROM byte mismatch at 0x{pc + delta:08x}$"):
                        verify(bytes(elf), BytesIO(rom))

    def test_rejects_wrong_elf_metadata(self):
        original, rom = _fixture()
        cases = (
            ("machine", 18, "<H", 62, "RISC-V ET_EXEC"),
            ("truncated table", 32, "<I", len(original), "ELF section table"),
            ("non-PROGBITS", _SHOFF + 40 + 4, "<I", 8, "allocated executable PROGBITS"),
            ("non-allocated", _SHOFF + 40 + 8, "<I", 4, "allocated executable PROGBITS"),
            ("wrong address", _SHOFF + 80 + 12, "<I", 0x8400DCC2, "wrong native address"),
            ("partial extent", _SHOFF + 40 + 20, "<I", 82, "wrong native address or extent"),
            ("outside file", _SHOFF + 40 + 16, "<I", len(original), "ELF section data"),
            ("duplicate section", _SHOFF + 80, "<I", 1, "expected exactly one section"),
            ("short function symbol", _SYM + 16 + 8, "<I", 98, "wrong function symbol"),
            ("wrong symbol section", _SYM + 32 + 14, "<H", 1, "wrong function symbol"),
            ("PT_LOAD offset", _PHOFF + 4, "<I", 0x102, "inconsistent file-backed executable PT_LOAD"),
        )
        for label, offset, fmt, value, error in cases:
            with self.subTest(label=label):
                elf = bytearray(original)
                pack_into(fmt, elf, offset, value)
                with self.assertRaisesRegex(VerificationError, error):
                    verify(bytes(elf), BytesIO(rom))

    def test_rejects_short_flat_span(self):
        elf, rom = _fixture()
        with self.assertRaisesRegex(VerificationError, r"\.sc_band0: ROM ends before"):
            verify(bytes(elf), BytesIO(rom[:-1]))


class AssignedInputsTests(unittest.TestCase):
    def test_linked_reference_matches_local_parent(self):
        # No fallback to fixture bytes or stored digests for the actual-input check.
        result = check()
        with Path(os.environ["W30_PARENT_CODE"]).open("rb") as rom:
            self.assertEqual(result, _rom_digests(rom))


if __name__ == "__main__":
    unittest.main()
