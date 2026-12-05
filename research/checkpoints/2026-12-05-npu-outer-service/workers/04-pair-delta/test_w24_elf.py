"""Optional ELF adapter coverage, using only in-memory synthetic inputs."""

import importlib.util
import struct
import unittest
from dataclasses import replace

import w24_pair_delta as v
from test_w24_pair_delta import case, fixture_pins


def elf_image(sections, *, machine=243, elf_type=2):
    # Minimal ELF32 with a null section, a string table and the supplied rows.
    # This is a section-parsing fixture, not a loadable hardware image.
    blob = bytearray(52)
    names = bytearray(b"\0.shstrtab\0")
    rows = []
    kinds = {"SHT_PROGBITS": 1, "SHT_NOBITS": 8}
    for sec in sections:
        name, off = len(names), len(blob)
        names += sec.name.encode("ascii") + b"\0"
        blob += sec.data
        rows.append((name, kinds[sec.kind], sec.flags, sec.address, off, len(sec.data), 0, 0, 2, 0))
    names_off = len(blob)
    blob += names
    blob += bytes(-len(blob) % 4)
    shoff = len(blob)
    for row in [(0,) * 10, (1, 3, 0, 0, names_off, len(names), 0, 0, 1, 0), *rows]:
        blob += struct.pack("<10I", *row)
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    blob[:52] = struct.pack("<16sHHIIIIIHHHHHH", ident, elf_type, machine, 1,
                            v.TEXT_START, 0, shoff, 1, 52, 0, 0, 40, len(rows) + 2, 1)
    return bytes(blob)


@unittest.skipUnless(importlib.util.find_spec("elftools") is not None, "optional pyelftools adapter")
class ElfAdapterTests(unittest.TestCase):
    def setUp(self):
        self.args = case()
        self.sections = self.args.pop("sections")

    def test_sections_and_core_bind_elf_bytes(self):
        debug = v.Section(".debug_fixture", 0, 0, "SHT_PROGBITS", b"not allocated")
        image = elf_image((*self.sections, debug))
        self.assertEqual(v.read_allocated_sections(image), self.sections)
        with fixture_pins(self.args):
            report = v.validate_elf(**self.args, elf_bytes=image)
        self.assertEqual(report.public_jump.target, v.TEXT_START)

    def test_extra_allocated_section_is_not_filtered_out(self):
        extra = v.Section(".extra_rx", v.TEXT_START + 32, 6, "SHT_PROGBITS", b"\x01\x00")
        image = elf_image((*self.sections, extra))
        self.assertEqual(v.read_allocated_sections(image)[-1], extra)
        with fixture_pins(self.args), self.assertRaisesRegex(v.ValidationError, "exactly two"):
            v.validate_elf(**self.args, elf_bytes=image)

    def test_nobits_writable_compressed_or_empty_allocations_rejected(self):
        for changes in ({"kind": "SHT_NOBITS"}, {"flags": 7}, {"flags": 0x806}, {"data": b""}):
            with self.subTest(changes=changes):
                image = elf_image((self.sections[0], replace(self.sections[1], **changes)))
                with self.assertRaisesRegex(v.ValidationError, "nonempty file-backed RX PROGBITS"):
                    v.read_allocated_sections(image)

    def test_wrong_architecture_or_unlinked_elf_rejected(self):
        for opts in ({"machine": 3}, {"elf_type": 1}):
            with self.subTest(opts=opts), self.assertRaisesRegex(v.ValidationError, "linked ELF32"):
                v.read_allocated_sections(elf_image(self.sections, **opts))

    def test_short_file_offset_and_section_header_table_rejected(self):
        image = elf_image(self.sections)
        for malformed in (b"not ELF", image[:-1]):
            with self.assertRaises(v.ValidationError):
                v.read_allocated_sections(malformed)
        bad = bytearray(image)
        (shoff,) = struct.unpack_from("<I", bad, 32)
        struct.pack_into("<I", bad, shoff + 2 * 40 + 16, len(bad))
        with self.assertRaisesRegex(v.ValidationError, "invalid ELF section file extent"):
            v.read_allocated_sections(bytes(bad))

    def test_overlapping_allocated_file_extents_rejected(self):
        bad = bytearray(elf_image(self.sections))
        (shoff,) = struct.unpack_from("<I", bad, 32)
        (first_off,) = struct.unpack_from("<I", bad, shoff + 2 * 40 + 16)
        struct.pack_into("<I", bad, shoff + 3 * 40 + 16, first_off)
        with self.assertRaisesRegex(v.ValidationError, "overlapping ELF section file extents"):
            v.read_allocated_sections(bytes(bad))


if __name__ == "__main__":
    unittest.main()
