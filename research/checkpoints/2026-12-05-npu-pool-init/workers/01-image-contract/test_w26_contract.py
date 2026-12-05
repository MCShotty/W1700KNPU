"""File-only fixtures assembled in memory; no firmware images are needed."""

from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
import struct
import tempfile
import unittest

import w26_contract as w26


BASE = 0x84004000  # test file offset zero; deliberately not inferred from ELF
WINDOW = 0x84059000
TOP = 0x84059800
ENTRY = 0x84004ED2


def at(word):
    return struct.pack("<I", word)


def jal(pc, target, rd):
    # Fixture encoder (the validator uses a decoder, not this encoder).
    imm = (target - pc) & 0x1FFFFF
    return at((imm & 0x100000) << 11 | (imm & 0x7FE) << 20 | (imm & 0x800) << 9
              | imm & 0xFF000 | rd << 7 | 0x6F)


def edit(data, off, new):
    return data[:off] + new + data[off + len(new):]


def flip(data, off, bit=1):
    return edit(data, off, bytes((data[off] ^ bit,)))


def digest(data):
    return sha256(data).hexdigest()


@dataclass(frozen=True)
class Section:
    name: str
    sym: str
    pc: int
    data: bytes
    flags: int = 6
    kind: int = 1


def sections_fixture():
    result = []
    for tag, site, adapter, join, body, args in (
        ("boot_aux", 0x84004ED2, 0x84059000, 0x84004EDE, 0x84059100, "13050500 93050700"),
        ("boot_regular", 0x84004EF6, 0x84059040, 0x84004F02, 0x84059100, "13050500 93050700"),
        ("boot_scratch", 0x84004F1E, 0x84059080, 0x84004F28, 0x84059400, "13850700 b7750000"),
        ("reinit_aux", 0x84004E42, 0x840590C0, 0x84004E4E, 0x84059100, "13050700 93850600"),
    ):
        stub = (bytes.fromhex("130101ff 23261100 " + args) + jal(adapter + 16, body, 1)
                + bytes.fromhex("8320c100 13010101") + jal(adapter + 28, join, 0))
        result.extend((Section(f".w26.hook.{tag}", f"w26_hook_{tag}", site, jal(site, adapter, 0)),
                       Section(f".w26.adapter.{tag}", f"w26_adapter_{tag}", adapter, stub)))
    # Opaque stand-ins for exactly the range/byte checks. These are not C loops
    # and the synthetic CODE buffers are not runnable fixtures.
    result.extend((Section(".w26.loop.index", "w26_loop_index", 0x84059100, b"\x01\x00\x82\x80"),
                   Section(".w26.loop.zero", "w26_loop_zero", 0x84059400, b"\x82\x80")))
    return tuple(result)


def elf_fixture(sections, *, segments=False, functions=()):
    eh, sh, ph = struct.Struct("<16sHHIIIIIHHHHHH"), struct.Struct("<10I"), struct.Struct("<8I")
    phnum = len(sections) if segments else 0
    data = bytearray(eh.size + phnum * ph.size + 28)

    def place(payload, align=1):
        data.extend(bytes(-len(data) % align))
        offset = len(data)
        data.extend(payload)
        return offset

    locations = [place(s.data, 2) for s in sections]
    names = bytearray(b"\0")

    def string(table, value):
        index = len(table)
        table.extend(value.encode("ascii") + b"\0")
        return index

    symbols, strtab = bytearray(16), bytearray(b"\0")
    headers = [bytes(sh.size)]
    for i, (s, offset) in enumerate(zip(sections, locations), 1):
        headers.append(sh.pack(string(names, s.name), s.kind, s.flags, s.pc, offset,
                               len(s.data), 0, 0, 2, 0))
        if s.sym:
            symbols.extend(struct.pack("<IIIBBH", string(strtab, s.sym), s.pc, len(s.data), 0x12, 0, i))
    for name, section, pc, size in functions:
        ndx, = (i for i, s in enumerate(sections, 1) if s.name == section)
        symbols.extend(struct.pack("<IIIBBH", string(strtab, name), pc, size, 0x12, 0, ndx))
    sym_i = len(headers)
    headers.append(sh.pack(string(names, ".symtab"), 2, 0, 0, place(symbols, 4), len(symbols), sym_i + 1, 1, 4, 16))
    headers.append(sh.pack(string(names, ".strtab"), 3, 0, 0, place(strtab), len(strtab), 0, 0, 1, 0))
    nm = string(names, ".shstrtab")
    headers.append(sh.pack(nm, 3, 0, 0, place(names), len(names), 0, 0, 1, 0))
    shoff = place(b"".join(headers), 4)
    data[:eh.size] = eh.pack(b"\x7fELF\x01\x01\x01" + bytes(9), 2, 243, 1, ENTRY,
                            eh.size if segments else 0, shoff, 1, eh.size, ph.size if segments else 0,
                            phnum, sh.size, len(headers), len(headers) - 1)
    if segments:
        order = sorted(zip(sections, locations), key=lambda pair: pair[0].pc)
        for i, (s, offset) in enumerate(order):
            ph.pack_into(data, eh.size + i * ph.size, 1, offset, s.pc, s.pc, len(s.data), len(s.data), 5, 2)
    return bytes(data)


def raw_fixture(sections):
    orig = bytearray(b"\xa5" * (TOP - BASE + 32))
    orig[WINDOW - BASE:TOP - BASE] = bytes(TOP - WINDOW)
    # Standalone byte vectors derived from the mixed-width listings in s2/s3.
    native = {
        0x84004E1C: """
            4111 17d58fba 1305a5d8 06c6 ef10c068
            17d58fba 130505d7 ef100068 9387017e 9843 9166 8147
            2310f700 8507 0907 e39cd7fe
            17d58fba 1305a5d5 97d78fba 239707d4 239c017c ef10a06b
            b240 17d58fba 130545d3 4101 6f10a06a
        """,
        0x84004E76: "f147",
        0x84004EAE: "4111 1305a008",
        0x84004EBC: "06c6",
        0x84004EC6: """
            22c4 252e 23a0a17e 8147 1167 2310f500 8507 0905 e39ce7fe
            4945 97d78fba 239207cc 239c017c 112e 23aea17c 8147 1d67
            2310f500 8507 0905 e39ce7fe
            17f48fba 1304a479 1c40 99e7 13054006 eff08faf
            1c40 fddb 3967 3e97 23900700 8907 e31df7fe
            7545 d92c b240 2244 97d78fba 23a8a7c8
            97d78fba 239e07c6 2396017e 0145 4101 67800000
        """,
    }
    for pc, text in native.items():
        fragment = bytes.fromhex(text)
        orig[pc - BASE:pc - BASE + len(fragment)] = fragment
    child = bytearray(orig)
    for sec in sections:
        child[sec.pc - BASE:sec.pc - BASE + len(sec.data)] = sec.data
    return bytes(orig), bytes(child)


class ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sections = sections_fixture()
        cls.elf = elf_fixture(cls.sections)
        cls.parent, cls.child = raw_fixture(cls.sections)
        cls.parent_pin = digest(cls.parent)

    def validate(self, elf=None, parent=None, child=None, **kwargs):
        options = dict(code_base=BASE, expected_parent_sha256=self.parent_pin)
        options.update(kwargs)
        return w26.validate(self.elf if elf is None else elf, self.parent if parent is None else parent,
                            self.child if child is None else child, **options)

    def elf_with(self, name, **changes):
        return elf_fixture(tuple(replace(s, **changes) if s.name == name else s for s in self.sections))

    def test_exact_delta_and_all_three_address_spaces(self):
        result = self.validate()
        self.assertEqual((result.elf_entry, result.elf_file_bytes, result.code_file_bytes),
                         (ENTRY, len(self.elf), len(self.child)))
        self.assertEqual((result.parent_code_sha256, result.child_code_sha256, result.elf_sha256),
                         (self.parent_pin, digest(self.child), digest(self.elf)))
        self.assertEqual(result.linked_section_bytes, 16 + 4 * 32 + 6)
        self.assertEqual(len(result.sections), 10)
        self.assertFalse(result.loop_bodies_pinned)
        differences = set()
        for sec in result.sections:
            n, file_at, raw_at = sec.section_bytes, sec.file_offset, sec.code_offset
            self.assertEqual(sec.vma, BASE + raw_at)
            self.assertNotEqual(file_at, raw_at)
            self.assertEqual(self.elf[file_at:file_at + n], self.child[raw_at:raw_at + n])
            self.assertEqual(sec.changed_bytes, sum(run.size for run in sec.changed_runs))
            for run in sec.changed_runs:
                self.assertEqual(run.vma, BASE + run.code_offset)
                differences.update(range(run.code_offset, run.code_offset + run.size))
        self.assertEqual(differences, {i for i, (a, b) in enumerate(zip(self.parent, self.child)) if a != b})
        self.assertEqual(result.changed_bytes, len(differences))
        self.assertLess(result.changed_bytes, result.linked_section_bytes)

    def test_program_headers_are_optional_but_cannot_extend_authority(self):
        elf = elf_fixture(self.sections, segments=True)
        self.assertEqual(len(self.validate(elf=elf).sections), 10)
        # p_memsz of first LOAD, now one halfword larger than the section.
        with self.assertRaisesRegex(w26.ContractError, "PT_LOAD"):
            w26.inspect_elf(edit(elf, 52 + 20, at(6)))

    def test_default_parent_pin_is_w25_not_self_digest(self):
        with self.assertRaisesRegex(w26.ContractError, "parent CODE digest mismatch"):
            w26.validate(self.elf, self.parent, self.child, code_base=BASE)

    def test_independent_body_pins(self):
        pins = {s.name: digest(s.data) for s in self.sections if s.name.startswith(".w26.loop.")}
        self.assertTrue(self.validate(loop_sha256=pins).loop_bodies_pinned)
        changed = tuple(replace(s, data=b"\x01\x00") if s.name == ".w26.loop.zero" else s for s in self.sections)
        _, child = raw_fixture(changed)
        self.assertFalse(self.validate(elf=elf_fixture(changed), child=child).loop_bodies_pinned)
        with self.assertRaisesRegex(w26.ContractError, "loop digest mismatch"):
            self.validate(elf=elf_fixture(changed), child=child, loop_sha256=pins)
        with self.assertRaisesRegex(w26.ContractError, "pin exactly"):
            self.validate(loop_sha256={".w26.loop.index": pins[".w26.loop.index"]})

    def test_jal_decoder_on_signed_limits_and_halfword_pc(self):
        pc = 0x84004002
        for displacement in (-0x100000, -2, 0, 2, 0xFFFFE):
            self.assertEqual(w26.decode_jal(pc, jal(pc, pc + displacement, 7)), (7, pc + displacement))
        for here, data in ((pc + 1, jal(pc, pc, 0)), (pc, b"\x01\xa0"),
                           (pc, at(0x00008067)), (0xFFFFFFFC, jal(0xFFFFFFFC, 0x100000000, 0))):
            with self.subTest(pc=here, data=data), self.assertRaises(w26.ContractError):
                w26.decode_jal(here, data)

    def test_bad_hook_rd_wrong_target_and_wrong_opcode(self):
        site, dest, name = ENTRY, WINDOW, ".w26.hook.boot_aux"
        for data, why in ((jal(site, dest, 1), "rd=x1"), (jal(site, dest, 5), "rd=x5"),
                          (jal(site, dest + 2, 0), "target="), (b"\x01\xa0\x01\x00", "opcode")):
            with self.subTest(data=data), self.assertRaisesRegex(w26.ContractError, why):
                w26.inspect_elf(self.elf_with(name, data=data))

    def test_changed_linked_address_or_section_width(self):
        name = ".w26.hook.reinit_aux"
        good = next(s for s in self.sections if s.name == name)
        for changes, why in (({"pc": good.pc + 2}, "wrong linked VMA"),
                             ({"data": good.data[:2]}, "width/extent"),
                             ({"data": good.data + b"\x01\x00"}, "width/extent")):
            with self.subTest(changes=changes), self.assertRaisesRegex(w26.ContractError, why):
                w26.inspect_elf(self.elf_with(name, **changes))
        with self.assertRaisesRegex(w26.ContractError, "width/extent"):
            w26.inspect_elf(self.elf_with(".w26.loop.index", data=bytes(0x302)))

    def test_c_call_has_link_and_join_does_not(self):
        adapter = next(s for s in self.sections if s.name == ".w26.adapter.boot_scratch")
        for offset, target, rd, why in ((16, 0x84059400, 0, "C call.*rd=x0"),
                                        (28, 0x84004F28, 1, "native join.*rd=x1"),
                                        (28, 0x84004F2A, 0, "native join.*target=")):
            with self.subTest(offset=offset, target=target, rd=rd), self.assertRaisesRegex(w26.ContractError, why):
                data = edit(adapter.data, offset, jal(adapter.pc + offset, target, rd))
                w26.inspect_elf(self.elf_with(adapter.name, data=data))
        with self.assertRaisesRegex(w26.ContractError, "loop arguments"):
            w26.inspect_elf(self.elf_with(adapter.name, data=edit(adapter.data, 12, at(0x000045B7))))

    def test_hidden_allocations_including_duplicate_empty_and_nobits(self):
        cases = (Section(".hidden", "", 0x84059700, b"\x01\x00"),
                 Section(".hidden", "", 0x84059700, b""),
                 Section(".hidden_bss", "", 0x84059700, bytes(2), flags=3, kind=8),
                 replace(self.sections[0], sym="", data=b""))
        for extra in cases:
            with self.subTest(extra=extra), self.assertRaisesRegex(w26.ContractError, "unexpected allocated|duplicate"):
                w26.inspect_elf(elf_fixture(self.sections + (extra,)))
        with self.assertRaisesRegex(w26.ContractError, "read-only"):
            w26.inspect_elf(self.elf_with(".w26.loop.zero", flags=7))

    def test_elf_headers_spans_and_symbols(self):
        replacements = ((4, b"\x02"), (5, b"\x02"), (16, b"\x01\x00"),
                        (18, b"\x3e\x00"), (24, at(0x84004E76)), (36, at(5)), (32, at(0xFFFFFFFC)))
        for offset, new in replacements:
            with self.subTest(offset=offset), self.assertRaises(w26.ContractError):
                w26.inspect_elf(edit(self.elf, offset, new))
        for invalid in (self.elf[:51], self.elf[:-1], bytes(w26.MAX_ELF_BYTES + 1)):
            with self.assertRaises(w26.ContractError):
                w26.inspect_elf(invalid)
        shoff, = struct.unpack_from("<I", self.elf, 32)
        other, = struct.unpack_from("<I", self.elf, shoff + 2 * 40 + 16)
        with self.assertRaisesRegex(w26.ContractError, "ELF file ranges.*overlaps"):
            w26.inspect_elf(edit(self.elf, shoff + 40 + 16, at(other)))
        symoff, = struct.unpack_from("<I", self.elf, shoff + (len(self.sections) + 1) * 40 + 16)
        with self.assertRaisesRegex(w26.ContractError, "covering its whole section"):
            w26.inspect_elf(edit(self.elf, symoff + 16 + 8, at(2)))

    def test_redigested_old_sh_corruption_and_path_separation(self):
        for pc, old in ((0x84004ED2, b"\x23\x20\xf5\x00"),  # SW, not SH
                        (0x84004EF6, b"\x23\x10\xf7\x00"),  # reinit register at boot site
                        (0x84004F1E, b"\x23\x90\xf7\x00"),  # must store zero
                        (0x84004E42, b"\x01\x00\x01\x00")):
            parent = edit(self.parent, pc - BASE, old)
            with self.subTest(pc=pc), self.assertRaisesRegex(w26.ContractError, "wrong old SH"):
                self.validate(parent=parent, expected_parent_sha256=digest(parent))

    def test_redigested_native_edges_or_join_still_wrong(self):
        for pc, bad, why in (
            (0x84004EC8, b"\x25\xae", "getter 0x8a"),  # same offset, C.J rather than C.JAL
            (0x84004F12, jal(0x84004F12, 0x8400420A, 0), "wait call"),
            (0x84004E28, jal(0x84004E28, 0x840064B4, 0), "acquire A"),
            (0x84004E34, jal(0x84004E34, 0x840064B6, 1), "acquire B"),
            (0x84004E62, jal(0x84004E62, 0x8400651C, 0), "release A"),
            (0x84004E72, jal(0x84004E72, 0x8400651C, 1), "release B tail"),
            (0x84004EDE, b"\x01\x00", "auxiliary join"),
            (0x84004E4A, at(0xFED79DE3), "reinit old loop tail"),
        ):
            parent, child = (edit(data, pc - BASE, bad) for data in (self.parent, self.child))
            with self.subTest(pc=pc), self.assertRaisesRegex(w26.ContractError, why):
                self.validate(parent=parent, child=child, expected_parent_sha256=digest(parent))

    def test_child_changes_outside_payloads_or_not_matching_payload(self):
        for pc in (0x84004E1C, 0x84004F02, 0x84004F28, 0x84004F48, 0x84004EEC,
                   0x84004E46, 0x84004B96, WINDOW - 1, WINDOW + 0x22, TOP, BASE):
            with self.subTest(pc=pc), self.assertRaisesRegex(w26.ContractError, "changed native|unauthorized CODE delta"):
                self.validate(child=flip(self.child, pc - BASE))
        with self.assertRaisesRegex(w26.ContractError, "child CODE differs"):
            self.validate(child=flip(self.child, 0x84059400 - BASE))

    def test_no_occupied_cavity_truncation_or_guessed_base(self):
        parent = flip(self.parent, WINDOW + 0x22 - BASE)
        with self.assertRaisesRegex(w26.ContractError, "not all zero"):
            self.validate(parent=parent, expected_parent_sha256=digest(parent))
        with self.assertRaisesRegex(w26.ContractError, "lengths differ"):
            self.validate(child=self.child[:-1])
        with self.assertRaisesRegex(w26.ContractError, "envelope"):
            self.validate(parent=self.parent[:TOP - BASE - 1], child=self.child[:TOP - BASE - 1])
        for bad in (BASE + 1, BASE + 2, 0xFFFFFFFE):
            with self.subTest(base=bad), self.assertRaises(w26.ContractError):
                self.validate(code_base=bad)

    def test_offline_regular_file_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = tuple(Path(tmp) / name for name in ("w26.elf", "parent.CODE", "child.CODE"))
            for path, contents in zip(paths, (self.elf, self.parent, self.child)):
                path.write_bytes(contents)
            self.assertEqual(w26.validate_files(*paths, code_base=BASE, expected_parent_sha256=self.parent_pin),
                             self.validate())
            with self.assertRaisesRegex(w26.ContractError, "not a bounded regular file"):
                w26.validate_files(Path(tmp), *paths[1:], code_base=BASE)


if __name__ == "__main__":
    unittest.main()
