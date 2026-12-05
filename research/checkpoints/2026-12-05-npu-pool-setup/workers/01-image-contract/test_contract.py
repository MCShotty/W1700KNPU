"""Synthetic fixtures; no compiler, firmware, or device required."""

import struct
import unittest

from contract import ContractError, validate


BASE = 0x84000000
LAYOUT = ((0x84004CCC, 0x84004D0E, 6), (0x84004E76, 0x84004F4A, 6),
          (0x8405B000, 0x8405B030, 6), (0x8405B100, 0x8405B104, 6))
PATCH_PCS = (0x84004CCC, 0x84004E78, 0x84004ECA, 0x84004EE4, 0x84004EEE, 0x84004F34)
STEMS = ("stand", "boot", "small_ptr", "small_clear", "regular_ptr", "finish")
ENTRIES = tuple(range(0x8405B000, 0x8405B030, 8))
FILL_PCS = (0x84004ED2, 0x84004EF6, 0x84004F1E)
FILL_TARGETS = (0x84059000, 0x840590A0, 0x84059140)
GETTER_PCS = (0x84004EC8, 0x84004EEC, 0x84004F2A)
GETTER_TARGET = 0x84004B62  # Fabricated, negative displacement from all three sites.


def put(raw, pc, data):
    i = pc - BASE
    raw[i:i + len(data)] = data


def jal(pc, destination, rd=0):
    d = (destination - pc) % (1 << 21)
    w = (0x6F | rd << 7 | (d & 0xFF000) | (d & 0x800) << 9 |
         (d & 0x7FE) << 20 | (d & 0x100000) << 11)
    return struct.pack("<I", w)


def cjal(pc, destination):
    d = (destination - pc) % (1 << 12)
    bits = [(12, 11), (11, 4), (10, 9), (9, 8), (8, 10), (7, 6), (6, 7),
            (5, 3), (4, 2), (3, 1), (2, 5)]
    return struct.pack("<H", 0x2001 | sum(((d >> src) & 1) << dst for dst, src in bits))


def raw_pair():
    parent = bytearray(b"\xA5" * 0x5B820)
    for lo, hi, _ in LAYOUT[:2]:
        put(parent, lo, b"\x01\0" * ((hi - lo) // 2))  # c.nop
    for pc in PATCH_PCS:
        put(parent, pc, struct.pack("<I", 0x04050513))  # addi a0, a0, 64 (one RV32 word)
    put(parent, 0x84004D0C, b"\x82\x80")
    for pc, target in zip(FILL_PCS, FILL_TARGETS):
        put(parent, pc, jal(pc, target))
    for pc in GETTER_PCS:
        put(parent, pc, cjal(pc, GETTER_TARGET))
    put(parent, ENTRIES[0], b"\x13")  # One mapped island byte already equal.
    child = parent[:]
    for pc, dst in zip(PATCH_PCS, ENTRIES):
        put(child, pc, jal(pc, dst))
    put(child, ENTRIES[0], b"\x13\0\0\0" * 12)  # 32-bit nop route placeholders.
    put(child, 0x8405B100, b"\x01\0" * 2)
    return parent, child


def make_elf(raw, layout=LAYOUT, entries=ENTRIES):
    # Construct a linked ELF32 fixture with section data, a linked strtab and symtab.
    image = bytearray(52)
    headers = [(0,) * 10]

    def add(kind, data, va=0, flags=0, link=0, info=0, align=2, entsize=0):
        image.extend(bytes(-len(image) % 4))
        headers.append((0, kind, flags, va, len(image), len(data), link, info, align, entsize))
        image.extend(data)
        return len(headers) - 1

    owner = 0
    for lo, hi, flags in layout:
        i = add(1, raw[lo - BASE:hi - BASE], lo, flags)
        if lo == 0x8405B000:
            owner = i
    strings = bytearray(b"\0")
    symbols = bytearray(16)
    for stem, va in zip(STEMS, entries):
        symbols.extend(struct.pack("<IIIBBH", len(strings), va, 8, 0x12, 0, owner))
        strings.extend(f"w28_{stem}_route\0".encode("ascii"))
    idx = add(3, strings, align=1)
    add(2, symbols, link=idx, info=1, align=4, entsize=16)
    image.extend(bytes(-len(image) % 4))
    shoff = len(image)
    for header in headers:
        image.extend(struct.pack("<10I", *header))
    struct.pack_into("<16sHHIIIIIHHHHHH", image, 0, b"\x7fELF\x01\x01\x01" + bytes(9),
                     2, 243, 1, 0, 0, shoff, 1, 52, 0, 0, 40, len(headers), 0)
    return bytes(image)


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.parent, self.child = raw_pair()

    def check(self, child=None, elf=None):
        child = self.child if child is None else child
        return validate(make_elf(child) if elf is None else elf, bytes(self.parent), bytes(child))

    def test_report_distinguishes_file_payload_and_changed_bytes(self):
        elf = make_elf(self.child)
        report = self.check(elf=elf)
        self.assertEqual(report["elf_file_bytes"], len(elf))
        self.assertEqual(report["elf_payload_bytes"], 66 + 212 + 48 + 4)
        self.assertEqual(report["code_bytes"], len(self.parent))
        self.assertEqual(report["different_code_bytes"], sum(p != c for p, c in zip(self.parent, self.child)))
        self.assertEqual(report["different_island_bytes"], 51)
        self.assertEqual(tuple(s["target"] for s in report["sites"]), ENTRIES)
        self.assertEqual(report["getter_links"], [
            {"site": pc, "target": GETTER_TARGET, "return_pc": pc + 2} for pc in GETTER_PCS])

    def test_stationary_coverage_is_exact_not_a_contiguous_replacement(self):
        for replacement in ((0x84004CCC, 0x84004D0C, 6), (0x84004CCC, 0x84004F4A, 6)):
            with self.subTest(replacement=replacement), self.assertRaises(ContractError):
                self.check(elf=make_elf(self.child, (replacement,) + LAYOUT[1:]))
        # Adjacent sections can tile a stationary function without changing its footprint.
        split = ((0x84004CCC, 0x84004CD2, 6), (0x84004CD2, 0x84004D0E, 6))
        self.check(elf=make_elf(self.child, split + LAYOUT[1:]))

    def test_gap_island_slack_and_tail_must_match(self):
        for pc in (0x84000003, 0x84004D0E, 0x84004E75, 0x8405B080, 0x8405B800, 0x8405B81F):
            child = self.child[:]
            child[pc - BASE] ^= 1
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ContractError, "unexpected CODE byte"):
                self.check(child)

    def test_extra_allocations_even_if_their_bytes_match(self):
        extras = (((0x84004D12, 0x84004D14, 6), "outside allowed"),
                  ((0x8405B800, 0x8405B802, 6), "outside allowed"),
                  ((0x8405B200, 0x8405B202, 7), "AX PROGBITS"),
                  ((0x8405B020, 0x8405B022, 6), "overlapping executable"))
        for extra, reason in extras:
            with self.subTest(extra=extra), self.assertRaisesRegex(ContractError, reason):
                self.check(elf=make_elf(self.child, LAYOUT + (extra,)))

    def test_extra_stationary_jal_with_matching_elf_is_rejected(self):
        put(self.child, 0x84004CD0, jal(0x84004CD0, ENTRIES[0]))
        with self.assertRaisesRegex(ContractError, "unexpected CODE byte"):
            self.check()

    def test_each_required_site_must_link_to_x0(self):
        for pc, target in zip(PATCH_PCS, ENTRIES):
            child = self.child[:]
            put(child, pc, jal(pc, target, rd=1))
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ContractError, "JAL x0"):
                self.check(child)

    def test_jal_word_must_be_a_replacement_at_an_instruction_start(self):
        pc = PATCH_PCS[0]
        child = self.child[:]
        put(child, pc, self.parent[pc - BASE:pc - BASE + 4])
        with self.assertRaisesRegex(ContractError, "not replaced"):
            self.check(child)
        put(child, pc, b"\x13\0\0\0")
        with self.assertRaisesRegex(ContractError, "not a JAL"):
            self.check(child)
        for raw in (self.parent, self.child):
            put(raw, 0x84004E76, b"\x13\0")  # Now the boot JAL starts inside a 32-bit word.
        with self.assertRaisesRegex(ContractError, "instruction boundary"):
            self.check()

    def test_target_must_be_the_corresponding_named_instruction(self):
        pc = PATCH_PCS[0]
        put(self.child, pc, jal(pc, ENTRIES[1]))
        with self.assertRaisesRegex(ContractError, "w28_stand_route"):
            self.check()
        interior = ENTRIES[0] + 2
        put(self.child, pc, jal(pc, interior))
        elf = make_elf(self.child, entries=(interior,) + ENTRIES[1:])
        with self.assertRaisesRegex(ContractError, "island instruction boundary"):
            self.check(elf=elf)

    def test_fill_target_is_fixed_even_with_matching_parent_and_child(self):
        pc = FILL_PCS[1]
        for raw in (self.parent, self.child):
            put(raw, pc, jal(pc, FILL_TARGETS[1] + 2))
        with self.assertRaisesRegex(ContractError, "W26 fill"):
            self.check()

    def test_getter_must_stay_direct_and_link_to_ra(self):
        pc = GETTER_PCS[-1]
        child = self.child[:]
        put(child, pc, cjal(pc, GETTER_TARGET + 2))
        with self.assertRaisesRegex(ContractError, "getter link"):
            self.check(child)
        for raw in (self.parent, self.child):
            raw[pc - BASE + 1] |= 0x80  # C.J rather than C.JAL.
        with self.assertRaisesRegex(ContractError, r"RV32 C\.JAL"):
            self.check()

    def test_elf_bytes_must_match_and_header_ranges_must_be_valid(self):
        elf = make_elf(self.child)
        with self.assertRaisesRegex(ContractError, "section table out of bounds"):
            self.check(elf=elf[:-1])
        child = self.child[:]
        child[0x5B101] ^= 1
        with self.assertRaisesRegex(ContractError, "payload does not match"):
            self.check(child, elf)
        with self.assertRaisesRegex(ContractError, "raw CODE lengths"):
            self.check(self.child[:-1], elf)


if __name__ == "__main__":
    unittest.main()
