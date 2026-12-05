"""In-memory byte fixtures only. No assembler, guest, device, or input files."""

from dataclasses import replace
from hashlib import sha256
from struct import pack, pack_into, unpack_from
import unittest

import w25_contract as w

BASE = 0x84004000  # synthetic CODE mapping, not a W25 pin
REPLAY = bytes.fromhex("83 d6 c1 7e")
BODY = pack("<IH", 0x00150513, 0x8082)  # addi a0,a0,1; c.jr ra (not W25 C)
SYMBOL = "fixture_bookkeep"


def _pin(data):
    return w.Pin(len(data), sha256(data).hexdigest())


def _jal(pc, dest, rd=0):
    d = (dest - pc) & 0x1FFFFF
    return pack("<I", 0x6F | rd << 7 | (d & 0x100000) << 11 | (d & 0xFF000)
                | (d & 0x800) << 9 | (d & 0x7FE) << 20)


def _branch(pc, dest, equal=False, compressed=False):
    d = dest - pc
    if compressed:
        return pack("<H", (0xC101 if equal else 0xE101)
                    | (d & 0x100) << 4 | (d & 0x18) << 7
                    | (d & 0xC0) >> 1 | (d & 0x6) << 2 | (d & 0x20) >> 3)
    return pack("<I", (0x50063 if equal else 0x51063) | (d & 0x1000) << 19
                | (d & 0x7E0) << 20 | (d & 0x1E) << 7 | (d & 0x800) >> 4)


def _call(pc, dest, form):
    d = dest - pc
    if form == "auipc/jalr":
        hi = (d + 0x800) >> 12
        lo = (d - (hi << 12)) & 0xFFF
        return pack("<II", (hi & 0xFFFFF) << 12 | 0x97, lo << 20 | 0x80E7)
    if form == "jal":
        return _jal(pc, dest, 1)
    return pack("<H", 0x2001 | (d & 0x800) << 1 | (d & 0x10) << 7 | (d & 0x300) << 1
                | (d & 0x400) >> 2 | (d & 0x40) << 1 | (d & 0x80) >> 1
                | (d & 0xE) << 2 | (d & 0x20) >> 3)


def _elf(parts, body_pc):
    """Make one RX PT_LOAD per overlay section and one defined function symbol."""
    phoff, phsize = 52, 32
    out = bytearray(phoff + phsize * len(parts))
    headers = [bytes(40)]
    names = bytearray(b"\0")

    def add(label, kind, flags, pc, data, align, link=0, info=0, entsize=0):
        nam = len(names)
        names.extend(label.encode("ascii") + b"\0")
        out.extend(bytes(-len(out) % align))
        off = len(out)
        out.extend(data)
        headers.append(pack("<10I", nam, kind, flags, pc, off, len(data), link, info, align, entsize))
        return off

    body_section = None
    for i, (label, pc, data) in enumerate(parts):
        off = add(label, 1, 6, pc, data, 2)
        pack_into("<8I", out, phoff + phsize * i, 1, off, pc, pc, len(data), len(data), 5, 2)
        if pc <= body_pc and body_pc + len(BODY) <= pc + len(data):
            body_section = i + 1
    str_index = len(headers) + 1
    add(".symtab", 2, 0, 0, bytes(16) + pack("<IIIBBH", 1, body_pc, len(BODY), 0x12, 0, body_section),
        4, link=str_index, info=1, entsize=16)
    add(".strtab", 3, 0, 0, b"\0" + SYMBOL.encode("ascii") + b"\0", 1)
    add(".shstrtab", 3, 0, 0, names, 1)
    out.extend(bytes(-len(out) % 4))
    shoff = len(out)
    out.extend(b"".join(headers))
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    pack_into("<16sHHIIIIIHHHHHH", out, 0, ident, 2, 243, 1, w.PATCH, phoff, shoff, 1,
              52, phsize, len(parts), 40, len(headers), len(headers) - 1)
    return bytes(out)


def _put(image, pc, data):
    pos = pc - BASE
    image[pos:pos + len(data)] = data


class Fixture:
    def __init__(self, form="auipc/jalr", fallback_first=False, replay=True, joined=False):
        self.joined = joined
        self.parent = bytearray(w.WINDOW_END - BASE + 16)
        _put(self.parent, w.PUBLIC, bytes.fromhex("41 11 22 c4 2a 84 17 d5 8f ba 13 05 85 02 06 c6"))
        _put(self.parent, w.ACQUIRE_PC, _jal(w.ACQUIRE_PC, w.ACQUIRE, 1))
        _put(self.parent, w.PATCH, REPLAY)
        _put(self.parent, w.REJOIN, bytes.fromhex("93 87 81 81"))
        _put(self.parent, w.EPILOGUE, bytes.fromhex("22 44 b2 40 17 d5 8f ba 13 05 c5 fb 41 01"))
        _put(self.parent, w.RELEASE_PC, _jal(w.RELEASE_PC, w.RELEASE))
        # Unexecuted placeholders. The images are not complete native routines.
        for pc in (w.ACQUIRE, w.RELEASE):
            _put(self.parent, pc, pack("<H", 0x8082))

        self.detour = _jal(w.PATCH, w.WINDOW)
        cond_size = 2 if form == "c.jal" else 4
        move = pack("<I", 0x00040513) if form == "jal" else pack("<H", 0x8522)
        call_size = {"auipc/jalr": 8, "jal": 4, "c.jal": 2}[form]
        replay_bytes = REPLAY if replay else b""
        nsize, fsize = len(move) + call_size + 4, len(replay_bytes) + 4
        after_branch = w.WINDOW + cond_size
        self.normal = after_branch + (fsize if fallback_first else 0)
        self.fallback = after_branch + (0 if fallback_first else nsize)
        self.call = self.normal + len(move)
        self.link = self.call + call_size
        self.rejoin = self.fallback + len(replay_bytes)
        self.body_pc = after_branch + nsize + fsize
        branch = _branch(w.WINDOW, self.normal if fallback_first else self.fallback,
                         equal=fallback_first, compressed=cond_size == 2)
        ordinary = move + _call(self.call, self.body_pc, form) + _jal(self.link, w.EPILOGUE)
        other = replay_bytes + _jal(self.rejoin, w.REJOIN)
        self.gate = bytearray(branch + (other + ordinary if fallback_first else ordinary + other))

    def gate_at(self, pc, data):
        off = pc - w.WINDOW
        self.gate[off:off + len(data)] = data

    def inputs(self):
        window_parts = [(".fixture_window", w.WINDOW, bytes(self.gate) + BODY)] if self.joined else [
            (".fixture_gate", w.WINDOW, bytes(self.gate)), (".fixture_body", self.body_pc, BODY)]
        parts = [(".fixture_detour", w.PATCH, self.detour)] + window_parts
        elf = _elf(parts, self.body_pc)
        child = self.parent[:]
        for _, pc, data in parts:
            _put(child, pc, data)
        parent, child = bytes(self.parent), bytes(child)
        spec = w.Spec(BASE, _pin(parent), _pin(child), _pin(elf), w.PATCH,
                      w.Extent(w.WINDOW, len(self.gate)), w.Extent(self.body_pc, len(BODY)), SYMBOL)
        return parent, child, elf, spec


class ContractTests(unittest.TestCase):
    def rejected(self, fixture, reason):
        with self.assertRaisesRegex(w.ContractError, reason):
            w.verify(*fixture.inputs())

    def test_linked_pair_and_original_edges(self):
        fixture = Fixture()
        proof = w.verify(*fixture.inputs())
        self.assertEqual(proof["acquire"], {"pc": w.ACQUIRE_PC, "target": w.ACQUIRE, "rd": 1, "link": w.PATCH})
        self.assertEqual(proof["detour"]["target"], w.WINDOW)
        normal = proof["a0_zero"]
        self.assertEqual((normal["entry"], normal["call_form"], normal["call_pc"], normal["rd"]),
                         (fixture.normal, "auipc/jalr", fixture.call, 1))
        self.assertEqual((normal["link"], normal["continuation_pc"], normal["epilogue"]),
                         (fixture.link, fixture.link, w.EPILOGUE))
        self.assertEqual(normal["target"], fixture.body_pc)
        self.assertEqual(normal["target"] % 4, 2)  # legitimate halfword-aligned function entry
        self.assertEqual(proof["other_static_only"],
                         {"entry": fixture.fallback, "replay_word": 0x7EC1D683, "jump_pc": fixture.rejoin,
                          "rd": 0, "rejoin": w.REJOIN})
        self.assertEqual(proof["release_tail"], {"pc": w.RELEASE_PC, "target": w.RELEASE, "rd": 0})

    def test_direct_calls_with_taken_zero_branch(self):
        for form in ("jal", "c.jal"):
            with self.subTest(form=form):
                fixture = Fixture(form, fallback_first=True, joined=form == "c.jal")
                proof = w.verify(*fixture.inputs())
                normal = proof["a0_zero"]
                self.assertEqual((normal["entry"], normal["call_form"], normal["link"]),
                                 (fixture.normal, form, fixture.link))
                self.assertEqual(proof["other_static_only"]["entry"], fixture.fallback)

    def test_detour_wrong_rd_even_when_repinned(self):
        fixture = Fixture()
        fixture.detour = _jal(w.PATCH, w.WINDOW, rd=1)
        self.rejected(fixture, "post-acquire detour: expected JAL rd=x0")

    def test_c_call_wrong_rd_in_pair_and_direct(self):
        fixture = Fixture()
        idx = fixture.call + 4 - w.WINDOW
        word, = unpack_from("<I", fixture.gate, idx)
        pack_into("<I", fixture.gate, idx, word & ~0xF80)  # JALR x0,imm(ra) has no return link
        self.rejected(fixture, "C call must use JALR ra")
        fixture = Fixture("jal")
        fixture.gate_at(fixture.call, _jal(fixture.call, fixture.body_pc, 0))
        self.rejected(fixture, "C call: expected JAL rd=x1")

    def test_selector_target_in_middle_of_replay_word(self):
        fixture = Fixture()
        fixture.gate_at(w.WINDOW, _branch(w.WINDOW, fixture.fallback + 2))
        self.rejected(fixture, "not a dispatch instruction boundary")

    def test_call_target_in_middle_of_first_body_word(self):
        fixture = Fixture()
        fixture.gate_at(fixture.call, _call(fixture.call, fixture.body_pc + 2, "auipc/jalr"))
        self.rejected(fixture, "does not target the declared function entry")

    def test_jalr_bit_zero_alias_rejected(self):
        fixture = Fixture()
        fixture.gate_at(fixture.call, _call(fixture.call, fixture.body_pc + 1, "auipc/jalr"))
        self.rejected(fixture, "odd or wrapping target")

    def test_missing_replay_word_with_corrected_extents_and_relocations(self):
        self.rejected(Fixture(replay=False), "missing the exact four-byte replay word")

    def test_fallback_must_rejoin_next_native_instruction(self):
        fixture = Fixture()
        fixture.gate_at(fixture.rejoin, _jal(fixture.rejoin, w.REJOIN + 2))
        self.rejected(fixture, "does not rejoin at the next native instruction")

    def test_expected_native_rd_even_if_both_images_agree(self):
        for pc, target, wrong, reason in ((w.ACQUIRE_PC, w.ACQUIRE, 0, "native acquire: expected JAL rd=x1"),
                                          (w.RELEASE_PC, w.RELEASE, 1, "native release tail: expected JAL rd=x0")):
            with self.subTest(pc=hex(pc)):
                fixture = Fixture()
                _put(fixture.parent, pc, _jal(pc, target, wrong))
                self.rejected(fixture, reason)

    def test_parent_window_must_be_entirely_zero(self):
        fixture = Fixture()
        fixture.parent[w.WINDOW_END - BASE - 2] = 1
        self.rejected(fixture, "window is not all zero")

    def test_pins_and_unapproved_code_changes(self):
        parent, child, elf, spec = Fixture().inputs()
        for pc in (w.EPILOGUE, w.WINDOW_END - 2):
            with self.subTest(pc=hex(pc)):
                bad = bytearray(child)
                bad[pc - BASE] ^= 1
                bad = bytes(bad)
                with self.assertRaisesRegex(w.ContractError, "SHA-256 pin mismatch"):
                    w.verify(parent, bad, elf, spec)
                with self.assertRaisesRegex(w.ContractError, "undeclared .*CODE change"):
                    w.verify(parent, bad, elf, replace(spec, child_pin=_pin(bad)))

    def test_pinned_code_must_match_elf_bytes(self):
        fixture = Fixture()
        parent, child, elf, spec = fixture.inputs()
        bad = bytearray(child)
        bad[fixture.body_pc - BASE] ^= 1
        bad = bytes(bad)
        with self.assertRaisesRegex(w.ContractError, "CODE differs from ELF section bytes"):
            w.verify(parent, bad, elf, replace(spec, child_pin=_pin(bad)))

    def test_elf_format_bounds_permissions_and_symbol_owner(self):
        parent, child, elf, spec = Fixture().inputs()
        shoff, = unpack_from("<I", elf, 32)
        symoff, = unpack_from("<I", elf, shoff + 4 * 40 + 16)  # split fixture: .symtab is #4
        edits = [(18, "<H", 62, "RV32 ET_EXEC"),
                 (32, "<I", len(elf), "section header table: out of file bounds"),
                 (shoff + 40 + 8, "<I", 7, "not named AX PROGBITS"),
                 (symoff + 16 + 14, "<H", 2, "not the declared defined STT_FUNC extent")]
        for offset, fmt, val, reason in edits:
            with self.subTest(reason=reason):
                bad = bytearray(elf)
                pack_into(fmt, bad, offset, val)
                bad = bytes(bad)
                with self.assertRaisesRegex(w.ContractError, reason):
                    w.verify(parent, child, bad, replace(spec, elf_pin=_pin(bad)))


if __name__ == "__main__":
    unittest.main()
