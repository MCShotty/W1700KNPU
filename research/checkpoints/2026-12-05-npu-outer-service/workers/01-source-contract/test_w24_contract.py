"""Hand-encoded RV32IMAC and small in-memory ELF fixtures; no build step."""
import hashlib
from io import BytesIO
import os
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

import verify_rx_contract as compat
import w24_contract as w


PUBLIC, GATE_PC, SERVICE = 0x84009DA4, 0x84058800, 0x84058814
POP, PUT, DIAG = 0x84004C16, 0x84004B96, 0x8400BAD6
FORWARD, PUBLISH = 0x84057400, 0x84057200
ENTRY = bytes.fromhex("6f e0 d4 25")
GATE = bytes.fromhex("13 37 25 00  63 04 07 00  6f 00 c0 00  13 17 25 00  6f 10 8b d9")
C_NOP = b"\x01\x00"


def word(n):
    return struct.pack("<I", n)


def half(n):
    return struct.pack("<H", n)


def edit(buf, off, replacement):
    return buf[:off] + replacement + buf[off + len(replacement):]


def jal(pc, target, link=1):
    d = target - pc
    assert d % 2 == 0 and -(1 << 20) <= d < 1 << 20
    return word(((d & 0x100000) << 11) | ((d & 0x7FE) << 20) | ((d & 0x800) << 9) |
                (d & 0xFF000) | (link << 7) | 0x6F)


def branch(d, src=10, funct=0):
    assert d % 2 == 0 and -4096 <= d <= 4094
    return word(((d & 0x1000) << 19) | ((d & 0x7E0) << 20) | ((d & 0x1E) << 7) |
                ((d & 0x800) >> 4) | (src << 15) | (funct << 12) | 0x63)


def cj(d, link=False):
    assert d % 2 == 0 and -2048 <= d <= 2046
    return half(((1 if link else 5) << 13) | ((d & 0x800) << 1) | ((d & 0x10) << 7) |
                ((d & 0x300) << 1) | ((d & 0x400) >> 2) | ((d & 0x40) << 1) |
                ((d & 0x80) >> 1) | ((d & 0xE) << 2) | ((d & 0x20) >> 3) | 1)


def cbnez_a0(d):
    assert d % 2 == 0 and -256 <= d <= 254
    return half(0xE101 | ((d & 0x100) << 4) | ((d & 0x18) << 7) | ((d & 0xC0) >> 1) |
                ((d & 6) << 2) | ((d & 0x20) >> 3))


def hi_lo(d):
    high = (d + 0x800) & ~0xFFF
    return high & 0xFFFFF000, (d - high) & 0xFFF


def pc_call(pc, target):
    hi, lo = hi_lo(target - pc)
    return word(hi | 0x97) + word((lo << 20) | 0x80E7)  # auipc ra; jalr ra,lo(ra)


def compressed_indirect(pc, target, *, absolute=False):
    # Produce an odd address deliberately: JALR masks bit zero.
    hi, lo = hi_lo((target + 1) if absolute else (target + 1 - pc))
    return (word(hi | (0x2B7 if absolute else 0x297)) + word((lo << 20) | 0x28293)
            + half(0x9282))  # lui/auipc t0; addi t0,t0,lo; c.jalr t0


def body():
    # Empty path at +58. Otherwise pop; forward and put are each optional.
    # The two publisher sites at +40 and +54 are mutually exclusive here.
    return b"".join((
        branch(58),                            # +0
        pc_call(SERVICE + 4, POP),             # +4, +8
        branch(20),                            # +12 -> +32 or forward
        pc_call(SERVICE + 16, FORWARD),        # +16, +20
        cbnez_a0(8),                           # +24 -> +32 or put
        jal(SERVICE + 26, PUT), C_NOP,         # +26, +30
        branch(14, src=11, funct=1),            # +32 -> +46 or first publish
        pc_call(SERVICE + 36, PUBLISH),        # +36, +40
        cj(18),                                # +44 -> +62
        compressed_indirect(SERVICE + 46, PUBLISH),  # +46, +50, +54
        cj(6),                                 # +56 -> +62
        jal(SERVICE + 58, DIAG),                # +58
        half(0x8082),                          # +62 c.jr ra
    ))


class EntryContract(unittest.TestCase):
    def test_exact_w24_a4_scratch_and_restore(self):
        # These handwritten bytes also match the independent s7 section pins.
        w.check_entry(ENTRY, GATE)
        for name, code in ((".outer_entry", ENTRY), (".outer_dispatch", GATE)):
            self.assertEqual(hashlib.sha256(code).hexdigest(), w.SECTION_PINS[name][2])

    def test_public_is_one_32bit_no_link_redirect(self):
        for code in (ENTRY + C_NOP, C_NOP + C_NOP, jal(PUBLIC, GATE_PC), jal(PUBLIC, SERVICE, 0)):
            with self.subTest(code=code.hex()), self.assertRaisesRegex(w.ContractError, "0x84009da4"):
                w.check_entry(code, GATE)

    def test_reject_signed_masking_wrong_input_limit_or_scratch(self):
        for variant in (0x00252713,  # slti (would route negative a0 to C)
                        0x00157713,  # andi (not a full-width unsigned range test)
                        0x0025B713,  # reads budget (a1)
                        0x00353713,  # also takes selector 2
                        0x00253593,  # clobbers a1
                        0x00253093):  # clobbers ra
            with self.subTest(variant=hex(variant)), self.assertRaisesRegex(w.ContractError, "sltiu a4,a0,2"):
                w.check_entry(ENTRY, edit(GATE, 0, word(variant)))
        # Even a self-consistent rewrite to a different caller-saved register
        # isn't safe for the native fallback: that register was not displaced.
        t0_gate = word(0x00253293) + branch(8, src=5) + GATE[8:]
        with self.assertRaisesRegex(w.ContractError, "sltiu a4,a0,2"):
            w.check_entry(ENTRY, t0_gate)

    def test_reject_wrong_routes_replay_and_link(self):
        for off, replacement, message in (
            (4, branch(8, src=14, funct=1), "branch to native replay"),
            (4, branch(12, src=14), "branch to native replay"),
            (8, jal(GATE_PC + 8, SERVICE, 1), "JAL x0"),
            (8, jal(GATE_PC + 8, PUBLIC + 4, 0), "JAL x0"),
            (12, word(0x00271713), "replay slli"),  # slli a4,a4,2 is not a restore
            (12, word(0x00251513), "replay slli"),  # writes a0 instead of a4
            (16, jal(GATE_PC + 16, PUBLIC + 4, 1), "JAL x0"),
            (16, jal(GATE_PC + 16, PUBLIC + 8, 0), "JAL x0"),
            (16, jal(GATE_PC + 16, PUBLIC, 0), "JAL x0"),
        ):
            with self.subTest(offset=off, data=replacement.hex()), self.assertRaisesRegex(w.ContractError, message):
                w.check_entry(ENTRY, edit(GATE, off, replacement))


class BodyContract(unittest.TestCase):
    def test_branch_conditional_sites_and_link_pcs(self):
        calls, returns = w.check_body(body())
        self.assertEqual([(x.pc - SERVICE, x.target, x.form, x.link - SERVICE) for x in calls], [
            (8, POP, "jalr", 12), (20, FORWARD, "jalr", 24), (26, PUT, "jal", 30),
            (40, PUBLISH, "jalr", 44), (54, PUBLISH, "c.jalr", 56), (58, DIAG, "jal", 62),
        ])
        self.assertEqual(returns, (SERVICE + 62,))

    def test_lui_addi_cjalr_absolute_target(self):
        text = edit(body(), 46, compressed_indirect(SERVICE + 46, PUBLISH, absolute=True))
        calls, _ = w.check_body(text)
        self.assertEqual(calls[4].target, PUBLISH)

    def test_compressed_signed_offsets_and_mixed_boundaries(self):
        data = cj(-2048, link=True) + cbnez_a0(-256) + jal(SERVICE + 4, DIAG)
        a, b, c = w.decode(data, SERVICE)
        self.assertEqual((a.op, a.rd, a.relative_target, a.next_pc), ("jal", 1, SERVICE - 2048, SERVICE + 2))
        self.assertEqual((b.op, b.rs1, b.rs2, b.relative_target), ("bne", 10, 0, SERVICE + 2 - 256))
        self.assertEqual((c.size, c.relative_target), (4, DIAG))
        for bad in (b"\x01", b"\x6f\x00", b"\x1f\x00\x00\x00"):
            with self.subTest(bad=bad), self.assertRaises(w.ContractError):
                w.decode(bad, SERVICE)

    def test_legacy_forward_and_both_legacy_publish_variants(self):
        for off, replacement, target in (
            (16, pc_call(SERVICE + 16, 0x8400F1EA), "8400f1ea"),
            (36, pc_call(SERVICE + 36, 0x8400F1B4), "8400f1b4"),
            (46, compressed_indirect(SERVICE + 46, 0x8400F1B4), "8400f1b4"),
        ):
            with self.subTest(offset=off), self.assertRaisesRegex(w.ContractError, "legacy .*" + target):
                w.check_body(edit(body(), off, replacement))

    def test_wont_count_missing_or_unreachable_publisher(self):
        with self.assertRaisesRegex(w.ContractError, "wrong static call-site counts"):
            w.check_body(edit(body(), 54, C_NOP))
        # Jump over the c.jalr, leaving its bytes intact but not at a static site.
        with self.assertRaisesRegex(w.ContractError, "unreachable control transfer"):
            w.check_body(edit(body(), 50, cj(6) + C_NOP))

    def test_no_guessing_an_indirect_call_base(self):
        for off, replacement in (
            (0, branch(8)),        # one edge skips the AUIPC that defines ra
            (50, word(0x00012283)),  # lw t0,0(sp) clobbers the computed address
        ):
            with self.subTest(offset=off), self.assertRaisesRegex(w.ContractError, "unresolved indirect linked call"):
                w.check_body(edit(body(), off, replacement))

    def test_loop_back_edge_must_reestablish_indirect_base(self):
        # The call at +40 stays one static site even with a loop. If the
        # back edge skips the AUIPC at +36, ra is no longer a proven base.
        calls, _ = w.check_body(edit(body(), 44, cbnez_a0(-8)))
        self.assertEqual([site.pc for site in calls if site.target == PUBLISH],
                         [SERVICE + 40, SERVICE + 54])
        with self.assertRaisesRegex(w.ContractError, "0x8405883c: unresolved indirect linked call"):
            w.check_body(edit(body(), 44, cbnez_a0(-4)))

    def test_all_call_edges_link_ra_and_stay_separate_from_fallback(self):
        for off, replacement, message in (
            (0, branch(6), "not an instruction start"),
            (26, jal(SERVICE + 26, PUT, 5), "must link in ra"),
            (54, half(0x8282), "no-link indirect transfer"),
            (58, jal(SERVICE + 58, 0x84009DA8, 0), "outside the C body"),
            (58, jal(SERVICE + 58, PUBLISH + 2), "unapproved linked call target"),
        ):
            with self.subTest(offset=off), self.assertRaisesRegex(w.ContractError, message):
                w.check_body(edit(body(), off, replacement))


def elf_fixture(*, text=None, public_pc=PUBLIC, machine=243, override=None, extra_symbols=(), extra_sections=()):
    """ELF32 section container like s10, hand-serialized without toolchain artifacts."""
    text = body() if text is None else text
    strings = bytearray(b"\x00")

    def symbol(name, value, size, kind, index, binding=1):
        off = len(strings) if name else 0
        if name:
            strings.extend(name.encode() + b"\x00")
        return struct.pack("<IIIBBH", off, value, size, binding << 4 | kind, 0, index)

    symbols = {
        "w24_public_rx": (PUBLIC, len(ENTRY), 2, 1),
        "w24_dispatch": (GATE_PC, len(GATE), 2, 2),
        "w24_rx_service": (SERVICE, len(text), 2, 3),
        "native_pop_id": (POP, 0, 0, 0xFFF1),
        "native_put_id": (PUT, 0, 0, 0xFFF1),
        "native_empty_diag": (DIAG, 0, 0, 0xFFF1),
        "w23_band_forward": (FORWARD, 0, 0, 0xFFF1),
        "w23_band_publish": (PUBLISH, 0, 0, 0xFFF1),
        "w24_native_after_first": (PUBLIC + 4, 0, 0, 0xFFF1),
    }
    symbols.update(override or {})
    symtab = bytes(16) + b"".join(symbol(*x) for x in (
        *[(n, *values) for n, values in symbols.items()], *extra_symbols))
    layout = [  # name, type, flags, addr, data, alignment, link, info, entsize
        (".outer_entry", 1, 6, PUBLIC, ENTRY, 4, 0, 0, 0),
        (".outer_dispatch", 1, 6, GATE_PC, GATE, 4, 0, 0, 0),
        (".outer_text", 1, 6, SERVICE, text, 4, 0, 0, 0),
        (".symtab", 2, 0, 0, symtab, 4, 5, 1, 16),
        (".strtab", 3, 0, 0, bytes(strings), 1, 0, 0, 0),
        (".shstrtab", 3, 0, 0, b"", 1, 0, 0, 0),
        *extra_sections,
    ]
    names = bytearray(b"\x00")
    name_offsets = {}
    for name, *_ in layout:
        name_offsets[name] = len(names)
        names.extend(name.encode() + b"\x00")
    blob, headers = bytearray(52), [bytes(40)]
    for name, kind, flags, addr, data, align, link, info, entsize in layout:
        if name == ".shstrtab":
            data = names
        blob.extend(bytes(-len(blob) % align))
        offset = len(blob)
        blob.extend(data)
        headers.append(struct.pack("<10I", name_offsets[name], kind, flags, addr, offset,
                                   len(data), link, info, align, entsize))
    blob.extend(bytes(-len(blob) % 4))
    shoff = len(blob)
    blob.extend(b"".join(headers))
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    blob[:52] = struct.pack("<16sHHIIIIIHHHHHH", ident, 2, machine, 1, public_pc,
                           0, shoff, 1, 52, 0, 0, 40, len(headers), 6)
    return bytes(blob)


class ElfContract(unittest.TestCase):
    def test_read_actual_elf_format_from_bytes(self):
        report = w.verify(elf_fixture(), page_end=0x84058C00,
                          dispatch_symbol="w24_dispatch", service_symbol="w24_rx_service")
        self.assertEqual(report["normal_selectors"], [0, 1])
        self.assertEqual(report["native_resume"], 0x84009DA8)
        self.assertEqual(report["sections"][".outer_text"]["bytes"], 64)
        self.assertEqual([x["target"] for x in report["calls"]].count(PUBLISH), 2)

    def test_legacy_entry_point_uses_the_exact_w24_contract(self):
        stream = BytesIO(elf_fixture())
        stream.seek(4)
        report = compat.verify_stream(stream, page_end=0x84058C00,
                                      dispatch_symbol="w24_dispatch", service_symbol="w24_rx_service")
        self.assertEqual(report, w.verify(elf_fixture()))
        self.assertFalse(stream.closed)
        self.assertIs(compat.verify, w.verify)
        self.assertIs(compat.actual_inputs, w.actual_inputs)

    def test_bounds_type_and_single_public_extent(self):
        for elf, kwargs, message in (
            (elf_fixture(), {"page_end": SERVICE + 62}, "exceeds its allowed extent"),
            (elf_fixture(), {"page_end": 0x84058C02}, "must not widen"),
            (elf_fixture(machine=62), {}, "expected little-endian RV32"),
            (elf_fixture(public_pc=PUBLIC + 4), {}, "public ABI"),
            (elf_fixture(extra_sections=((".extra", 1, 6, PUBLIC + 4, C_NOP, 2, 0, 0, 0),)), {},
             "unexpected allocated section"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(w.ContractError, message):
                w.verify(elf, **kwargs)

    def test_symbol_bounds_and_absolute_definitions(self):
        for name, symbol, message in (
            ("w24_rx_service", (SERVICE, 66, 2, 3), "escapes its payload"),
            ("w24_rx_service", (SERVICE, 62, 2, 3), "spanning .outer_text"),
            ("w24_dispatch", (GATE_PC, 20, 0, 2), "spanning .outer_dispatch"),
            ("w23_band_publish", (0x8400F1B4, 0, 0, 0xFFF1), "wrong absolute definition"),
        ):
            with self.subTest(name=name), self.assertRaisesRegex(w.ContractError, message):
                w.verify(elf_fixture(override={name: symbol}))

    def test_names_and_symbols_never_substitute_for_call_target(self):
        # ELF declares all right absolute symbols, but code calls legacy.
        elf = elf_fixture(text=edit(body(), 16, pc_call(SERVICE + 16, 0x8400F1EA)))
        with self.assertRaisesRegex(w.ContractError, "legacy handoff target"):
            w.verify(elf)

    def test_no_undefined_symbol_even_if_unused_or_weak(self):
        for extra in (("unused", 0, 0, 0, 0), ("weak", 0, 0, 0, 0, 2), ("", 0, 0, 0, 0, 0)):
            with self.subTest(extra=extra), self.assertRaisesRegex(w.ContractError, "unresolved symbol"):
                w.verify(elf_fixture(extra_symbols=(extra,)))

    def test_no_relocations_left_for_a_loader(self):
        rela = (".rela.outer_text", 4, 0, 0, bytes(12), 4, 4, 3, 12)
        with self.assertRaisesRegex(w.ContractError, "unexpected relocation"):
            w.verify(elf_fixture(extra_sections=(rela,)))


def parent_fixture():
    base = 0x84001000  # Exercise the layout proof, not an assumed CODE base.
    raw = bytearray(0x84058C00 - base)
    raw[PUBLIC - base:PUBLIC - base + 8] = bytes.fromhex("13172500 9387413d")
    for pc in (0x8400ED8E, 0x8400EDD8):
        raw[pc - base:pc - base + 4] = jal(pc, PUBLIC)
    return base, bytes(raw)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ActualInputsUnit(unittest.TestCase):
    def test_missing_env_or_wrong_receipt_is_not_a_success(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(w.ContractError, "W24_ELF must"):
            w.actual_inputs()
        elf = elf_fixture()
        with patch.dict(os.environ, {"W24_ELF": "fixture.elf"}, clear=True), patch.object(Path, "read_bytes", return_value=elf):
            with self.assertRaisesRegex(w.ContractError, "ELF SHA-256 differs"):
                w.actual_inputs()
            with patch.object(w, "ELF_SHA256", digest(elf)), self.assertRaisesRegex(w.ContractError, r"\.outer_text differs"):
                w.actual_inputs()

    def test_parent_is_optional_and_virtual_overlay_uses_only_checked_parts(self):
        base, raw = parent_fixture()
        elf = elf_fixture()
        files = {"fixture.elf": elf, "fixture.CODE": raw}
        pieces = {".outer_entry": (PUBLIC, ENTRY), ".outer_dispatch": (GATE_PC, GATE), ".outer_text": (SERVICE, body())}
        pins = {name: (pc, len(data), digest(data)) for name, (pc, data) in pieces.items()}
        child = raw
        for pc, data in pieces.values():
            child = edit(child, pc - base, data)
        # Inject synthetic receipts solely to exercise wiring; the real public
        # actual_inputs() defaults are the independent s6/s7 pins.
        with (patch.dict(os.environ, {"W24_ELF": "fixture.elf"}, clear=True),
              patch.object(Path, "read_bytes", lambda p: files[p.name]),
              patch.multiple(w, ELF_SHA256=digest(elf), SECTION_PINS=pins, CANDIDATE_SHA256=digest(child))):
            self.assertIsNone(w.actual_inputs()["parent"])
            os.environ["W24_PARENT_CODE"] = "fixture.CODE"
            with self.assertRaisesRegex(w.ContractError, "parent CODE SHA-256 differs"):
                w.actual_inputs()
            with patch.object(w, "PARENT_SHA256", digest(raw)):
                parent = w.actual_inputs()["parent"]
            self.assertEqual(parent["guest_base"], base)
            self.assertEqual(parent["overlay_sha256"], digest(child))
            self.assertEqual(parent["caller_links"], {"0x8400ed8e": "0x8400ed92", "0x8400edd8": "0x8400eddc"})

    def test_even_rehashed_parent_requires_continuation_callers_and_entire_free_page(self):
        base, raw = parent_fixture()
        for pc, wrong in ((PUBLIC + 4, bytes(4)), (0x8400ED8E, jal(0x8400ED8E, PUBLIC, 0)),
                          (0x8400EDD8, jal(0x8400EDD8, PUBLIC, 0)), (0x84058BFF, b"\x01")):
            changed = edit(raw, pc - base, wrong)
            with (self.subTest(pc=hex(pc)), patch.object(w, "PARENT_SHA256", digest(changed)),
                  self.assertRaisesRegex(w.ContractError, "unique flat CODE layout")):
                w._check_parent(changed, {})


if __name__ == "__main__":
    unittest.main()
