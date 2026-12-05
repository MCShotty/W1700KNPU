"""Synthetic byte/section tests; the fixed W23 pins are mocked only in tests."""

import unittest
from dataclasses import replace
from hashlib import sha256
from unittest.mock import patch

import w24_pair_delta as v


CALLS = (
    (0x84009EB6, 0x84057400), (0x84009F58, 0x84057200),
    (0x84009F9E, 0x84057200), (0x84009E74, 0x84004C16),
)
OLD_WORD = bytes.fromhex("130101ff")  # Synthetic 32-bit ADDI.
GATE = bytes.fromhex("6fe0d425")  # JAL x0, 0x84058800, at 0x84009da4.
FORWARD_PC = v.TEXT_START
PUBLISH_PC = v.TEXT_START + 6  # Include a 16-bit parcel before this pair.
WINDOW_END = v.TEXT_START + 0x40  # Fixture bound, not a W24 allocation claim.
LOCK = b'{"synthetic":true}\n'


def word(n):
    return n.to_bytes(4, "little")


def jal(pc, target, rd=1):
    d = (target - pc) & 0x1FFFFF
    return word(((d & 0x100000) << 11) | ((d & 0x7FE) << 20) |
                ((d & 0x800) << 9) | (d & 0xFF000) | (rd << 7) | 0x6F)


def pair(pc, target, *, absolute=False, rd=0):
    d = target if absolute else target - pc
    high = (d + 0x800) >> 12
    low = (d - (high << 12)) & 0xFFF
    reg = 6
    hi_word = ((high & 0xFFFFF) << 12) | (reg << 7) | (0x37 if absolute else 0x17)
    lo_word = (low << 20) | (reg << 15) | (rd << 7) | 0x67
    return word(hi_word) + word(lo_word)


TEXT = jal(FORWARD_PC, v.C_FORWARD) + b"\x01\x00" + pair(PUBLISH_PC, v.C_PUBLISH)


def put(code, pc, data):
    off = pc - v.CODE_BASE
    code[off:off + len(data)] = data


def parent_fixture():
    code = bytearray(v.CODE_SIZE)
    put(code, v.PUBLIC_ENTRY, OLD_WORD + b"\x01\x00")
    for pc, target in CALLS:
        put(code, pc, jal(pc, target))
    for pc in (0x84057200, 0x84057400, 0x84057604, 0x8400F386, 0x84004C16):
        put(code, pc, b"\x01\x00")
    return bytes(code)


PARENT = parent_fixture()


def flip(data, off):
    return data[:off] + bytes((data[off] ^ 1,)) + data[off + 1:]


def bind_code(raw, code):
    return raw[:v.CODE_SHA_OFFSET] + sha256(code).digest() + raw[v.CODE_SHA_END:]


def case(*, parent=PARENT, gate=GATE, text=TEXT):
    sections = (
        v.Section(".synthetic_gate", v.PUBLIC_ENTRY, 6, "SHT_PROGBITS", gate),
        v.Section(".synthetic_text", v.TEXT_START, 6, "SHT_PROGBITS", text),
    )
    child = bytearray(parent)
    for s in sections:
        put(child, s.address, s.data)
    child = bytes(child)
    raw = bytes([0xA5]) * (v.CODE_SHA_END + 17)  # Prefix and suffix sentinels.
    return dict(
        parent_code=parent, parent_raw_data=bind_code(raw, parent),
        child_code=child, child_raw_data=bind_code(raw, child), source_lock=LOCK,
        sections=sections, review=v.Review(
            window_end=WINDOW_END, entry_name=sections[0].name, text_name=sections[1].name,
            text_size=len(text), text_sha256=sha256(text).hexdigest(),
            forward_pc=FORWARD_PC, publish_pc=PUBLISH_PC,
        ),
    )


def fixture_pins(reference):
    # No public parameter can override the real W23 pins. Local test stand-ins
    # allow positive and isolation tests without the actual project artifacts.
    return patch.multiple(v, _W23_CODE=sha256(reference["parent_code"]).hexdigest(),
                          _W23_DATA=sha256(reference["parent_raw_data"]).hexdigest(),
                          _SOURCE_LOCK=sha256(reference["source_lock"]).hexdigest())


class PairDeltaTests(unittest.TestCase):
    def setUp(self):
        self.input = case()

    def accepts(self, supplied):
        with fixture_pins(supplied):
            return v.validate_sections(**supplied)

    def rejects(self, message, changes=None, *, reference=None):
        if reference is None:
            reference = self.input
        with fixture_pins(reference), self.assertRaisesRegex(v.ValidationError, message):
            v.validate_sections(**(reference | (changes or {})))

    def test_success_reports_computed_byte_evidence(self):
        r = self.accepts(self.input)
        self.assertEqual(r.evidence, "artifact-byte-comparison")
        self.assertEqual(r.old_public_word, OLD_WORD)
        self.assertEqual(r.public_jump, v.Transfer(0x84009DA4, 4, 0, 0x84058800, None))
        self.assertEqual(r.allowed_code_ranges, ((0x84009DA4, 0x84009DA8), (v.TEXT_START, v.TEXT_START + len(TEXT))))
        self.assertEqual(r.equal_code_ranges, ((v.CODE_BASE, v.PUBLIC_ENTRY), (v.PUBLIC_ENTRY + 4, v.TEXT_START),
                                              (v.TEXT_START + len(TEXT), v.CODE_END)))
        self.assertEqual(r.parent_zero_window, (v.TEXT_START, WINDOW_END))
        self.assertEqual(r.raw_data_code_sha_range, (0x6440, 0x6460))
        self.assertEqual(r.retained_calls, tuple(v.Transfer(pc, 4, 1, t, pc + 4) for pc, t in CALLS))
        self.assertEqual(r.service_edges, (v.Transfer(FORWARD_PC, 4, 1, v.C_FORWARD, FORWARD_PC + 4),
                                           v.Transfer(PUBLISH_PC, 8, 0, v.C_PUBLISH, None)))
        self.assertEqual(r.child_code_sha256, sha256(self.input["child_code"]).hexdigest())
        self.assertEqual(r.source_lock_sha256, sha256(LOCK).hexdigest())
        self.assertEqual(r.child_raw_data_sha256, sha256(self.input["child_raw_data"]).hexdigest())

    def test_section_order_does_not_matter_and_end_is_exclusive(self):
        review = replace(self.input["review"], window_end=v.TEXT_START + len(TEXT))
        self.accepts(self.input | dict(review=review, sections=self.input["sections"][::-1]))

    def test_real_api_does_not_accept_synthetic_parent_or_producer_assertion(self):
        with self.assertRaisesRegex(v.ValidationError, "W23 full CODE pin mismatch"):
            v.validate_sections(**self.input)
        with self.assertRaises(TypeError):
            v.validate_sections(**self.input, producer_report={"checked_pair": True})
        self.rejects("independent Review", {"review": {"checked_pair": True}})

    def test_each_reference_pin_is_enforced(self):
        for name, replacement, error in (
            ("parent_code", flip(PARENT, 0), "CODE pin mismatch"),
            ("parent_raw_data", flip(self.input["parent_raw_data"], 0), "raw DATA pin mismatch"),
            ("source_lock", LOCK + b"\n", "source lock pin mismatch"),
        ):
            with self.subTest(name=name):
                self.rejects(error, {name: replacement})

    def test_redigested_unapproved_code_changes(self):
        pcs = (
            v.CODE_BASE, v.PUBLIC_ENTRY - 1, v.PUBLIC_ENTRY + 4,
            *(pc for pc, _ in CALLS), 0x84004C16, 0x8400EC7E, 0x8400F1EA, 0x8400F386,
            0x8405402E, 0x84055C32, v.C_PUBLISH, v.C_FORWARD, 0x84057604,
            v.TEXT_START + len(TEXT), WINDOW_END - 1, WINDOW_END, v.CODE_END - 1,
        )
        for pc in pcs:
            with self.subTest(pc=hex(pc)):
                code = flip(self.input["child_code"], pc - v.CODE_BASE)
                self.rejects(f"unexpected CODE delta at {pc:#x}", dict(
                    child_code=code, child_raw_data=bind_code(self.input["child_raw_data"], code),
                ))

    def test_gate_and_text_must_match_child_bytes(self):
        for pc in (v.PUBLIC_ENTRY, v.TEXT_START):
            with self.subTest(pc=hex(pc)):
                code = flip(self.input["child_code"], pc - v.CODE_BASE)
                self.rejects("child CODE differs from section", dict(
                    child_code=code, child_raw_data=bind_code(self.input["child_raw_data"], code),
                ))

    def test_relink_and_redigest_do_not_override_reviewed_text(self):
        other = case(text=TEXT[:-1] + bytes((TEXT[-1] ^ 1,)))
        self.rejects("independent reference", other | {"review": self.input["review"]})

    def test_gate_is_one_nonlinking_word_to_exact_target(self):
        for gate in (jal(v.PUBLIC_ENTRY, v.TEXT_START, 1), jal(v.PUBLIC_ENTRY, v.TEXT_START + 2, 0), OLD_WORD):
            with self.subTest(gate=gate.hex()):
                self.rejects("non-linking JAL", reference=case(gate=gate))
        for old in (b"\x01\x00\x01\x00", b"\x1f\x00\x00\x00"):
            p = bytearray(PARENT)
            put(p, v.PUBLIC_ENTRY, old)
            self.rejects("first instruction is not 32-bit", reference=case(parent=bytes(p)))
        p = bytearray(PARENT)
        put(p, v.PUBLIC_ENTRY, GATE)
        self.rejects("was not replaced", reference=case(parent=bytes(p)))

    def test_entire_reviewed_parent_window_must_be_zero(self):
        for pc in (v.TEXT_START, WINDOW_END - 1):
            with self.subTest(pc=hex(pc)):
                parent = flip(PARENT, pc - v.CODE_BASE)
                self.rejects("parent text window is not all zero", reference=case(parent=parent))
        # Nonzero just outside an independently bounded window is not an edit.
        self.accepts(case(parent=flip(PARENT, WINDOW_END - v.CODE_BASE)))

    def test_allocated_inventory_must_be_exact(self):
        gate, text = self.input["sections"]
        empty_extra = v.Section(".extra", WINDOW_END, 6, "SHT_PROGBITS", b"")
        for sections in (
            (gate,), (gate, text, empty_extra), (gate, gate),
            (gate, replace(text, name=".wrong")), (gate, replace(text, flags=7)),
            (gate, replace(text, kind="SHT_NOBITS")), (gate, replace(text, flags=0x806)),
            (gate, replace(text, address=-2)), (gate, replace(text, address=v.TEXT_START + 2)),
            (gate, replace(text, address=v.PUBLIC_ENTRY)), (gate, replace(text, data=b"")),
            (gate, replace(text, data=TEXT + b"\x01\x00")),
            (replace(gate, data=GATE[:2]), text), (replace(gate, address=v.PUBLIC_ENTRY + 2), text),
        ):
            with self.subTest(sections=sections):
                self.rejects("section|PROGBITS", {"sections": sections})

    def test_review_defines_a_bounded_window_and_exact_text(self):
        for changes in (
            {"window_end": v.CODE_END + 2}, {"window_end": v.TEXT_START},
            {"window_end": v.TEXT_START + len(TEXT) - 2}, {"text_size": 0},
            {"text_size": len(TEXT) + 1}, {"text_sha256": "not a digest"},
            {"forward_pc": v.TEXT_START - 2}, {"forward_pc": PUBLISH_PC},
        ):
            with self.subTest(changes=changes):
                self.rejects("review|service PCs", {"review": replace(self.input["review"], **changes)})

    def test_bad_w23_call_even_if_identical_in_both_images(self):
        pc, target = CALLS[0]
        for op in (jal(pc, target, 0), jal(pc, target + 2, 1), OLD_WORD):
            p = bytearray(PARENT)
            put(p, pc, op)
            self.rejects("incorrect retained W23 call", reference=case(parent=bytes(p)))

    def test_service_edges_come_from_instructions_not_the_review(self):
        for op in (jal(FORWARD_PC, v.C_FORWARD + 2), jal(FORWARD_PC, v.C_FORWARD, 5)):
            self.rejects("incorrect service transfer", reference=case(text=op + TEXT[4:]))
        # Flip JALR rs1[0], specifically (instruction bit 15), not its rd.
        mismatched_base = TEXT[:11] + bytes((TEXT[11] ^ 0x80,)) + TEXT[12:]
        self.rejects("missing matching JALR", reference=case(text=mismatched_base))
        self.rejects("no supported direct transfer", reference=case(text=TEXT[:-4]))
        r = replace(self.input["review"], forward_pc=FORWARD_PC + 2)
        self.rejects("not on a text instruction boundary", {"review": r})

    def test_absolute_service_edge_has_architectural_link(self):
        text = TEXT[:6] + pair(PUBLISH_PC, v.C_PUBLISH, absolute=True, rd=1)
        r = self.accepts(case(text=text))
        self.assertEqual(r.service_edges[1], v.Transfer(PUBLISH_PC, 8, 1, v.C_PUBLISH, PUBLISH_PC + 8))

    def test_raw_data_all_bytes_except_32_byte_field_are_kept(self):
        raw = self.input["child_raw_data"]
        for off in (0, v.CODE_SHA_OFFSET - 1, v.CODE_SHA_END, len(raw) - 1):
            with self.subTest(off=off):
                self.rejects(f"unexpected raw DATA delta at {off:#x}", {"child_raw_data": flip(raw, off)})
        self.rejects("child raw DATA CODE SHA-256 mismatch", {"child_raw_data": self.input["parent_raw_data"]})
        self.rejects("child raw DATA CODE SHA-256 mismatch", {"child_raw_data": flip(raw, v.CODE_SHA_OFFSET)})
        swapped = self.input | {"parent_raw_data": raw}
        self.rejects("parent raw DATA CODE SHA-256 mismatch", reference=swapped)

    def test_bad_lengths_and_nonbyte_blob_rejected_before_slicing(self):
        self.rejects("wrong CODE length", {"child_code": self.input["child_code"][:-1]})
        self.rejects("wrong CODE length", {"parent_code": PARENT[:-2], "child_code": PARENT[:-2]})
        self.rejects("wrong raw DATA length", {"child_raw_data": self.input["child_raw_data"] + b"x"})
        short = bytes(v.CODE_SHA_END - 1)
        self.rejects("wrong raw DATA length", {"parent_raw_data": short, "child_raw_data": short})
        self.rejects("must be immutable bytes", {"source_lock": bytearray(LOCK)})


if __name__ == "__main__":
    unittest.main()
