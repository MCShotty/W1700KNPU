"""Inline instruction fixtures only; these bytes are never executed."""
import hashlib
import unittest

from w26_routes import CodeImage, EvidenceError, iter_instructions, iter_transfers, join_routes

BASE = 0x84000000

# Hand-encoded from the listings; not extracted images and not complete routines.
# C.NOP filler covers uninteresting spans. Do not use the joiner's tables to
# generate the test jumps.
FRAGMENTS = (
    (0x8400016c, "ef40b050"),
    (0x84004e1c, "4111"),
    (0x84004e26, "06c6 ef10c068"),
    (0x84004e34, "ef100068"),
    (0x84004e62, "ef10a06b b240 17d58fba 130545d3 4101 6f10a06a"),
    (0x84004eb0, "1305a008 17d78fba 2328f7d0 06c6 97d78fba 23a507d0 22c4 252e"),
    (0x84004ede, "4945 97d78fba 239207cc 239c017c 112e"),
    (0x84004f28, "7545 d92c"),
    (0x84009960, "4111"),
    (0x8400996a, "06c6"),
    (0x8400998a, "2244 b240 9244 4101 6fb0afc8"),
)


def fixture(*edits):
    data = bytearray(b"\x01\x00" * (0x99b4 // 2))
    for pc, text in (*FRAGMENTS, *edits):
        value = bytes.fromhex(text)
        pos = pc - BASE
        assert 0 <= pos <= pos + len(value) <= len(data)
        data[pos:pos + len(value)] = value
    return bytes(data)


class JoinTests(unittest.TestCase):
    def test_five_incoming_sites(self):
        data = fixture()
        digest = hashlib.sha256(data).hexdigest()
        report = join_routes(CodeImage(data), expect_sha256=digest)
        self.assertEqual(report["code"], dict(base=BASE, size=len(data), sha256=digest,
                                              sha256_pin_checked=True))
        self.assertEqual(
            [(r["owner_entry"], r["pc"], r["target"], r["width"], r["mnemonic"],
              r["link_register"], r["link_value"], r["return_address"]) for r in report["routes"]],
            [(0x84000164, 0x8400016c, 0x84004e76, 4, "jal", 1, 0x84000170, 0x84000170),
             (0x84004e76, 0x84004ec8, 0x84005200, 2, "c.jal", 1, 0x84004eca, 0x84004eca),
             (0x84004e76, 0x84004eec, 0x84005200, 2, "c.jal", 1, 0x84004eee, 0x84004eee),
             (0x84004e76, 0x84004f2a, 0x84005200, 2, "c.jal", 1, 0x84004f2c, 0x84004f2c),
             (0x84009960, 0x84009992, 0x84004e1c, 4, "jal", None, None, None)],
        )
        self.assertEqual([r["argument_on_shown_path"] for r in report["routes"][1:4]],
                         [dict(register="a0", definition=0x84004eb0, value=0x8a),
                          dict(register="a0", definition=0x84004ede, value=0x12),
                          dict(register="a0", definition=0x84004f28, value=0x1d)])
        outer = report["routes"][-1]
        self.assertEqual(outer["kind"], "no-link tail")
        self.assertEqual((outer["tail_ra"]["spill_pc"], outer["tail_ra"]["reload_pc"],
                          outer["tail_ra"]["sp_slot"]), (0x8400996a, 0x8400998c, 12))
        scope = report["scope"]
        self.assertEqual(scope["standalone_public_entries"],
                         dict(builder=0x84004e76, reinitializer=0x84004e1c))
        self.assertFalse(scope["execution_performed"])
        self.assertFalse(scope["standalone_call_observed"])
        self.assertFalse(scope["all_callers_known"])
        self.assertEqual(scope["natural_reset_entry"], "not established")

    def test_reinitializer_linked_helpers_and_release_tail(self):
        helpers = join_routes(CodeImage(fixture()))["reinitializer_context"]
        self.assertEqual([(r["pc"], r["target"], r["return_address"]) for r in helpers],
                         [(0x84004e28, 0x840064b4, 0x84004e2c),
                          (0x84004e34, 0x840064b4, 0x84004e38),
                          (0x84004e62, 0x8400651c, 0x84004e66),
                          (0x84004e72, 0x8400651c, None)])
        last = helpers[-1]
        self.assertEqual(last["kind"], "no-link tail")
        self.assertIsNone(last["link_register"])
        self.assertIsNone(last["link_value"])
        self.assertEqual((last["tail_ra"]["spill_pc"], last["tail_ra"]["reload_pc"]),
                         (0x84004e26, 0x84004e66))

    def test_optional_scope_and_unknown_edges(self):
        # 0x2afd at +2 looks like a C.JAL to the getter but is the high half
        # of an ADDI. Keep adjacent AUIPC/JALR unknown; don't misread C.EBREAK,
        # C.ADD, or a reserved JALR funct3 as a jump.
        code = CodeImage(fixture((0x84005000, "1300fd2a f5aa ef02a01f 97020000 e780621f "
                                              "0293 8280 0290 0693 e7900200")))
        default = join_routes(code)
        self.assertEqual(default["other_direct_to_primary_targets"], [])
        self.assertEqual(default["unresolved_indirect"], [])
        extra = join_routes(code, extra_ranges=[(0x84005000, 0x8400501e)])
        self.assertEqual(extra["routes"], default["routes"])
        self.assertEqual(extra["code"], default["code"])
        self.assertIn(dict(start=0x84005000, end=0x8400501e, source="caller-declared"), extra["ranges"])
        self.assertEqual([(r["pc"], r["mnemonic"], r["target"], r["link_register"], r["link_value"])
                          for r in extra["other_direct_to_primary_targets"]],
                         [(0x84005004, "c.j", 0x84005200, None, None),
                          (0x84005006, "jal", 0x84005200, 5, 0x8400500a)])
        indirect = extra["unresolved_indirect"]
        self.assertEqual([(r["pc"], r["mnemonic"], r["rs1"], r["offset"], r["target"], r["link_value"])
                          for r in indirect],
                         [(0x8400500e, "jalr", 5, 0x1f6, None, 0x84005012),
                          (0x84005012, "c.jalr", 6, 0, None, 0x84005014),
                          (0x84005014, "c.jr", 1, 0, None, None)])
        self.assertEqual([r["return_form"] for r in indirect], [False, False, True])
        self.assertFalse(extra["scope"]["all_callers_known"])

    def test_wrong_link_target_or_boundary_fails(self):
        for pc, text, route in (
            (0x8400016c, "6f40b050", "wrapper_to_builder"),  # same target, rd=x0
            (0x8400016a, "1300", "wrapper_to_builder"),      # hides identical bytes mid-word
            (0x84004ec8, "25ae", "getter_8a"),               # C.J, not C.JAL
            (0x84004eec, "192e", "getter_12"),               # target off by two
            (0x84004f2a, "0293", "getter_1d"),               # unknown C.JALR is not a match
            (0x84009992, "efb0afc8", "outer_to_reinitializer"),  # wrongly links to 0x9996
            (0x84004e72, "ef10a06a", "release_b_tail"),
        ):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(EvidenceError, route):
                join_routes(CodeImage(fixture((pc, text))))

    def test_context_is_not_just_a_matching_jump(self):
        for pc, text, ctx in (
            (0x84004eb0, "13059008", "getter_8a_setup"),        # another identifier
            (0x84004eb4, "13050000", "getter_8a_setup"),        # clobber after LI
            (0x84004ee8, "13050000", "getter_12_setup"),        # clobber before call
            (0x84004f28, "0100", "getter_1d_setup"),
            (0x8400998c, "0100", "outer_tail_epilogue"),
            (0x84004e66, "0100", "reinit_tail_epilogue"),
        ):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(EvidenceError, ctx):
                join_routes(CodeImage(fixture((pc, text))))

    def test_reports_do_not_attest_bytes_outside_witnesses(self):
        orig = join_routes(CodeImage(fixture()))
        edited = CodeImage(fixture((0x84004ed2, "13000000")))
        result = join_routes(edited)
        self.assertEqual(result["routes"], orig["routes"])
        self.assertEqual(result["byte_witnesses"], orig["byte_witnesses"])
        self.assertNotEqual(result["code"]["sha256"], orig["code"]["sha256"])
        with self.assertRaisesRegex(EvidenceError, "SHA-256 mismatch"):
            join_routes(edited, expect_sha256=orig["code"]["sha256"])

    def test_range_and_image_errors(self):
        data = fixture()
        for raw, base in ((bytearray(data), BASE), (data, BASE + 1), (b"abcd", 0xfffffffe)):
            with self.subTest(base=hex(base)), self.assertRaises(EvidenceError):
                CodeImage(raw, base)
        with self.assertRaisesRegex(EvidenceError, "CODE range"):
            join_routes(CodeImage(data[:-2]))
        for span in ((0x84005001, 0x84005004), (0x84004eb0, 0x84004ec8), (0x84005000, 0x84005000)):
            with self.subTest(span=span), self.assertRaises(EvidenceError):
                join_routes(CodeImage(data), extra_ranges=[span])
        with self.assertRaisesRegex(EvidenceError, "range ends inside"):
            join_routes(CodeImage(fixture((0x84005000, "13000000"))),
                        extra_ranges=[(0x84005000, 0x84005002)])
        with self.assertRaisesRegex(EvidenceError, "unsupported >=48-bit"):
            join_routes(CodeImage(fixture((0x84005000, "1f00"))),
                        extra_ranges=[(0x84005000, 0x84005002)])


class DecoderTests(unittest.TestCase):
    def test_span_and_instruction_width(self):
        image = CodeImage(bytes.fromhex("0100 1300fd2a 8280"), 0x200)
        self.assertEqual(list(iter_instructions(image, 0x200, 0x208)),
                         [(0x200, 2, 1), (0x202, 4, 0x2afd0013), (0x206, 2, 0x8082)])
        self.assertEqual(image.span(0x202, 0x206).hex(), "1300fd2a")
        with self.assertRaises(EvidenceError):
            image.span(0x1fe, 0x202)

    def test_rv32_sign_extension_and_wrap(self):
        for text, pc, target, link in (
            ("0920", 0xfffffffe, 0, 0),  # C.JAL +2 crossing XLEN
            ("fd3f", 0, 0xfffffffe, 2),  # C.JAL -2
            ("eff0ffff", 0, 0xfffffffe, 4),  # JAL x1,-2
        ):
            raw = bytes.fromhex(text)
            with self.subTest(text=text):
                edge, = iter_transfers(CodeImage(raw, pc), pc, pc + len(raw))
                self.assertEqual((edge.target, edge.link_value), (target, link))
        edge, = iter_transfers(CodeImage(bytes.fromhex("e780c2ff"), 0), 0, 4)
        self.assertEqual((edge.mnemonic, edge.rs1, edge.offset, edge.target, edge.link_value),
                         ("jalr", 5, -4, None, 4))


if __name__ == "__main__":
    unittest.main()
