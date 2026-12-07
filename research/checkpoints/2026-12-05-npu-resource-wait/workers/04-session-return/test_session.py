"""Checker unit controls only; no produced or edited runtime traffic.

The small byte arrays and scalar operands below test validators, not positive
Linux evidence. If W30_HERE is already set for the host, the integration test
also reads the untouched historical receipts at the catalogue paths.
"""

import contextlib
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

import session as s


# Instruction words transcribed from s2 in capture order (including repeats).
W30_WORDS = (2483060383, 2533331233, 2533374503, 2487209746,
             3594453024, 2550136673, 2550136608, 2550136596,
             2550136596, 2550136596, 2550136596, 2550136588)


def static_elf(*, machine=183, kind=2, text_flags=6, sym_size=4, duplicate=False):
    """Tiny inert section/symbol-table fixture, never accepted as a pinned image."""
    base = 0x10000
    text = bytes.fromhex("1f2003d5c0035fd6")  # NOP; RET x30
    text_off = s._EH.size
    symbols = bytes(s._SY.size) + s._SY.pack(1, 0x12, 0, 1, base + 4, sym_size)
    if duplicate:
        symbols += symbols[s._SY.size:]
    symbols_off = text_off + len(text)
    strings = b"\0example\0"
    strings_off = symbols_off + len(symbols)
    shoff = strings_off + len(strings)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = s._EH.pack(ident, kind, machine, 1, 0, 0, shoff, 0, s._EH.size,
                        0, 0, s._SH.size, 4, 0)
    sections = (bytes(s._SH.size)
                + s._SH.pack(0, 1, text_flags, base, text_off, len(text), 0, 0, 4, 0)
                + s._SH.pack(0, 2, 0, 0, symbols_off, len(symbols), 3, 1, 8, s._SY.size)
                + s._SH.pack(0, 3, 0, 0, strings_off, len(strings), 0, 0, 1, 0))
    return header + text + symbols + strings + sections


class CompiledTests(unittest.TestCase):
    def test_static_call_chain_and_distinct_links(self):
        self.assertEqual(len(W30_WORDS), len(s.CALLS))
        for word, call in zip(W30_WORDS, s.CALLS):
            with self.subTest(pc=call.pc):
                s.check_call_word(call, word)
        self.assertEqual(s.PUBLIC.link, 285274604)
        self.assertEqual(s.INNER.link, 302005472)
        self.assertEqual(s.bl_target(302005468, 2550136673), 302004832)
        self.assertEqual(s.bl_target(302005488, 2483031320), 302018896)
        self.assertNotEqual(s.PUBLIC.link, s.INNER.link)

    def test_branch_without_link_wrong_register_wrong_target(self):
        for word in (0xd61f0020, 0xd63f0040):  # BR x1, BLR x2
            with self.subTest(word=word), self.assertRaises(s.InvalidEvidence):
                s.check_call_word(s.PUBLIC, word)
        with self.assertRaises(s.InvalidEvidence):
            s.check_call_word(s.INNER, 2550136674)
        public_at_end = replace(s.PUBLIC, pc=s.SPANS[s.MT76].pc + s.SPANS[s.MT76].size - 4)
        with self.assertRaisesRegex(s.InvalidEvidence, "outside caller"):
            s.check_call_word(public_at_end, 3594453024)

    def test_function_words_are_aligned_and_half_open(self):
        span = s.SPANS[s.SESSION]
        self.assertTrue(span.owns_word(span.pc))
        self.assertTrue(span.owns_word(span.pc + span.size - 4))
        for pc in (span.pc + 2, span.pc - 4, span.pc + span.size, 302005004):
            self.assertFalse(span.owns_word(pc))
        self.assertTrue(s.SPANS[s.MEMORY].owns_word(302005004))

    def test_extract_real_symbol_extent_not_entire_section(self):
        self.assertEqual(s.elf_functions(static_elf(), ["example"]),
                         {"example": (0x10004, bytes.fromhex("c0035fd6"))})
        for change in ({"machine": 62}, {"kind": 1}, {"text_flags": 2},
                       {"sym_size": 8}, {"duplicate": True}):
            with self.subTest(change=change), self.assertRaises(s.InvalidEvidence):
                s.elf_functions(static_elf(**change), ["example"])
        with self.assertRaises(s.InvalidEvidence):
            s.elf_functions(static_elf(), ["missing"])
        with self.assertRaises(s.InvalidEvidence):
            s.elf_functions(static_elf()[:-1], ["example"])

    def test_matching_filename_does_not_substitute_for_module_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(s.MissingEvidence):
                s.verify_compiled(directory, directory)
            (Path(directory) / "airoha_npu.ko").write_bytes(static_elf())
            with self.assertRaisesRegex(s.InvalidEvidence, "file pin mismatch"):
                s.verify_compiled(directory, directory)


class ReturnPredicateTests(unittest.TestCase):
    def setUp(self):
        # Inert code/operands solely for the instruction verifier in isolation.
        self.mark = s.Mark("unit", 1, 0, 10)
        self.pc = s.SPANS[s.SESSION].pc + 4  # NOT a claimed Linux RET address
        text = bytes(4) + s.RET_X30.to_bytes(4, "little")
        self.code = s._Compiled({s.SESSION: text})
        self.ret = s.Step(self.mark, self.pc, s.RET_X30, s.PUBLIC.link, s.PUBLIC.link, 0)

    def test_operand_checks_require_link_and_real_successor(self):
        self.assertEqual(s.runtime_ret(self.code, s.PUBLIC, self.ret), 0)
        for values in ({"x30": s.INNER.link}, {"next_pc": s.INNER.link},
                       {"word": 0xd61f03c0}, {"pc": 302005004},
                       {"pc": s.SPANS[s.PCI].pc}, {"w0": False}):
            with self.subTest(values=values), self.assertRaises(s.InvalidEvidence):
                s.runtime_ret(self.code, s.PUBLIC, replace(self.ret, **values))
        for name in ("word", "next_pc", "x30"):
            with self.subTest(name=name), self.assertRaises(s.MissingEvidence):
                s.runtime_ret(self.code, s.PUBLIC, replace(self.ret, **{name: None}))

    def test_wrong_static_opcode_even_when_runtime_word_matches(self):
        for word in (0xd61f03c0, 0xd65f0020):  # BR x30; RET x1
            with self.subTest(word=word), self.assertRaisesRegex(s.InvalidEvidence, "native RET"):
                static = s._Compiled({s.SESSION: bytes(4) + word.to_bytes(4, "little")})
                s.runtime_ret(static, s.PUBLIC, replace(self.ret, word=word))

    def test_result_is_measured_separately_from_the_transfer(self):
        self.assertIsNone(s.runtime_ret(self.code, s.PUBLIC, replace(self.ret, w0=None)))
        self.assertEqual(s.runtime_ret(self.code, s.PUBLIC, replace(self.ret, w0=0xffffffea)), -22)

    def test_blr_static_encoding_is_not_dynamic_dispatch(self):
        offset = s.PUBLIC.pc - s.SPANS[s.MT76].pc
        code = s._Compiled({s.MT76: bytes(offset) + W30_WORDS[4].to_bytes(4, "little")})
        edge = s.Step(self.mark, s.PUBLIC.pc, W30_WORDS[4], None)
        with self.assertRaisesRegex(s.MissingEvidence, "actual callee entry"):
            s.runtime_call(code, s.PUBLIC, edge)
        with self.assertRaisesRegex(s.InvalidEvidence, "wrong observed callee entry"):
            s.runtime_call(code, s.PUBLIC, replace(edge, next_pc=s.SPANS[s.MEMORY].pc))

    def test_mixed_invocation_generation_or_order_is_rejected(self):
        s.check_order([self.mark, replace(self.mark, order=11)])
        for later in (replace(self.mark, order=11, generation=2), replace(self.mark, order=11, invocation=1),
                      replace(self.mark, order=11, capture="another"), self.mark):
            with self.subTest(later=later), self.assertRaises(s.InvalidEvidence):
                s.check_order([self.mark, later])


class ClassificationTests(unittest.TestCase):
    def test_static_or_missing_inputs_never_report_success(self):
        for code in (None, s._Compiled({})):  # no live facts even with supplied static context
            with self.subTest(code=code):
                report = s.assess(code)
                self.assertEqual(report["assessment"], "missing")
                self.assertEqual(report["native_public_return"], "missing")
                self.assertEqual(report["nested_return"], "missing")
                self.assertIsNone(report["public_session_success"])
                self.assertIsNone(report["boundary_observations"]["physical"])

    def test_companion_and_scope_bits_are_not_a_public_return(self):
        boundary = s.Boundary(s.Mark("unit", 1, 1, 100), s.PUBLIC.link, companion_returned=True,
                              primary_returned=False, endpoint_entered=False, physical=False)
        summary = s.assess(s._Compiled({}), boundary=boundary)
        self.assertTrue(summary["boundary_observations"]["companion_returned"])
        self.assertFalse(summary["boundary_observations"]["primary_returned"])
        self.assertEqual(summary["native_public_return"], "missing")
        self.assertEqual(summary["assessment"], "missing")
        for key in ("primary_returned", "endpoint_entered", "physical"):
            with self.subTest(key=key):
                outside = s.assess(s._Compiled({}), boundary=replace(boundary, **{key: True}))
                self.assertEqual(outside["assessment"], "outside-bounded-scope")
                self.assertIsNone(outside["public_session_success"])

    def test_cli_outputs_a_missing_summary(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(s.main([]), 2)
        self.assertEqual(json.loads(output.getvalue())["assessment"], "missing")
        self.assertIsNone(json.loads(output.getvalue())["public_session_success"])

    def test_duplicate_fields_and_integer_boolean_confusion(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "metadata.json"
            path.write_text('{"physical":false,"physical":true}', encoding="utf-8")
            with self.assertRaises(s.InvalidEvidence):
                s.read_json(path)
        with self.assertRaises(s.InvalidEvidence):
            s.expect({"result": False}, "unit", result=0)

    @unittest.skipUnless(os.environ.get("W30_HERE"), "untouched W30 receipts not configured")
    def test_untouched_historical_receipts(self):
        here = Path(os.environ["W30_HERE"])
        s.check_host(s.read_json(here / "HOST.json"))
        result = s.check_w30(s.read_json(here / "PCI.json"), s.read_json(here / "OUTER_BOUNDARY.json"))
        self.assertEqual(set(result), {"parent", "child"})
        for row in result.values():
            self.assertTrue(row["nested_return_reported"])
            self.assertFalse(row["public_return_evidenced"])
            self.assertTrue(row["companion_returned"])
            self.assertFalse(row["primary_returned"])
            self.assertFalse(row["endpoint_entered"])
            self.assertFalse(row["physical"])


if __name__ == "__main__":
    unittest.main()
