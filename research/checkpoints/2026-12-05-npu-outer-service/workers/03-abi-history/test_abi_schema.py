"""Strict wire schema, edge recognition, and read-only command-line behavior."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from abi_history import VerificationError, main, verify
from test_abi_history import CALLER, OUTER, _jal, check, fixture, renumber


class LinkTests(unittest.TestCase):
    def test_call_must_link_to_x1_and_decode_to_entry(self) -> None:
        layout, trace = fixture()
        trace["events"][0]["transfer"]["word"] &= ~0x80  # jal x0, same displacement
        with self.assertRaisesRegex(VerificationError, "not a link to x1"):
            check(layout, trace)
        layout, trace = fixture()
        trace["events"][3]["transfer"]["rs1_value"] += 2  # actual target differs from observed PC
        with self.assertRaisesRegex(VerificationError, "wrong call target"):
            check(layout, trace)
        layout, trace = fixture()
        trace["events"][3]["transfer"]["rs1_value"] = None
        with self.assertRaisesRegex(VerificationError, "invalid pre-transfer rs1"):
            check(layout, trace)

    def test_fallthrough_uses_instruction_width_not_self_consistent_labels(self) -> None:
        layout, trace = fixture()
        rows = trace["events"]
        wrong = rows[3]["at"]["ra"] + 2  # pretend the compressed call was four bytes
        rows[3]["at"]["ra"] = rows[7]["at"]["ra"] = rows[7]["at"]["pc"] = wrong
        rows[7]["transfer"]["rs1_value"] = wrong
        with self.assertRaisesRegex(VerificationError, "entry ra is not the real fallthrough"):
            check(layout, trace)

    def test_compressed_direct_calls(self) -> None:
        for site, word in ((OUTER - 4, 0x2011), (OUTER + 0x100, 0x3701)):
            with self.subTest(site=site):  # c.jal +4 and c.jal -256, respectively
                layout, trace = fixture()
                layout["caller_sites"] = [[site, 2]]
                first, last = trace["events"][0], trace["events"][-1]
                first["transfer"] = {"pc": site, "size": 2, "word": word, "rs1_value": None}
                first["at"]["ra"] = last["at"]["ra"] = last["at"]["pc"] = site + 2
                last["transfer"]["rs1_value"] = site + 2
                self.assertEqual(check(layout, trace).outer_a0, 1)

    def test_return_must_really_use_ra(self) -> None:
        layout, trace = fixture()
        trace["events"][7]["transfer"]["word"] = 0x28067  # jalr x0,0(x5)
        with self.assertRaisesRegex(VerificationError, "return is not"):
            check(layout, trace)
        layout, trace = fixture()
        trace["events"][7]["transfer"]["rs1_value"] += 1  # correct only after masking; not real ra
        with self.assertRaisesRegex(VerificationError, "exact saved link"):
            check(layout, trace)

    def test_matching_return_labels_do_not_replace_saved_link(self) -> None:
        layout, trace = fixture()
        ret = trace["events"][2]
        wrong = ret["at"]["pc"] + 2
        ret["at"]["ra"] = ret["at"]["pc"] = ret["transfer"]["rs1_value"] = wrong
        with self.assertRaisesRegex(VerificationError, "exact saved link"):
            check(layout, trace)

    def test_ranges_cover_instruction_and_caller_continuation(self) -> None:
        layout, trace = fixture()
        trace["events"][7]["transfer"]["pc"] = layout["forward_end"] - 2  # a four-byte ret
        with self.assertRaisesRegex(VerificationError, "return PC outside callee text"):
            check(layout, trace)
        layout, trace = fixture()
        pop = trace["events"][1]
        pop["transfer"] = _jal(layout["source_end"] - 4, pop["at"]["pc"])
        pop["at"]["ra"] = layout["source_end"]
        with self.assertRaisesRegex(VerificationError, "continuation outside expected caller text"):
            check(layout, trace)
        layout, trace = fixture()
        layout["caller_sites"] = [[CALLER + 8, 4]]
        with self.assertRaisesRegex(VerificationError, "outer caller site not allowed"):
            check(layout, trace)

    def test_no_nested_helpers_or_missing_linked_source(self) -> None:
        layout, trace = fixture()
        rows = trace["events"]
        rows.insert(4, deepcopy(dict(rows[1], id=500)))
        renumber(trace)
        with self.assertRaisesRegex(VerificationError, "illegal measured call nesting"):
            check(layout, trace)
        layout, trace = fixture(route="linked")
        trace["events"] = [trace["events"][0], trace["events"][-1]]
        renumber(trace)
        with self.assertRaisesRegex(VerificationError, "missing linked source call"):
            check(layout, trace)


class SchemaTests(unittest.TestCase):
    def test_exact_integer_words_not_bool_string_float_or_out_of_range(self) -> None:
        for bad in (True, -1, 1 << 32, "0x03", None, 3.0, float("nan")):
            with self.subTest(bad=bad):
                layout, trace = fixture()
                trace["events"][0]["args"][1] = bad
                with self.assertRaisesRegex(VerificationError, "integer"):
                    check(layout, trace)

    def test_argument_arity_and_ordinary_ring_scope(self) -> None:
        layout, trace = fixture()
        trace["events"][3]["args"].pop()
        with self.assertRaisesRegex(VerificationError, "wrong forward argument count"):
            check(layout, trace)
        layout, trace = fixture()
        trace["events"][0]["args"][0] = 2
        with self.assertRaisesRegex(VerificationError, "outside the ordinary 0/1 profile"):
            check(layout, trace)

    def test_rejects_unknown_missing_and_duplicate_members(self) -> None:
        layout, trace = fixture()
        trace["events"][0]["transfer"]["verified"] = True
        with self.assertRaisesRegex(VerificationError, "wrong fields"):
            check(layout, trace)
        del trace["events"][0]["transfer"]["verified"]
        del trace["events"][0]["at"]["saved"]["tp"]
        with self.assertRaisesRegex(VerificationError, "wrong fields"):
            check(layout, trace)
        layout, trace = fixture()
        raw = json.dumps(trace).replace('"ra":', '"ra": 0, "ra":', 1)
        with self.assertRaisesRegex(VerificationError, "duplicate member 'ra'"):
            verify(json.dumps(layout), raw)

    def test_torn_json_and_duplicated_sequence(self) -> None:
        layout, trace = fixture()
        with self.assertRaisesRegex(VerificationError, "trace:"):
            verify(json.dumps(layout), json.dumps(trace)[:-1])
        trace["events"].insert(5, deepcopy(trace["events"][5]))
        with self.assertRaisesRegex(VerificationError, "non-contiguous event sequence"):
            check(layout, trace)

    def test_band_and_layout_have_strict_bounds(self) -> None:
        layout, trace = fixture()
        trace["events"][3]["band"]["size"] = 2
        with self.assertRaisesRegex(VerificationError, "band.size"):
            check(layout, trace)
        layout, trace = fixture()
        layout["publisher_end"] = layout["forward_end"]
        with self.assertRaisesRegex(VerificationError, "overlapping spans"):
            check(layout, trace)

    def test_evidence_digest_canonicalization_and_expected_digest_rejection(self) -> None:
        layout, trace = fixture()
        summary = check(layout, trace)
        pretty = verify(json.dumps(layout, indent=2), json.dumps(trace, sort_keys=True, indent=4))
        self.assertEqual(summary, pretty)
        self.assertRegex(summary.evidence_sha256, r"^[0-9a-f]{64}$")
        with self.assertRaisesRegex(VerificationError, "ABI digest mismatch"):
            check(layout, trace, expected="0" * 64)

    def test_file_cli_reports_only_validated_summaries(self) -> None:
        layout, trace = fixture()
        with TemporaryDirectory() as tmp:
            lpath, tpath = Path(tmp) / "layout.json", Path(tmp) / "trace.json"
            lpath.write_text(json.dumps(layout), encoding="utf-8")
            tpath.write_text(json.dumps(trace), encoding="utf-8")
            argv = ["--layout", str(lpath), str(tpath)]
            out = StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(argv), 0)
            self.assertEqual(json.loads(out.getvalue())["outer_a0"], 1)
            trace["events"].pop()
            tpath.write_text(json.dumps(trace), encoding="utf-8")
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(main(argv), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("unclosed", err.getvalue())


if __name__ == "__main__":
    unittest.main()
