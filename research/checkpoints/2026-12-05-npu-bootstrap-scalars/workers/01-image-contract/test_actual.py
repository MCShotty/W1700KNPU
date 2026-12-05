"""Host tests for actual.check; negative controls edit only copied metadata."""

from copy import deepcopy
import json
import unittest

import actual
import contract as c


class ActualImageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = actual.check()  # real inputs are mandatory, never skipped

    def test_real_image_and_reports(self):
        report = self.report
        self.assertTrue(report)
        self.assertEqual(json.loads(json.dumps(report)), report)
        self.assertEqual(report["different_bytes"]["w29_to_candidate"], 225)
        delta = report["different_bytes_by_section"]
        self.assertEqual((delta[".sc_band0"], delta[".sc_force"]), (4, 16))
        self.assertEqual(delta[".sc_routes"] + delta[".sc_text"], 205)
        self.assertEqual(report["static_structural_refusals"], 30)
        self.assertEqual(len(set(report["redigested_refusals"])), 30)
        for name, analyzed, full in (("w30_band0", 6, 26), ("w30_force", 10, 100)):
            with self.subTest(name=name):
                row = report["ghidra_extents"][name]
                self.assertEqual((row["analyzed_bytes"], row["elf_bytes"]), (analyzed, full))

    def test_five_calls_and_native_continuations(self):
        redirects = self.report["redirects"]
        symbols = self.report["linked_symbols"]
        self.assertEqual(set(redirects), {"band", "store", "first", "second", "third"})
        for role, _, site, resume in c.SITES:
            with self.subTest(role=role):
                row = redirects[role]
                leaf = {"band": "w30_band_line", "store": "w30_flag_store"}.get(role, "w30_flag_read")
                route = symbols[f"w30_{role}_route"]
                self.assertEqual((row["site_pc"], row["resume_pc"]), (site, resume))
                self.assertEqual((row["leaf"], row["leaf_pc"]), (leaf, symbols[leaf]["pc"]))
                self.assertEqual((row["call_link_register"], row["tail_link_register"]), (1, 0))
                self.assertEqual(row["call_return_pc"], row["call_pc"] + row["call_width"])
                self.assertLessEqual(route["pc"], row["call_pc"])
                self.assertLessEqual(row["call_return_pc"], row["tail_pc"])
                self.assertEqual(row["tail_pc"] + row["tail_width"], route["pc"] + route["bytes"])
        self.assertEqual(redirects["second"]["resume_pc"], redirects["third"]["site_pc"])

    def test_branch_targets_are_not_substitutable_metadata(self):
        # The CODE stays read-only. Use different claimed boundaries/targets
        # against the original bytes; use the actual linked call as a would-be
        # tail to check that same-destination target decoding is not enough.
        child = c._read_inputs()[3]
        for role, row in self.report["redirects"].items():
            with self.subTest(role=role):
                symbol = self.report["linked_symbols"][f"w30_{role}_route"]
                with self.assertRaisesRegex(c.ContractError, "route-to-C call"):
                    actual._route(child, symbol, row["leaf_pc"] + 2, row["resume_pc"], role)
                with self.assertRaisesRegex(c.ContractError, "terminal no-link jump"):
                    actual._route(child, symbol, row["leaf_pc"], row["resume_pc"] + 2, role)
                start = symbol["pc"]
                prefix_bytes = row["call_return_pc"] - start
                prefix = list(c._instructions(start, c._code(child, start, prefix_bytes, role)))
                self.assertEqual(c._transfer(prefix, len(prefix) - 1), (1, row["leaf_pc"]))
                self.assertIsNone(c._native_tail(prefix))

    def test_redigested_receipts_do_not_override_structure(self):
        _, pair, linked, source = actual._reports()

        def rejects(docs, expected_error):
            p, l, s = docs
            digest = c._sha(json.dumps(p, sort_keys=True).encode("utf-8"))
            l["pair"] = s["pair"] = digest  # make digest linkage consistent again
            with self.assertRaisesRegex(c.ContractError, expected_error):
                actual._bind(self.report, digest, p, l, s)

        for role in self.report["redirects"]:
            with self.subTest(site=role):
                docs = deepcopy((pair, linked, source))
                docs[0]["build"]["replacement_sites"][role]["resume"] += 2
                rejects(docs, r"PAIR\.build\.replacement_sites")
        for function in self.report["linked_symbols"]:
            for pkey, lkey in (("pc", "pc"), ("bytes", "elf_bytes")):
                with self.subTest(symbol=function, field=pkey):
                    docs = deepcopy((pair, linked, source))
                    docs[0]["build"]["symbols"][function][pkey] += 2
                    docs[1]["symbols"][function][lkey] += 2
                    rejects(docs, r"PAIR\.build\.symbols")
        for function in ("w30_band0", "w30_force"):
            with self.subTest(ghidra=function):
                docs = deepcopy((pair, linked, source))
                row = docs[1]["symbols"][function]
                row["analyzed_bytes"] = row["elf_bytes"]
                rejects(docs, r"LINKED .* extents")

        docs = deepcopy((pair, linked, source))
        docs[0]["build"]["different_code_bytes"] += 1
        rejects(docs, r"PAIR\.build\.different_code_bytes")
        docs = deepcopy((pair, linked, source))
        refusals = docs[0]["build"]["redigested_refusals"]
        refusals[-1] = refusals[0]  # a missing case cannot be hidden by preserving the count
        rejects(docs, r"PAIR\.build\.redigested_refusals")


if __name__ == "__main__":
    unittest.main()
