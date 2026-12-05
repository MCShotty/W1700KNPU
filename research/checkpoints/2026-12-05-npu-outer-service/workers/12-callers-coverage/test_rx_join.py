"""Positive joins and refusal tests using only local, generated-in-memory JSON."""
from hashlib import sha256
from io import StringIO
from contextlib import redirect_stdout
import json
import unittest

from rx_callers import CODE_SHA256, ValidationError
from rx_join import build_report, main
from rx_manifests import COLD_RUNTIME, FORWARD_PACKAGE_DATA, reviewed_fields


def fixture():
    # Minimal synthetic JSON representation of the reviewed fields, not a claim
    # that we have validated a separate copy of any of the full source files.
    return {source: reviewed_fields(source) for source in ("s2", "s3", "s4")}


def serialize(bundle):
    return {source: json.dumps(doc).encode("utf-8") for source, doc in bundle.items()}


class JoinTests(unittest.TestCase):
    def test_documented_calls_and_coverage_boundaries(self):
        r = build_report()
        callers = r["caller_coverage"]
        self.assertEqual(callers["hart_documented"], 2)
        self.assertEqual(callers["worker_pc"], 0x8400EC48)
        self.assertEqual(callers["s1_constant_setup"]["imm"], 5)
        self.assertEqual([(p["band"], p["rx_call"]["pc"], p["rx_call"]["target"], p["rx_call"]["link"])
                          for p in callers["paths"]],
                         [(0, 0x8400EDD8, 0x84009DA4, 0x8400EDDC),
                          (1, 0x8400ED8E, 0x84009DA4, 0x8400ED92)])
        self.assertEqual(callers["code_cohorts"]["w22"]["status"], "documented-s1")
        self.assertEqual(callers["code_cohorts"]["forward"]["status"], "not-attested")
        cold = r["cold_nonentry"]["cohorts"]
        self.assertEqual(set(cold), {"w22", "publisher", "forward"})
        for row in cold.values():
            self.assertEqual(row["closed_sample_count"], 5)
            self.assertEqual(row["observed_sites"]["worker"], 1)
            for site in ("rx_service", "original_writer", "original_publish", "source_writer", "source_publish"):
                self.assertEqual(row["observed_sites"][site], 0)
        outer = r["standalone_coverage"]
        self.assertEqual(outer["native_reference_code_sha256"], cold["w22"]["code_sha256"])
        self.assertEqual(outer["proposal_build"]["vma"], "0x85280000")
        self.assertEqual(outer["proposal_build"]["text_sha256"],
                         "1466d84dac4c7f9b9fd49d94064d5b255285fcaeb762eadf956a8f4668ac33db")
        self.assertEqual(outer["case_count"], 15)
        self.assertEqual(outer["cases"]["no-input-r1"]["returned"], 0)
        self.assertNotEqual(*outer["cases"]["budget-cap"]["stack_output"].values())
        self.assertFalse(outer["linked_into_candidate"])
        integrated = r["selected_integrated_coverage"]
        historic = integrated["historical_forward"]
        self.assertFalse(historic["production_selected"])
        self.assertEqual(historic["runtime_data_sha256"], cold["forward"]["runtime_data_sha256"])
        self.assertEqual(historic["build_parent_code_sha256"], cold["publisher"]["code_sha256"])
        self.assertNotEqual(historic["loader_comparison_code_sha256"], historic["build_parent_code_sha256"])
        self.assertEqual(historic["forward_edge_metadata"], {"site": 0x84009EB6, "link": 0x84009EBA,
                                                            "original": 0x8400F1EA, "target": 0x84057400})
        self.assertEqual(integrated["w24_service"], "not-evidenced")
        self.assertIsNone(integrated["w24_attested_identity"])
        design = r["w24_design_only"]
        self.assertEqual((design["public_rx_pc"], design["source_pc"], design["c_forward_pc"],
                          design["c_publisher_pc"], design["eligible_full_a0_values"]),
                         (0x84009DA4, 0x84058800, 0x84057400, 0x84057200, [0, 1]))

    def test_selection_is_exact_and_cannot_import_standalone_coverage(self):
        def select(code, runtime):
            integrated = build_report(selected=(code, runtime))["selected_integrated_coverage"]
            self.assertEqual(integrated["w24_service"], "not-evidenced")
            return integrated["offline_selection"]

        fwd = select(CODE_SHA256["forward"], COLD_RUNTIME["forward"])
        self.assertEqual(fwd["cold_cohort"], "forward")
        self.assertEqual(fwd["integrated_run_scope"], "bounded-cold-nonentry")
        self.assertEqual(fwd["rx_service_execution"], "not-observed-in-cold-window")
        self.assertFalse(fwd["standalone_native_code_matches"])
        w22 = select(CODE_SHA256["w22"], COLD_RUNTIME["w22"])
        self.assertTrue(w22["standalone_native_code_matches"])
        self.assertEqual(w22["rx_service_execution"], "not-observed-in-cold-window")
        for code, wrong_runtime in ((CODE_SHA256["forward"], COLD_RUNTIME["publisher"]),
                                    (CODE_SHA256["forward"], FORWARD_PACKAGE_DATA),
                                    ("0" * 64, COLD_RUNTIME["forward"])):
            with self.subTest(code=code, runtime=wrong_runtime):
                unmatched = select(code, wrong_runtime)
                self.assertIsNone(unmatched["cold_cohort"])
                self.assertEqual(unmatched["integrated_run_scope"], "no-matching-catalogued-run")
                self.assertEqual(unmatched["rx_service_execution"], "not-evidenced")
        with self.assertRaisesRegex(ValidationError, "selected must be"):
            build_report(selected=("forward", COLD_RUNTIME["forward"]))

    def test_projection_and_file_fingerprints_are_distinct(self):
        docs = serialize(fixture())
        original = build_report(documents=docs)
        repo_free = build_report()
        for source in docs:
            row = original["inputs"][source]
            self.assertEqual(row["mode"], "file-fields-validated")
            self.assertEqual(row["file_sha256"], sha256(docs[source]).hexdigest())
            self.assertEqual(row["projection_sha256"], repo_free["inputs"][source]["projection_sha256"])
            self.assertIsNone(repo_free["inputs"][source]["file_sha256"])
        changed = dict(docs, s3=docs["s3"] + b"\n")
        reformatted = build_report(documents=changed)["inputs"]["s3"]
        self.assertNotEqual(reformatted["file_sha256"], original["inputs"]["s3"]["file_sha256"])
        self.assertEqual(reformatted["projection_sha256"], original["inputs"]["s3"]["projection_sha256"])

    def test_swapped_manifest_or_cohort_is_refused(self):
        docs = serialize(fixture())
        docs["s2"], docs["s3"] = docs["s3"], docs["s2"]
        with self.assertRaisesRegex(ValidationError, "s2.schema"):
            build_report(documents=docs)
        bundle = fixture()
        rows = bundle["s2"]["cohorts"]
        rows["publisher"], rows["forward"] = rows["forward"], rows["publisher"]
        with self.assertRaisesRegex(ValidationError, r"s2.cohorts.publisher.pre.code.sha256"):
            build_report(documents=serialize(bundle))
        bundle = fixture()
        bundle["s2"]["cohorts"]["forward"]["pre"]["runtime_data"]["sha256"] = COLD_RUNTIME["publisher"]
        with self.assertRaisesRegex(ValidationError, r"s2.cohorts.forward.pre.runtime_data.sha256"):
            build_report(documents=serialize(bundle))

    def test_equal_shape_cases_cannot_swap_order_digest(self):
        bundle = fixture()
        cases = bundle["s3"]["cases"]
        a, b = cases["no-input-r0"], cases["no-input-r1"]
        a["ordered"], b["ordered"] = b["ordered"], a["ordered"]
        with self.assertRaisesRegex(ValidationError, r"s3.cases.no-input-r0.ordered"):
            build_report(documents=serialize(bundle))

    def test_reject_claim_promotion_and_crossed_loader_rows(self):
        mutations = (
            ("s3", ("linked_into_candidate",), True),
            ("s3", ("build", "vma"), "0x84058800"),
            ("s3", ("parent",), CODE_SHA256["forward"]),
            ("s4", ("production_selected",), True),
            ("s4", ("build", "parent_code"), CODE_SHA256["tx7"]),
            ("s4", ("loader", "rows", "candidate", "copied"), CODE_SHA256["publisher"]),
            ("s4", ("loader", "rows", "repeated", "runtime_data"), FORWARD_PACKAGE_DATA),
            ("s2", ("cohorts", "forward", "observed_sites", "rx_service"), 1),
            ("s2", ("cohorts", "forward", "observed_sites", "rx_service"), False),
        )
        for source, path, bad in mutations:
            with self.subTest(source=source, path=path, bad=bad):
                bundle = fixture()
                obj = bundle[source]
                for key in path[:-1]:
                    obj = obj[key]
                obj[path[-1]] = bad
                with self.assertRaisesRegex(ValidationError, r"\.".join((source, *path))):
                    build_report(documents=serialize(bundle))

    def test_duplicate_keys_and_incomplete_bundles_fail_closed(self):
        docs = serialize(fixture())
        docs["s2"] = b'{"schema": "earlier",' + docs["s2"][1:]
        with self.assertRaisesRegex(ValidationError, "duplicate JSON key 'schema'"):
            build_report(documents=docs)
        with self.assertRaisesRegex(ValidationError, "provide exactly"):
            build_report(documents={"s3": docs["s3"]})

    def test_cli_requires_no_project_files(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main([]), 0)
        self.assertEqual(json.loads(output.getvalue())["inputs"]["s2"]["mode"], "reviewed-fields")


if __name__ == "__main__":
    unittest.main()
