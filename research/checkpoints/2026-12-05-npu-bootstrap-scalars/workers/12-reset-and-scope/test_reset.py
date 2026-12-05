"""Synthetic offline metadata only. Negative controls do not issue transactions."""

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import reset


_EFFECT_DIGESTS = ("descriptor_hash", "id_order", "fills", "fields", "l2_hash",
                   "nominal_events", "workers")
_READ_ROUTES = ["w29_read_byte", "w29_read_word", "w29_read_word", "w29_read_word",
                "w29_read_word", "w29_read_byte"]
_COUNTS = {"limit_reads": 2048, "descriptor_events": 8192, "ids": 2048}


def _sha(label):
    return hashlib.sha256(label.encode("ascii")).hexdigest()


def _cohort(name):
    return {
        **_COUNTS,
        **{key: _sha(key) for key in _EFFECT_DIGESTS},
        "pre": {"code": {"base": 0x1000, "bytes": 0x1000, "sha256": _sha(name)},
                "runtime_data": {"base": 0x3000, "bytes": 0x100, "sha256": _sha(name + " data")}},
        "samples": [{"admission": 0, "parked": [1] * 8} for _ in range(2)],
        "source": [],
        "terminal": {str(i): 0x1200 if i == 0 else 0x1240 for i in range(8)},
    }


def _boots():
    w28, w29, w30 = (_cohort(name) for name in ("W28", "W29", "W30"))
    w29["pre"]["code"]["sha256"] = "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713"
    w29["source"] = [[0, label] for label in _READ_ROUTES]
    w30_parent = deepcopy(w29)
    w30_parent["pre"]["runtime_data"]["sha256"] = _sha("different pre-run snapshot")
    flags = {"fixture_producer": True, "physical": False,
             "forced_ready": False, "denial_cases_run": False}
    return (
        {**flags, "schema": "w29-nominal-cold/v1",
         "scope": "nominal-fixture-full-reset/checked-W28-W29/no-denied-requests",
         "cohorts": {"parent": w28, "child": w29}},
        {**flags, "cohorts": {"parent": w30_parent, "child": w30}},
    )


def _host_completion():
    calls = []
    for i, api in enumerate((18, 32, 8, 23, 7, 12)):
        link, sp = 0x1040 + 4 * i, 0x3800
        calls.append({
            "api": api, "phase": "replied", "bus_reply": _sha(f"reply metadata {i}"),
            "events": ["bus-return", "regmap-status", "command-ret", "caller-resume"],
            "post_reply_flag_reads": [7], "post_reply_source_reads": [],
            "link": link, "sp": sp, "resume": link, "real_return": [0x1020, link, sp, 0],
        })
    return {
        "schema": "w29-host-completion/v1",
        "buffer_read_scope": "CPU instructions in the 12-byte shared source after bus return until command caller resumes",
        "includes_modeled_kernel_memcpy": False, "new_messages": False, "physical": False,
        "cohorts": {"child": calls, "parent": deepcopy(calls)},
    }


class ResetTests(unittest.TestCase):
    def test_nominal_parity(self):
        report = reset.compare(*_boots())
        self.assertEqual(report["counts"], _COUNTS)
        self.assertEqual(report["matched_digests"], {key: _sha(key) for key in _EFFECT_DIGESTS})
        self.assertEqual(report["park_samples"], [{"harts_parked": 8, "admission_closed": True}] * 2)
        self.assertEqual(report["compared_to_w29_child"], ["W29.parent", "W30.parent", "W30.child"])
        self.assertTrue(report["terminal_metadata_matches"])
        self.assertTrue(report["w30_parent_pre_code_matches_w29_child"])
        self.assertEqual(report["event_producer"], "fixture")
        self.assertIs(report["physical"], False)
        self.assertIs(report["forced_ready"], False)
        self.assertIs(report["denial_cases_run"], False)
        self.assertEqual(report["w29_child_ordinary_read_annotations"], _READ_ROUTES)
        self.assertIn("outer PCI/mt76 ingress", report["not_evidence_for"])
        self.assertIn("endpoint activation", report["not_evidence_for"])

    def test_agreement_on_wrong_counts_is_not_nominal(self):
        for field, bad in (("limit_reads", 2047), ("descriptor_events", 8191),
                           ("ids", 2049), ("limit_reads", 2048.0)):
            with self.subTest(field=field, bad=bad):
                w29, w30 = _boots()
                for boot in (w29, w30):
                    for row in boot["cohorts"].values():
                        row[field] = bad
                with self.assertRaisesRegex(reset.EvidenceError, field):
                    reset.compare(w29, w30)

    def test_each_digest_is_compared_even_when_counts_match(self):
        for field in _EFFECT_DIGESTS:
            with self.subTest(field=field):
                w29, w30 = _boots()
                w30["cohorts"]["child"][field] = _sha("regressed " + field)
                with self.assertRaisesRegex(reset.EvidenceError, field):
                    reset.compare(w29, w30)

    def test_non_digest_is_not_compared_as_an_opaque_label(self):
        w29, w30 = _boots()
        w30["cohorts"]["child"]["fills"] = "not a digest"
        with self.assertRaisesRegex(reset.EvidenceError, r"fills: expected a lowercase"):
            reset.compare(w29, w30)

    def test_both_park_observations_required(self):
        for second in (None, {"admission": 1, "parked": [1] * 8},
                       {"admission": False, "parked": [1] * 8},
                       {"admission": 0, "parked": [1] * 7},
                       {"admission": 0, "parked": [1] * 7 + [0]},
                       {"admission": 0, "parked": [True] * 8}):
            with self.subTest(second=second):
                w29, w30 = _boots()
                samples = w30["cohorts"]["child"]["samples"]
                if second is None:
                    samples.pop()
                else:
                    samples[1] = second
                with self.assertRaisesRegex(reset.EvidenceError, r"\.samples"):
                    reset.compare(w29, w30)

    def test_terminal_is_compared_by_hart(self):
        w29, w30 = _boots()
        terminal = w30["cohorts"]["child"]["terminal"]
        terminal["0"], terminal["1"] = terminal["1"], terminal["0"]
        with self.assertRaisesRegex(reset.EvidenceError, "terminal: does not match"):
            reset.compare(w29, w30)

    def test_fixture_flags_are_not_status_register_reads(self):
        for field, bad in (("fixture_producer", False), ("physical", True), ("physical", 0),
                           ("forced_ready", True), ("denial_cases_run", True)):
            with self.subTest(field=field, bad=bad):
                w29, w30 = _boots()
                w30[field] = bad
                with self.assertRaisesRegex(reset.EvidenceError, field):
                    reset.compare(w29, w30)

    def test_binds_w30_parent_to_w29_child_not_w28(self):
        w29, w30 = _boots()
        w30["cohorts"]["parent"]["pre"] = deepcopy(w29["cohorts"]["parent"]["pre"])
        with self.assertRaisesRegex(reset.EvidenceError, "does not identify the W29 child CODE"):
            reset.compare(w29, w30)

    def test_distinct_w30_candidate_is_required(self):
        w29, w30 = _boots()
        w30["cohorts"]["child"]["pre"] = deepcopy(w30["cohorts"]["parent"]["pre"])
        with self.assertRaisesRegex(reset.EvidenceError, "candidate must differ"):
            reset.compare(w29, w30)

    def test_w29_route_annotations_keep_order(self):
        w29, w30 = _boots()
        source = w29["cohorts"]["child"]["source"]
        source[0], source[1] = source[1], source[0]
        with self.assertRaisesRegex(reset.EvidenceError, "source: unexpected ordinary read"):
            reset.compare(w29, w30)

    def test_local_metadata_files_and_explicit_host_comparison(self):
        w29, w30 = _boots()
        with tempfile.TemporaryDirectory() as root:
            old, new = Path(root) / "w29", Path(root) / "w30"
            old.mkdir()
            new.mkdir()
            host_path = old / "HOST_COMPLETION.json"
            for path, value in ((old / "BOOT.json", w29), (new / "BOOT.json", w30),
                                (host_path, _host_completion())):
                path.write_text(json.dumps(value), encoding="utf-8")
            with patch.dict(os.environ, {"W29_HERE": str(old), "W30_HERE": str(new)}):
                self.assertEqual(reset.check(), reset.compare(w29, w30))
                report = reset.check(w29_host_completion=host_path)
            self.assertEqual(json.loads(json.dumps(report)), report)
            self.assertEqual(report["event_producer"], "fixture")
            self.assertEqual(report["separate_w29_host_completion"]["calls_per_cohort"],
                             {"parent": 6, "child": 6})

    def test_no_synthetic_fallback_for_missing_inputs(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(reset.EvidenceError, "W29_HERE"):
                reset.check()


class HostScopeTests(unittest.TestCase):
    def test_host_completion_is_neither_reset_producer_nor_outer_path_proof(self):
        host = _host_completion()
        report = reset.summarize_w29_host_completion(host)
        self.assertEqual(report["calls_per_cohort"], {"parent": 6, "child": 6})
        self.assertEqual(report["ordinary_post_reply_flag_read_annotation"], [7])
        self.assertEqual(report["event_order"], ["bus-return", "regmap-status", "command-ret", "caller-resume"])
        self.assertEqual(report["cpu_shared_source_reads_in_scope"], 0)
        self.assertIn("after bus return until command caller resumes", report["buffer_read_scope"])
        self.assertIs(report["includes_modeled_kernel_memcpy"], False)
        self.assertIs(report["physical"], False)
        self.assertIn("outer PCI/mt76 ingress", report["not_evidence_for"])
        self.assertIn("endpoint activation", report["not_evidence_for"])
        w29, _ = _boots()
        with self.assertRaisesRegex(reset.EvidenceError, "fixture_producer"):
            reset.compare(w29, host)

    def test_regmap_status_is_not_a_physical_delivery_receipt(self):
        host = _host_completion()
        host["physical"] = True
        with self.assertRaisesRegex(reset.EvidenceError, "physical: expected false"):
            reset.summarize_w29_host_completion(host)

    def test_status_alone_does_not_count_as_host_completion(self):
        for field, bad, reason in (("events", ["bus-return", "regmap-status"], "events"),
                                   ("resume", 0, "real_return"),
                                   ("post_reply_source_reads", [0], "post_reply_source_reads")):
            with self.subTest(field=field):
                host = _host_completion()
                host["cohorts"]["child"][0][field] = bad
                with self.assertRaisesRegex(reset.EvidenceError, reason):
                    reset.summarize_w29_host_completion(host)


if __name__ == "__main__":
    unittest.main()
