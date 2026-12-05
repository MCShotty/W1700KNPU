"""Validate the mounted receipts; missing local inputs are test failures."""

import json
import unittest
from unittest.mock import patch

import actual


class ActualEvidenceTests(unittest.TestCase):
    def test_measured_receipts(self):
        result = actual.check()
        self.assertIsInstance(result, dict)
        self.assertTrue(result)
        self.assertEqual(json.loads(json.dumps(result, allow_nan=False)), result)
        self.assertIs(result["separate_runs"], True)

        reset = result["nominal_reset"]
        self.assertEqual(reset["event_producer"], "fixture")
        self.assertIs(reset["fixture_producer"], True)
        for flag in ("physical", "forced_ready", "denial_cases_run"):
            self.assertIs(reset[flag], False)
        self.assertEqual(reset["compared_to_w29_child"], ["W30.parent", "W30.child"])
        self.assertEqual(reset["counts"], {"ids": 2048, "descriptor_events": 8192, "limit_reads": 2048})
        self.assertEqual(set(reset["matched_digests"]), {
            "descriptor_hash", "id_order", "fields", "fills", "l2_hash", "nominal_events", "workers",
        })
        self.assertEqual(reset["park_samples"], [{"admission_closed": True, "harts_parked": 8}] * 2)
        self.assertIs(reset["terminal_metadata_matches"], True)
        self.assertIs(reset["w30_parent_pre_matches_w29_child"], True)
        self.assertEqual(reset["source_owner_hart"], 0)
        self.assertEqual(reset["inherited_reader_visits_per_cohort"], 6)
        self.assertEqual(reset["w30_source_visits"], {
            "parent": [], "child": ["w30_band_line", "w30_flag_store"] + ["w30_flag_read"] * 3,
        })

        prior = result["separate_w29_host_completion"]
        self.assertEqual(prior["calls_per_cohort"], 6)
        self.assertIs(prior["includes_modeled_kernel_memcpy"], False)
        pci = result["separate_w30_pci"]
        self.assertEqual(pci["outer_entry"], "mt7996_pci_probe")
        self.assertIs(pci["compiled_call_records_match"], True)
        self.assertIs(pci["native_lookup_return"], True)
        self.assertIs(pci["companion_returned"], True)
        for flag in ("primary_returned", "endpoint_entered", "physical"):
            self.assertIs(pci[flag], False)
        self.assertEqual(pci["inner_return"], {
            "from": "airoha_npu_wlan_init_memory", "resumed_in": "airoha_npu_wlan_init_session", "result": 0,
        })
        self.assertEqual(pci["sets_completed_per_cohort"], 6)
        self.assertEqual(pci["post_bus_regmap_status"], [7])
        self.assertEqual(pci["cpu_shared_source_reads_in_scope"], 0)

    def test_agreement_without_native_resume_cannot_support_claim(self):
        # Remove the same measured event in both in-memory PCI cohorts. The
        # intact reset and W29 completion receipts cannot supply that event.
        read_report = actual._report

        def without_inner_resume(path):
            doc, digest = read_report(path)
            if path.name == "PCI.json":
                for side in ("parent", "child"):
                    events = doc["cohorts"][side]["events"]
                    self.assertEqual(events.pop(), ["inner-resume", "airoha_npu_wlan_init_session"])
            return doc, digest

        with patch.object(actual, "_report", side_effect=without_inner_resume):
            with self.assertRaisesRegex(actual.EvidenceError, r"W30\.PCI\.cohorts\.parent\.events"):
                actual.check()


if __name__ == "__main__":
    unittest.main()
