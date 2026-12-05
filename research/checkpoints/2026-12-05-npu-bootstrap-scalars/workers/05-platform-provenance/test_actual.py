"""Required local W30 measurement check and a metadata-only handoff regression."""
import json
import unittest

from actual import EvidenceError, _check_lookup_handoff, check


class ActualPlatformTest(unittest.TestCase):
    def test_measured_pair(self):
        summary = check()
        self.assertIsInstance(summary, dict)
        self.assertTrue(json.dumps(summary, allow_nan=False))
        self.assertEqual(summary["pinned_relocated_elfs"], 4)
        self.assertEqual(summary["bound_symbols"], 8)
        self.assertIs(summary["physical"], False)
        self.assertEqual(set(summary["cohorts"]), {"parent", "child"})
        for side, report in summary["cohorts"].items():
            with self.subTest(side=side):
                self.assertEqual(report["native_calls"], 12)
                self.assertEqual(report["native_primary_device_writes"], 2)
                self.assertEqual(report["native_drvdata_reads"], 1)
                self.assertEqual(report["modeled_lookup_services"], [
                    "__of_parse_phandle_with_args", "of_find_device_by_node", "device_link_add",
                ])
                self.assertIs(report["native_lookup_return_and_resume"], True)
                self.assertEqual(report["normal_set_returns"], 6)
                self.assertIs(report["native_init_memory_return_and_resume"], True)
                self.assertIs(report["companion_returned"], True)
                self.assertIs(report["primary_returned"], False)
                self.assertIs(report["endpoint_entry_reported"], False)

    def test_lookup_handoff_metadata_rejects_substitution(self):
        # This checks the final native lookup claim's metadata relation only;
        # these are not a trace, code words, or real object identities.
        field = {"object": "published-provider"}
        returned = {"object": "published-provider", "link": 0x40}
        _check_lookup_handoff(field, returned, 0x40)
        for change, reason in (({"link": 0x60}, "call link"),
                               ({"object": "different-role"}, "drvdata read")):
            with self.subTest(changed=next(iter(change))):
                with self.assertRaisesRegex(EvidenceError, reason):
                    _check_lookup_handoff(field, {**returned, **change}, 0x40)


if __name__ == "__main__":
    unittest.main()
