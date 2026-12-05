"""Required mounted-input check plus a regression using only synthetic metadata."""

from copy import deepcopy
import json
import unittest

from actual import EvidenceError, _resource_claim, check


class TestActual(unittest.TestCase):
    def test_mounted_checkpoints(self):
        report = check()  # Missing mounts or evidence are failures, not skips.
        json.dumps(report, allow_nan=False)
        sizes = {"txcheck": 34, "pkt": 80, "txpkt": 82, "ba": 80}
        self.assertIs(report["physical"], False)
        self.assertEqual(set(report["operations"]), set(sizes))
        for op, row in report["operations"].items():
            with self.subTest(operation=op):
                self.assertEqual(row["code_bytes"], sizes[op])
                self.assertEqual(set(row["code_sha256"]), {"shipping", "W29", "W30"})
                self.assertEqual(len(set(row["code_sha256"].values())), 1)
                self.assertIs(row["bytes_preserved"], True)
                self.assertEqual(row["publication_count_per_cohort"], 1)
                self.assertIs(row["cpu_local"], True)
                self.assertIs(row["inside_implementation"], True)
                self.assertIs(row["paired_input_and_store_digests_match"], True)
                self.assertIs(row["input_equals_stored"], op != "txcheck")
        self.assertEqual(report["w29_wait"], {"operation": "txcheck", "cohorts_corroborated": 2})
        self.assertEqual(report["host_timing"], {
            "commands_per_cohort": 6, "inner_return_and_resume": True,
            "post_bus_cpu_source_reads_until_command_return": 0,
            "companion_returned": True, "primary_returned": False, "endpoint_entered": False,
        })

    def test_native_resource_claim_metadata(self):
        expected = {"txcheck": False, "pkt": True, "txpkt": True, "ba": True}
        spans = {op: (8 * i, 8 * i + 8) for i, op in enumerate(expected)}
        parent = {}
        for i, (op, equal) in enumerate(expected.items(), 1):
            token = f"{i:064x}"
            parent[op] = [{"width": 4, "pc": spans[op][0] + 2, "in_implementation": True,
                           "prior": "0" * 64, "input": token, "stored": token if equal else "f" * 64}]
        resources = {"parent": parent, "child": deepcopy(parent)}
        self.assertEqual(_resource_claim(resources, spans)[0], expected)

        # The per-side equality pattern still holds, but the two pkt words no longer match.
        different_pair = deepcopy(resources)
        different_pair["child"]["pkt"][0].update(input="a" * 64, stored="a" * 64)
        with self.assertRaisesRegex(EvidenceError, "pkt: paired word digests disagree"):
            _resource_claim(different_pair, spans)

        # Matching digests cannot make a store at the end of a half-open range native.
        at_end = deepcopy(resources)
        at_end["child"]["ba"][0]["pc"] = spans["ba"][1]
        with self.assertRaisesRegex(EvidenceError, "ba: store not qualified"):
            _resource_claim(at_end, spans)


if __name__ == "__main__":
    unittest.main()
