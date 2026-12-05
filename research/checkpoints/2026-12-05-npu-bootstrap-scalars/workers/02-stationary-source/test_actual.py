"""Exercise the mandatory local check; negative controls edit report copies only."""

import json
import unittest
from unittest.mock import patch

import actual


class ActualTests(unittest.TestCase):
    def test_local_evidence(self):
        result = actual.check()
        self.assertEqual(json.loads(json.dumps(result, allow_nan=False)), result)
        self.assertEqual(result["native_bytes"], 126)
        self.assertEqual(result["stationary_changed_bytes"], 20)
        self.assertEqual(result["code_changed_bytes"], 225)
        self.assertEqual(
            {name: (row["elf_bytes"], row["ghidra_analyzed_bytes"], row["changed_bytes"])
             for name, row in result["setters"].items()},
            {"band0": (26, 6, 4), "force": (100, 10, 16)},
        )
        island = result["island_sections"]
        self.assertEqual({name: row["elf_bytes"] for name, row in island.items()},
                         {".sc_routes": 216, ".sc_text": 28})
        self.assertEqual(sum(row["changed_bytes"] for row in island.values()), 205)
        self.assertNotEqual(result["elf_sha256"]["stock"], result["elf_sha256"]["reference"])

    def _reject_report_edit(self, filename, edit, message):
        real_read = actual._read

        def read_with_edit(path, label):
            data = real_read(path, label)
            if label == filename:
                copy = json.loads(data)
                edit(copy)
                return json.dumps(copy).encode("utf-8")
            return data

        with patch.object(actual, "_read", side_effect=read_with_edit):
            with self.assertRaisesRegex(actual.VerificationError, message):
                actual.check()

    def test_each_original_form_elf_has_its_own_pin(self):
        for field, other, env in (
            ("reference_elf", "independent_elf", "W30_STOCK_ELF"),
            ("independent_elf", "reference_elf", "W30_REFERENCE_ELF"),
        ):
            with self.subTest(env=env):
                def replace_pin(report):
                    report[field] = report[other]

                self._reject_report_edit("SOURCE.json", replace_pin, f"{env} SHA-256 mismatch")

    def test_ghidra_extent_is_not_the_elf_extent(self):
        def conflate_extents(report):
            row = report["symbols"]["w30_force"]
            row["analyzed_bytes"] = row["elf_bytes"]

        self._reject_report_edit("LINKED.json", conflate_extents, "wrong w30_force ELF or Ghidra extent")

    def test_stationary_receipt_cannot_hide_differences(self):
        def undercount(report):
            report["setters"]["force"]["different_bytes"] -= 4

        self._reject_report_edit("SOURCE.json", undercount, "wrong force receipt")


if __name__ == "__main__":
    unittest.main()
