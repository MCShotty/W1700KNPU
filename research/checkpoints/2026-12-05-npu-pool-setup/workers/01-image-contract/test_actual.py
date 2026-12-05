"""File-only tests against the canonical W28 inputs supplied by the host."""

import json
import os
import unittest

from actual import _INPUT_ENV, _read_inputs, check
from contract import BASE, SITES, ContractError, validate


@unittest.skipUnless(any(os.environ.get(name) for name in _INPUT_ENV),
                     "canonical W28 image paths are not supplied")
class ActualImageTests(unittest.TestCase):
    def test_canonical_elf_and_code_pair(self):
        report = check()
        self.assertEqual({name: row["bytes"] for name, row in report["sections"].items()}, {
            ".setup_leaf": 66, ".setup_builder": 212, ".setup_routes": 952, ".setup_text": 82,
        })
        self.assertEqual(report["symbols"]["w28_standalone"]["bytes"], 66)
        self.assertEqual(report["symbols"]["w28_builder"]["bytes"], 212)
        self.assertEqual(report["elf_payload_bytes"], 1312)
        self.assertEqual(report["different_code_bytes"], 998)
        self.assertEqual(report["different_stationary_bytes"], 24)
        self.assertEqual(report["different_island_bytes"], 974)
        self.assertEqual(len(report["sites"]), 6)
        self.assertLess(len(json.dumps(report).encode("utf-8")), 12 * 1024)

    def test_split_parent_at_actual_standalone_site(self):
        elf, parent, child = _read_inputs()
        self.assertEqual(validate(elf, parent, child)["different_code_bytes"], 998)
        pc = SITES[0][0]
        offset = pc - BASE
        # Only the parent preimage changes; the ELF and child stay canonical.
        split_parent = parent[:offset] + b"\x01\x00" * 2 + parent[offset + 4:]
        with self.assertRaisesRegex(ContractError, f"instruction boundary at {pc:#x}"):
            validate(elf, split_parent, child)


if __name__ == "__main__":
    unittest.main()
