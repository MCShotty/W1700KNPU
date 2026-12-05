"""Isolate the single-word preimage and strict replacement requirements."""

import unittest

from contract import ContractError, validate
from test_contract import BASE, PATCH_PCS, make_elf, put, raw_pair


class ParentWordTests(unittest.TestCase):
    def setUp(self):
        parent, child = raw_pair()
        self.parent, self.child = bytes(parent), bytes(child)
        self.elf = make_elf(self.child)

    def test_two_compressed_parent_instructions_are_not_one_native_word(self):
        report = validate(self.elf, self.parent, self.child)
        self.assertEqual(tuple(row["site"] for row in report["sites"]), PATCH_PCS)
        for pc in PATCH_PCS:
            parent = bytearray(self.parent)
            put(parent, pc, b"\x01\x00" * 2)  # Same footprint and end boundary, but two c.nop.
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(
                    ContractError, f"instruction boundary at {pc:#x}"):
                validate(self.elf, bytes(parent), self.child)

    def test_identical_correct_jal_is_not_a_replacement(self):
        for pc in PATCH_PCS:
            parent = bytearray(self.parent)
            offset = pc - BASE
            put(parent, pc, self.child[offset:offset + 4])
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(
                    ContractError, f"site not replaced at {pc:#x}"):
                validate(self.elf, bytes(parent), self.child)


if __name__ == "__main__":
    unittest.main()
