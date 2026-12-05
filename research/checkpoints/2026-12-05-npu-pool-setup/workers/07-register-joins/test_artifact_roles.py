"""Regression for the distinct W28 standalone reference and decode inputs."""

from dataclasses import replace
import unittest

import actual
from joins import ContractError, JOINS


LEAF_OFFSET = JOINS['stand'][0] - 0x84000000
LEAF_RANGE = slice(LEAF_OFFSET, LEAF_OFFSET + 66)


class ArtifactRoleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = actual._load()

    def test_original_leaf_references_and_child_code_are_distinct(self):
        ev = self.inputs
        parent_leaf = ev.parent_code[LEAF_RANGE]
        child_leaf = ev.child_code[LEAF_RANGE]
        self.assertEqual(len(parent_leaf), 66)
        self.assertEqual(len(child_leaf), 66)
        self.assertNotEqual(parent_leaf, child_leaf)
        for label, raw, stock in (('W28_LEAF_ELF', ev.leaf_elf, False),
                                  ('W28_REFERENCE_ELF', ev.reference_elf, True)):
            with self.subTest(artifact=label):
                self.assertEqual(actual._leaf_section(raw, label, stock=stock), parent_leaf)

        # Both original references are present; the report must still describe
        # the child CODE call, with the true internal link observed in LEAF.
        call = actual._verify(ev)['standalone']['child_c_call']
        observed = {tuple(pair) for case in ev.leaf['cases'].values()
                    for pair in case['child']['source']}
        self.assertEqual(observed, {(call['entry'], call['return_link'])})
        self.assertNotEqual(call['return_link'], JOINS['stand'][1])

    def test_candidate_elf_is_not_the_stock_leaf_reference(self):
        candidate = actual._read(actual._path('W28_ELF'))
        self.assertEqual(actual._leaf_section(candidate, 'W28_ELF', stock=True),
                         self.inputs.child_code[LEAF_RANGE])
        with self.assertRaisesRegex(ContractError, 'W28_REFERENCE_ELF: leaf section differs from parent CODE'):
            actual._verify(replace(self.inputs, reference_elf=candidate))

    def test_raw_child_code_is_not_the_independent_leaf_elf(self):
        with self.assertRaisesRegex(ContractError, 'W28_LEAF_ELF: expected a little-endian ELF32 file'):
            actual._verify(replace(self.inputs, leaf_elf=self.inputs.child_code))


if __name__ == '__main__':
    unittest.main()
