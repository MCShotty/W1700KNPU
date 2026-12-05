"""Regression for the actual-input production comparator's generation."""

from dataclasses import replace
import unittest

import actual
from leaf_runtime import LeafError


class SelectedComparatorTests(unittest.TestCase):
    def test_actual_result_retains_production_comparator(self):
        hashes = actual.check()["images"]
        self.assertEqual(
            hashes["selected"],
            "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
        )
        self.assertNotIn(hashes["selected"], (hashes["child"], hashes["parent"]))

    def test_substituting_measured_code_for_selected_is_rejected(self):
        inputs = actual._read_inputs()
        for role in ("child", "parent"):
            with self.subTest(role=role):
                images = replace(inputs.images, selected=getattr(inputs.images, role))
                with self.assertRaisesRegex(LeafError, r"W28\.input_digests\.selected\b"):
                    actual._verify(replace(inputs, images=images))


if __name__ == "__main__":
    unittest.main()
