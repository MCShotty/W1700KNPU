"""Regression for the supplied shipping and cold CODE artifact roles."""
from hashlib import sha256
import os
import unittest
from unittest.mock import patch

import actual


class ArtifactRoleTests(unittest.TestCase):
    def test_selected_is_pinned_to_shipping_code(self):
        pair, _, parent, child = actual._load_cold()
        stock = actual._path("W28_SELECTED_CODE").read_bytes()
        stock_sha = sha256(stock).hexdigest()
        self.assertEqual(stock_sha, pair["loader"]["rows"]["parent"]["copied"])
        self.assertNotIn(stock_sha, [sha256(code).hexdigest() for code in (parent, child)])

    def test_rejects_cold_code_as_selected_comparator(self):
        for key in ("W28_PARENT_CODE", "W28_CHILD_CODE"):
            with self.subTest(comparator=key), patch.dict(
                os.environ, {"W28_SELECTED_CODE": os.environ[key]}
            ):
                with self.assertRaisesRegex(actual.EvidenceError, r"W28_SELECTED_CODE.*parent\.copied"):
                    actual._load_cold()

    def test_shipping_code_cannot_fill_a_cold_role(self):
        selected = os.environ["W28_SELECTED_CODE"]
        for key in ("W28_PARENT_CODE", "W28_CHILD_CODE"):
            with self.subTest(cold_role=key), patch.dict(os.environ, {key: selected}):
                with self.assertRaisesRegex(actual.EvidenceError, "W28_SELECTED_CODE must differ"):
                    actual._load_cold()

    def test_missing_child_does_not_fall_back_to_selected(self):
        self.assertIn("W28_SELECTED_CODE", os.environ)
        with patch.dict(os.environ):
            del os.environ["W28_CHILD_CODE"]
            with self.assertRaisesRegex(KeyError, "W28_CHILD_CODE"):
                actual._load_cold()


if __name__ == "__main__":
    unittest.main()
