"""Caller evidence must not start a hart inside its worker."""
import unittest
from unittest.mock import patch
import copy_predecessor as standalone
import e87a_trace as static


class StaticCallerTests(unittest.TestCase):
    def test_link_reports_do_not_run_the_worker(self):
        with patch.object(standalone, "trial", side_effect=AssertionError):
            for role, pin in standalone.PINS.items():
                with self.subTest(role=role):
                    row = static.describe(role)
                    self.assertEqual(row["origin"], "decoded, not executed")
                    self.assertEqual(row["code_sha256"], pin)
                    self.assertEqual(len(row["sites"]), 2)

    def test_worker_is_not_exposed_as_a_trace_entry(self):
        self.assertFalse(hasattr(static, "trial"))
        self.assertFalse(hasattr(static, "compare_trial"))
