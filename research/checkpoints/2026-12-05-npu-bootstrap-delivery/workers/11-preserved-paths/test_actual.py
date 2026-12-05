"""Required local-image integration test and small pure assertion controls."""

import json
import unittest

from actual import BASE, Image, Span, check, isolated_changes, sha, verify_bridge


class ActualTests(unittest.TestCase):
    def test_actual(self):
        result = check()
        self.assertEqual(json.loads(json.dumps(result)), result)
        self.assertEqual(result["rx"], {"entry": "0x8405402c", "hook": "0x8400f5fe",
                                        "body_bytes": 16, "slice_bytes": 10, "images": 3})
        self.assertEqual(result["prior_sections"], 16)
        self.assertGreater(result["prior_vs_shipping"]["different"], 0)
        self.assertEqual(result["production_report"], {"components": 23, "linked_tests": 25})
        self.assertEqual((result["changed_code_bytes"], result["edit_scope_bytes"]), (147, 168))

    def test_unchanged_inner_slice_does_not_prove_full_bridge(self):
        # Synthetic instruction bytes; never executed.
        body = bytes.fromhex("0100 0f003003 00c0 0f003003 6f004000")
        body_pin, slice_pin = sha(body), sha(body[2:12])
        verify_bridge(body, body_pin, slice_pin)
        for variant in (b"\x85\x00" + body[2:], body[:12] + bytes.fromhex("6f008000")):
            self.assertEqual(sha(variant[2:12]), slice_pin)
            with self.assertRaisesRegex(ValueError, "16-byte body digest"):
                verify_bridge(variant, body_pin, slice_pin)

    def test_edit_scope_has_exclusive_end(self):
        before = Image("old", b"\0" * 8)
        after = Image("new", b"\0\0\1\0\0\0\0\0")
        edits = [Span(BASE + 2, 4)]
        self.assertEqual(isolated_changes(before, after, edits), 1)
        outside = Image("new", b"\0\0\1\0\0\0\1\0")
        with self.assertRaisesRegex(ValueError, "non-edit CODE"):
            isolated_changes(before, outside, edits)


if __name__ == "__main__":
    unittest.main()
