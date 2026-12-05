"""Fixture-free regression coverage for snapshot DATA digest diagnostics."""
import unittest
from dataclasses import replace
from hashlib import sha256

import actual as a


class TestLabelCase(unittest.TestCase):
    def test_cross_generation_data_diagnostics(self):
        child = a.Snapshot(code=b"child code", raw_data=b"child raw", runtime_data=b"child runtime")
        parent = a.Snapshot(code=b"parent code", raw_data=b"parent raw", runtime_data=b"parent runtime")
        expected = a.p.Identity(
            code=sha256(child.code).hexdigest(),
            data=sha256(child.raw_data).hexdigest(),
            runtime_data=sha256(child.runtime_data).hexdigest(),
        )
        self.assertEqual(a._verify_snapshot("child", child, expected), {
            "copied_code": expected.code,
            "raw_data": expected.data,
            "runtime_data": expected.runtime_data,
        })

        for field, pattern in (
            ("raw_data", r"^child raw DATA: SHA-256 mismatch$"),
            ("runtime_data", r"^child runtime DATA: SHA-256 mismatch$"),
        ):
            with self.subTest(field=field):
                mixed = replace(child, **{field: getattr(parent, field)})
                with self.assertRaisesRegex(a.VerificationError, pattern):
                    a._verify_snapshot("child", mixed, expected)


if __name__ == "__main__":
    unittest.main()
