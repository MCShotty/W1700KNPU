"""Required local capture integration test and a byte-comparison control."""

import json
import unittest

from actual import EvidenceError, _check_destinations, check


class ActualCaptureTest(unittest.TestCase):
    def test_actual(self):
        result = check()
        self.assertEqual(json.loads(json.dumps(result, allow_nan=False)), {
            "cases": 8,
            "binary_files": 48,
            "counter_files": 8,
            "external_code_files": 3,
            "accepted": 3,
            "refused": 5,
            "repeat_equal": True,
        })


class DestinationControlTest(unittest.TestCase):
    def test_refusal_requires_both_destinations_unchanged(self):
        untouched = dict(before_code=b"C", copied=b"C", before_data=b"D", published_data=b"D")
        _check_destinations("control", untouched, False)
        for field, area in (("copied", "CODE"), ("published_data", "DATA")):
            with self.subTest(field=field), self.assertRaisesRegex(EvidenceError, f"changed {area}"):
                _check_destinations("control", dict(untouched, **{field: b"!"}), False)

    def test_success_requires_initialized_data(self):
        snap = dict(before_code=b"-", input_code=b"C", copied=b"C",
                    before_data=b"-", input_data=b"R", published_data=b"I")
        _check_destinations("control", snap, True)
        with self.assertRaisesRegex(EvidenceError, "still raw"):
            _check_destinations("control", dict(snap, published_data=b"R"), True)


if __name__ == "__main__":
    unittest.main()
