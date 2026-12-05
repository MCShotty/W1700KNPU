"""Exercise the validator with independently written observations, including JSON."""

import io
import json
import unittest
from collections.abc import Sequence
from dataclasses import asdict, replace
from unittest.mock import patch

from mixed_batch_oracle import Event, Fixture, TraceMismatch, main, validate_observed

FIXTURE = Fixture(1, 7, (14, 21), (1, 0), 5, 2)
OBSERVED: tuple[Event, ...] = (
    ("forward", 7, 1, 21),
    ("forward", 8, 0, 14),
    ("rx_index", 1, 8),
    ("publish", 0, 2),
    ("band_index", 0, 15),
    ("finish", 9, 15, 22, 1),
)


class ValidationTests(unittest.TestCase):
    def test_order_matters_even_with_exact_same_events(self) -> None:
        reordered = OBSERVED[:2] + (OBSERVED[3], OBSERVED[2]) + OBSERVED[4:]
        with self.assertRaises(TraceMismatch) as caught:
            validate_observed(FIXTURE, reordered)
        self.assertEqual(caught.exception.position, 2)
        self.assertEqual(caught.exception.expected, ("rx_index", 1, 8))
        self.assertEqual(caught.exception.observed, ("publish", 0, 2))

    def test_missing_and_extra_events(self) -> None:
        with self.assertRaises(TraceMismatch) as missing:
            validate_observed(FIXTURE, OBSERVED[:-1])
        self.assertEqual(missing.exception.position, 5)
        self.assertEqual(missing.exception.expected, OBSERVED[-1])
        self.assertIsNone(missing.exception.observed)
        extra_event = ("band_index", 1, 22)
        with self.assertRaises(TraceMismatch) as extra:
            validate_observed(FIXTURE, OBSERVED + (extra_event,))
        self.assertEqual(extra.exception.position, 6)
        self.assertIsNone(extra.exception.expected)
        self.assertEqual(extra.exception.observed, extra_event)

    def test_right_call_arguments_do_not_excuse_wrong_out_index(self) -> None:
        wrong = OBSERVED[:4] + (("band_index", 0, 527),) + OBSERVED[5:]
        with self.assertRaisesRegex(TraceMismatch, r"event 4:.*15.*527"):
            validate_observed(FIXTURE, wrong)  # Do not normalize 527 to 15.

    def test_event_validation_does_not_coerce_types(self) -> None:
        for first in (("forward", 7, True, 21), ("forward", 7, 1, 21.0),
                      ("forward", 7, 1), ("unknown", 7, 1, 21)):
            with self.subTest(first=first):
                with self.assertRaisesRegex(ValueError, r"observed\[0\]"):
                    validate_observed(FIXTURE, (first,) + OBSERVED[1:])

    def test_reject_out_of_scope_fixture_fields(self) -> None:
        for field, value in (("ring", 2), ("ring", True), ("source_start", 1024),
                             ("band_starts", (512, 0)), ("band_starts", (0, 1024)),
                             ("ready_bands", (0, 2)), ("budget", -1),
                             ("budget", 2**32), ("free_ids", -1)):
            with self.subTest(field=field, value=value):
                with self.assertRaisesRegex(ValueError, field):
                    replace(FIXTURE, **{field: value})


def _document(observed: Sequence[object]) -> str:
    return json.dumps({"fixture": asdict(FIXTURE), "observed": observed})


def _from_stdin(text: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with patch.multiple("sys", stdin=io.StringIO(text), stdout=out, stderr=err):
        status = main([])
    return status, out.getvalue(), err.getvalue()


class JsonSubmissionTests(unittest.TestCase):
    def test_accept_literal_submitted_observation(self) -> None:
        self.assertEqual(_from_stdin(_document(OBSERVED)), (0, "match\n", ""))

    def test_mismatch_has_first_different_event_and_nonzero_status(self) -> None:
        wrong = OBSERVED[:3] + (("publish", 0, 1),) + OBSERVED[4:]
        status, out, err = _from_stdin(_document(wrong))
        self.assertEqual((status, out), (1, ""))
        self.assertIn("event 3: expected ('publish', 0, 2), observed ('publish', 0, 1)", err)

    def test_reject_malformed_json_and_duplicate_keys(self) -> None:
        for document in ("{", '{"fixture": {}, "observed": [], "observed": []}'):
            with self.subTest(document=document):
                status, out, err = _from_stdin(document)
                self.assertEqual((status, out), (2, ""))
                self.assertIn("invalid submission:", err)


if __name__ == "__main__":
    unittest.main()
