"""Literal mixed-band examples and two fixed-band source reference cases."""

import unittest
from collections import Counter
from dataclasses import replace

from mixed_batch_oracle import Band, Event, Fixture, TraceMismatch, predict, validate_observed

PAIR: tuple[Band, Band] = (0, 1)
EIGHT = Fixture(ring=0, source_start=1019, band_starts=(511, 1022),
                ready_bands=PAIR * 4, budget=8, free_ids=8)
EIGHT_TRACE: tuple[Event, ...] = (
    ("forward", 1019, 0, 511),
    ("forward", 1020, 1, 1022),
    ("forward", 1021, 0, 0),
    ("forward", 1022, 1, 1023),
    ("forward", 1023, 0, 1),
    ("forward", 0, 1, 0),
    ("forward", 1, 0, 2),
    ("forward", 2, 1, 1),
    ("rx_index", 0, 2),
    ("publish", 1, 8),
    ("band_index", 1, 2),
    ("finish", 3, 3, 2, 1),
)
NO_ID_TAIL = Fixture(ring=1, source_start=1021, band_starts=(511, 1023),
                     ready_bands=(1, 0, 1, 0), budget=4, free_ids=2)
NO_ID_TAIL_TRACE: tuple[Event, ...] = (
    ("forward", 1021, 1, 1023),
    ("forward", 1022, 0, 511),
    ("no_id", 1023),
    ("rx_index", 1, 1023),
    ("publish", 0, 2),
    ("band_index", 0, 0),
    ("finish", 0, 0, 0, 1),
)


class MixedBatchTests(unittest.TestCase):
    def test_eight_alternating_with_all_three_wraps(self) -> None:
        self.assertEqual(predict(EIGHT), EIGHT_TRACE)
        validate_observed(EIGHT, EIGHT_TRACE)

    def test_partial_seven_stops_at_budget_before_trying_eighth(self) -> None:
        fixture = Fixture(1, 1017, (20, 30), PAIR * 4, 7, 7)
        self.assertEqual(predict(fixture), (
            ("forward", 1017, 0, 20),
            ("forward", 1018, 1, 30),
            ("forward", 1019, 0, 21),
            ("forward", 1020, 1, 31),
            ("forward", 1021, 0, 22),
            ("forward", 1022, 1, 32),
            ("forward", 1023, 0, 23),
            ("rx_index", 1, 1023),
            ("publish", 0, 7),
            ("band_index", 0, 24),
            ("finish", 0, 24, 33, 1),
        ))

    def test_no_id_on_eighth_still_flushes_a_full_batch(self) -> None:
        fixture = Fixture(0, 1016, (509, 1018), (1, 0) * 5, 10, 7)
        self.assertEqual(predict(fixture), (
            ("forward", 1016, 1, 1018),
            ("forward", 1017, 0, 509),
            ("forward", 1018, 1, 1019),
            ("forward", 1019, 0, 510),
            ("forward", 1020, 1, 1020),
            ("forward", 1021, 0, 511),
            ("forward", 1022, 1, 1021),
            ("no_id", 1023),
            ("rx_index", 0, 1023),
            ("publish", 1, 7),  # The rejected packet would have picked band 0.
            ("band_index", 1, 1022),
            ("finish", 0, 0, 1022, 1),
        ))

    def test_no_id_on_last_attempt_of_partial_tail(self) -> None:
        self.assertEqual(predict(NO_ID_TAIL), NO_ID_TAIL_TRACE)
        validate_observed(NO_ID_TAIL, NO_ID_TAIL_TRACE)

    def test_full_then_partial_counts_reset_and_last_band_changes(self) -> None:
        fixture = replace(EIGHT, ready_bands=PAIR * 5 + (0,), budget=12, free_ids=12)
        self.assertEqual(predict(fixture), EIGHT_TRACE[:-1] + (
            ("forward", 3, 0, 3),
            ("forward", 4, 1, 2),
            ("forward", 5, 0, 4),
            ("rx_index", 0, 5),
            ("publish", 0, 3),
            ("band_index", 0, 5),
            ("finish", 6, 5, 3, 1),
        ))

    def test_zero_success_tail_does_not_republish_previous_band(self) -> None:
        fixture = replace(EIGHT, ready_bands=PAIR * 5, budget=10)
        self.assertEqual(predict(fixture), EIGHT_TRACE[:-1] + (
            ("no_id", 3),
            ("rx_index", 0, 3),
            ("finish", 4, 3, 2, 1),
        ))

    def test_empty_input_and_initial_no_id_have_different_return_values(self) -> None:
        fixture = Fixture(1, 1023, (511, 1023), (), 2, 0)
        self.assertEqual(predict(fixture), (("finish", 1023, 511, 1023, 0),))
        self.assertEqual(predict(replace(fixture, ready_bands=(1, 0))), (
            ("no_id", 1023),
            ("rx_index", 1, 1023),
            ("finish", 0, 511, 1023, 1),
        ))

    def test_zero_budget_is_a_post_success_wrap_not_a_precheck(self) -> None:
        fixture = Fixture(0, 12, (1, 2), (1, 0, 1), 0, 3)
        self.assertEqual(predict(fixture), (
            ("forward", 12, 1, 2),
            ("forward", 13, 0, 1),
            ("forward", 14, 1, 3),
            ("rx_index", 0, 14),
            ("publish", 1, 3),
            ("band_index", 1, 4),
            ("finish", 15, 2, 4, 1),
        ))


class RejectAggregationTests(unittest.TestCase):
    def test_split_by_band_with_same_total_and_correct_cursors_is_wrong(self) -> None:
        totals = Counter(event[2] for event in EIGHT_TRACE if event[0] == "forward")
        self.assertEqual(totals, {0: 4, 1: 4})
        # Mutant publishes both bands, even starting with the correct last band.
        # The eight forwards, RX index, and both final cursors are unchanged.
        wrong = EIGHT_TRACE[:9] + (
            ("publish", 1, totals[1]),
            ("band_index", 1, 2),
            ("publish", 0, totals[0]),
            ("band_index", 0, 3),
        ) + EIGHT_TRACE[-1:]
        with self.assertRaises(TraceMismatch) as caught:
            validate_observed(EIGHT, wrong)
        self.assertEqual(caught.exception.position, 9)
        self.assertEqual(caught.exception.expected, ("publish", 1, 8))
        self.assertEqual(caught.exception.observed, ("publish", 1, 4))

    def test_partial_must_count_all_successes_but_not_the_no_id_slot(self) -> None:
        for publication in (("publish", 0, 1), ("publish", 0, 3), ("publish", 1, 2)):
            with self.subTest(publication=publication):
                # Respectively: last band's subtotal, attempt count, failed slot's band.
                wrong = NO_ID_TAIL_TRACE[:4] + (publication,) + NO_ID_TAIL_TRACE[5:]
                with self.assertRaises(TraceMismatch) as caught:
                    validate_observed(NO_ID_TAIL, wrong)
                self.assertEqual(caught.exception.position, 4)
                self.assertEqual(caught.exception.expected, ("publish", 0, 2))
                self.assertEqual(caught.exception.observed, publication)


class FixedBandReferenceTests(unittest.TestCase):
    def test_recorded_refusal_on_eighth_projection(self) -> None:
        # s3:648-696, with the setup from s4:31 and 69.
        fixture = Fixture(1, 1021, (509, 29), (0,) * 10, 10, 7)
        self.assertEqual(predict(fixture)[-5:], (
            ("no_id", 4),
            ("rx_index", 1, 4),
            ("publish", 0, 7),
            ("band_index", 0, 4),
            ("finish", 5, 4, 29, 1),
        ))

    def test_recorded_capped_budget_projection(self) -> None:
        # s3:3-231 and s4:32,69. One fixed band throughout in this reference.
        trace = predict(Fixture(1, 995, (29, 1000), (1,) * 130, 147, 140))
        self.assertEqual(len(trace), 128 + 3 * 16 + 1)
        self.assertEqual([event for event in trace if event[0] == "publish"],
                         [("publish", 1, 8)] * 16)
        self.assertEqual(trace[8:11], (("rx_index", 1, 1002),
                                      ("publish", 1, 8), ("band_index", 1, 1008)))
        self.assertEqual(trace[-4:], (("rx_index", 1, 98), ("publish", 1, 8),
                                     ("band_index", 1, 104), ("finish", 99, 29, 104, 1)))


if __name__ == "__main__":
    unittest.main()
