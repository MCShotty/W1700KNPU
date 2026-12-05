"""Probe, early-stop, and finite-trace semantics without any I/O fixtures."""

import unittest

from rv32_budget import Observation as O
from rv32_budget import Outcome, StopReason, model_service


class ObservationTests(unittest.TestCase):
    def test_first_empty_is_probed_without_attempt_or_subtraction(self):
        for budget, initial in ((0, 0), (1, 1), (0xFFFFFFFF, 128)):
            with self.subTest(a1=hex(budget)):
                out = model_service(budget, (O.EMPTY,))
                self.assertEqual(out, Outcome(initial, initial, 1, 0, 0, StopReason.EMPTY))
                self.assertEqual(out.return_flag, 0)

    def test_first_failed_attempt_bypasses_subtraction(self):
        for token, reason in (
            (O.NO_ID, StopReason.NO_ID),
            (O.HANDOFF_FAILED, StopReason.HANDOFF_FAILED),
        ):
            for budget in (0, 1):
                with self.subTest(token=token, budget=budget):
                    out = model_service(budget, (token, O.EMPTY))
                    self.assertEqual(out, Outcome(budget, budget, 1, 1, 0, reason))
                    self.assertEqual(out.return_flag, 1)

    def test_failed_eighth_attempt_still_leaves_last_budget_unit(self):
        trace = [O.AVAILABLE] * 7 + [O.NO_ID, O.EMPTY]
        out = model_service(8, trace)
        self.assertEqual(out, Outcome(8, 1, 8, 8, 7, StopReason.NO_ID))
        self.assertEqual(out.return_flag, 1)

    def test_end_of_list_is_not_an_empty_probe(self):
        no_observations = model_service(0, [])
        self.assertEqual(no_observations, Outcome(0, 0, 0, 0, 0, StopReason.TRACE_EXHAUSTED))
        self.assertIsNone(no_observations.return_flag)

        one_success = model_service(0, [O.AVAILABLE])
        self.assertEqual(
            one_success, Outcome(0, 0xFFFFFFFF, 1, 1, 1, StopReason.TRACE_EXHAUSTED)
        )
        self.assertIsNone(one_success.return_flag)

    def test_real_stop_can_coincide_with_last_observation(self):
        out = model_service(1, [O.AVAILABLE])
        self.assertEqual(out, Outcome(1, 0, 1, 1, 1, StopReason.BUDGET))
        self.assertEqual(out.return_flag, 1)


if __name__ == "__main__":
    unittest.main()
