"""Instruction-edge regressions with fixed expected counts and RV32 words."""

import unittest

from rv32_budget import Observation as O
from rv32_budget import Outcome, StopReason, initial_remaining, model_service


class BudgetEdgesTests(unittest.TestCase):
    def test_bltu_replaces_default_only_through_127(self):
        cases = (
            (0, 0), (1, 1), (127, 127), (128, 128), (129, 128),
            (0x7FFFFFFF, 128), (0x80000000, 128),
            (0x80000001, 128), (0xFFFFFFFF, 128),
        )
        for budget, expected in cases:
            with self.subTest(a1=hex(budget)):
                self.assertEqual(initial_remaining(budget), expected)

    def test_initial_zero_wraps_on_first_success_then_probes_again(self):
        out = model_service(0, [O.AVAILABLE, O.EMPTY])
        self.assertEqual(out, Outcome(0, 0xFFFFFFFF, 2, 1, 1, StopReason.EMPTY))
        self.assertEqual(out.return_flag, 1)

    def test_budget_one_attempts_before_decrementing_to_zero(self):
        # A pre-attempt decrement-and-test would skip this first attempt.
        out = model_service(1, [O.AVAILABLE, O.EMPTY])
        self.assertEqual(out, Outcome(1, 0, 1, 1, 1, StopReason.BUDGET))
        self.assertEqual(out.return_flag, 1)

    def test_long_available_prefix_distinguishes_signed_and_fixed_caps(self):
        # A static prefix with one more success available than the positive
        # cap. A smaller prefix could conceal a faulty clamp behind EMPTY.
        trace = [O.AVAILABLE] * 129 + [O.EMPTY]
        cases = (
            (1, 1), (127, 127), (128, 128), (129, 128),
            (0x7FFFFFFF, 128), (0x80000000, 128),
            (0x80000001, 128), (0xFFFFFFFF, 128),
        )
        for budget, count in cases:
            with self.subTest(a1=hex(budget)):
                self.assertEqual(
                    model_service(budget, trace),
                    Outcome(count, 0, count, count, count, StopReason.BUDGET),
                )
        # Initial zero must not be treated as a request for the default cap.
        self.assertEqual(
            model_service(0, trace),
            Outcome(0, 0xFFFFFF7F, 130, 129, 129, StopReason.EMPTY),
        )


if __name__ == "__main__":
    unittest.main()
