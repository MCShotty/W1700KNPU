import os
import unittest

from actual_queue_chain import actual_inputs, replay_case


EMPTY = 0xFFFFFFFF


def wrapped_fixture():
    # Handwritten synthetic history. Return 2 then 1; neither is delivered
    # early, including across the consumer wrap. The CPU-owned set is shared.
    return dict(
        limit=4, put_hart=2, pop_hart=7, initial_resident=[0],
        steps=[
            ["pop", EMPTY, 3, 0, 3, 0, 0, "synthetic"],
            ["put", 2,     3, 0, 3, 1, 1, "synthetic"],
            ["put", 1,     3, 1, 3, 2, 2, "synthetic"],
            ["pop", 0,     3, 2, 0, 2, 1, "synthetic"],
            ["pop", 2,     0, 2, 1, 2, 0, "synthetic"],
            ["pop", EMPTY, 1, 2, 1, 2, 0, "synthetic"],
            ["put", 0,     1, 2, 1, 3, 1, "synthetic"],
            ["pop", 1,     1, 3, 2, 3, 0, "synthetic"],
        ],
        puts=[2, 1, 0], pops=[EMPTY, 0, 2, EMPTY, 1],
        final_resident=[0], final_cpu_owned=[1, 2, 3],
    )


class ReceiptReplayTests(unittest.TestCase):
    def test_wrapped_history(self):
        self.assertEqual(replay_case(wrapped_fixture()),
                         dict(transactions=8, empty_pops=2, producer_wraps=0, consumer_wraps=1))

    def test_two_slots_reach_capacity_and_wrap_both_cursors(self):
        row = dict(
            limit=2, put_hart=2, pop_hart=7, initial_resident=[0],
            steps=[
                ["put", 1,     1, 0, 1, 1, 1, "synthetic"],
                ["pop", 0,     1, 1, 0, 1, 0, "synthetic"],
                ["pop", EMPTY, 0, 1, 0, 1, 0, "synthetic"],
                ["put", 0,     0, 1, 0, 0, 1, "synthetic"],
                ["pop", 1,     0, 0, 1, 0, 0, "synthetic"],
                ["put", 1,     1, 0, 1, 1, 1, "synthetic"],
                ["pop", 0,     1, 1, 0, 1, 0, "synthetic"],
            ],
            puts=[1, 0, 1], pops=[0, EMPTY, 1, 0],
            final_resident=[1], final_cpu_owned=[0],
        )
        checked = replay_case(row, order="put pop pop put pop put pop".split())
        self.assertEqual(checked, dict(transactions=7, empty_pops=1,
                                       producer_wraps=1, consumer_wraps=2))

    def test_swapping_adjacent_tokens_rejects_even_consistent_pop_summary(self):
        row = wrapped_fixture()
        row["steps"][3][1], row["steps"][4][1] = 2, 0
        row["pops"][1:3] = [2, 0]
        with self.assertRaisesRegex(ValueError, "step 4: wrong POP result"):
            replay_case(row)

    def test_empty_pop_cannot_report_cursor_progress(self):
        row = wrapped_fixture()
        row["steps"][0][4] = 0
        with self.assertRaisesRegex(ValueError, "step 1: incorrect post-call cursor advance"):
            replay_case(row)

    @unittest.skipUnless(os.environ.get("W25_ACTUAL") == "1", "requires local W25 CHAIN.json")
    def test_all_actual_histories(self):
        checked = actual_inputs()
        self.assertEqual(checked["chains"], 16)
        self.assertEqual(checked["transactions_per_image"], 476)
        self.assertEqual(checked["minimum_wrap_chains"], 4)
        self.assertEqual(checked["long_chains"], 4)
        self.assertGreaterEqual(checked["empty_pops"], 12)


if __name__ == "__main__":
    unittest.main()
