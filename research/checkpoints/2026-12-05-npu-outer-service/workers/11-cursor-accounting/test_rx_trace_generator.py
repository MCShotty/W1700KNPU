"""Generator/CLI integration using a per-attempt recorder, not the oracle."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from rx_cursor_checker import TraceError, check, generate, main


def _recording_double(plan):
    """Small test double producing observations as attempts happen.

    It is not W24. In particular, it advances a slot and a decrementing
    counter per attempt instead of reducing the input to a consumed prefix.
    """
    state = deepcopy(plan["initial"])
    records = []
    for call in plan["calls"]:
        ring = call["ring"]
        cursor = state["rx_next"][ring]
        remaining = min(call["budget"], 128)
        band = attempts = successes = 0
        events = []
        last = None

        def post():
            state["rx_last"][ring] = last
            events.append(["rx_index", ring, last])
            if successes:
                events.append(["publish", band, successes])
                events.append(["out_index", band, state["out_next"][band]])

        for offer in call["ready"]:
            last = cursor
            if len(offer) == 2:
                band = offer[1]
            accepted = offer[0] == "ok"
            if accepted:
                advance = state["out_next"][band] + 1
                state["out_next"][band] = 0 if advance == plan["band_sizes"][band] else advance
                successes += 1
            attempts += 1
            if attempts == 8:
                post()
                attempts = successes = 0
            cursor = 0 if cursor == 1023 else cursor + 1
            if not accepted:
                break
            remaining = (remaining - 1) & 0xFFFFFFFF
            if remaining == 0:
                break
        if attempts:
            post()
        state["rx_next"][ring] = cursor
        events.append(["rx_save", ring, cursor])
        records.append({"events": events, "state": deepcopy(state), "returned": int(last is not None)})
    return records


class GeneratorTests(unittest.TestCase):
    def test_deterministic_tail_and_fixed_coverage(self):
        prefix = generate(0, 0)
        self.assertEqual(generate(123), generate(123))
        self.assertNotEqual(generate(123), generate(124))
        self.assertEqual(generate(123)["calls"][:8], prefix["calls"])
        observed = _recording_double(prefix)
        self.assertEqual([record["returned"] for record in observed], [0, 1, 0, 1, 1, 1, 1, 0])
        self.assertEqual(observed[1]["state"]["out_next"], [1, 3])
        self.assertEqual(observed[1]["events"][:3],
                         [["rx_index", 0, 2], ["publish", 0, 8], ["out_index", 0, 1]])
        self.assertEqual(observed[3]["events"][-2:], [["rx_index", 0, 11], ["rx_save", 0, 12]])
        self.assertEqual(observed[5]["events"][-1], ["rx_save", 0, 14])
        self.assertEqual(check(prefix, observed), [])

    def test_seeded_plans_validate_against_separate_recorder(self):
        for seed in (0, 1, 2, 9, 31, 193, 1609, 0xFFFFFFFF):
            with self.subTest(seed=seed):
                plan = generate(seed, 16)
                original = deepcopy(plan)
                observed = _recording_double(plan)
                self.assertEqual(check(plan, observed), [])
                self.assertEqual(plan, original)
                # Even counting unread-and-resumed offers twice, the plan
                # stays short of a full traversal of any ring or band.
                self.assertLess(sum(len(call["ready"]) for call in plan["calls"]), min(plan["band_sizes"]))

    def test_invalid_generator_arguments(self):
        for seed, extra in [(-1, 12), (True, 12), (1 << 32, 12), (0, 17), (0, -1)]:
            with self.subTest(seed=seed, extra=extra), self.assertRaises(TraceError):
                generate(seed, extra)

    def test_cli_checks_saved_records_and_rejects_a_missing_return(self):
        with TemporaryDirectory() as directory:
            trace = Path(directory) / "trace.json"
            seen = Path(directory) / "observed.json"
            with redirect_stdout(StringIO()) as stdout:
                self.assertEqual(main(["generate", "--seed", "7", "--extra-calls", "2"]), 0)
            trace.write_text(stdout.getvalue(), encoding="utf-8")
            observed = _recording_double(json.loads(stdout.getvalue()))
            seen.write_text(json.dumps(observed), encoding="utf-8")
            args = ["check", str(trace), str(seen)]
            with redirect_stdout(StringIO()) as report:
                self.assertEqual(main(args), 0)
            self.assertIn("engine completion is not checked", report.getvalue())

            del observed[3]["returned"]
            seen.write_text(json.dumps(observed), encoding="utf-8")
            with redirect_stderr(StringIO()) as report:
                self.assertEqual(main(args), 1)
            self.assertIn("observation[3].returned: missing", report.getvalue())


if __name__ == "__main__":
    unittest.main()
