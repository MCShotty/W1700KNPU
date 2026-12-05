"""Input format and local JSON command tests; no other test modules required."""

from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest

from rx_history import (Case, Event, Forward, HistoryFormatError, Pop, Slot,
                        case_from_json, compare, expected_history, main)


IDLE_CASE = {"ring": 0, "budget": 4, "cursor": 13}
IDLE = [
    ["source", "enter", "invocation", 0, [0, 4]],
    ["source", "read", "ring[0].cursor", 4, 13],
    ["source", "read", "ring[0].descriptors_ref", 4, "ring[0].descriptors"],
    ["source", "read", "ring[0].slot[13].status", 4, 0],
    ["source", "read", "diagnostic.empty_flag", 4, 0],
    ["source", "write", "ring[0].cursor", 4, 13],
    ["source", "return", "invocation", 0, 0],
]


class InputTests(unittest.TestCase):
    def test_command_matches_independent_json_and_reports_missing_return(self):
        with tempfile.TemporaryDirectory() as dirname:
            paths = [Path(dirname) / f"{name}.json" for name in ("case", "ref", "cand")]
            paths[0].write_text(json.dumps(IDLE_CASE), encoding="utf-8")
            paths[1].write_text(json.dumps(IDLE), encoding="utf-8")
            for candidate, expected_exit in ((IDLE, 0), (IDLE[:-1], 1)):
                with self.subTest(exit=expected_exit):
                    paths[2].write_text(json.dumps(candidate), encoding="utf-8")
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        result = main([str(path) for path in paths])
                    self.assertEqual(result, expected_exit)
                    report = json.loads(stdout.getvalue())
                    self.assertEqual(report["passed"], expected_exit == 0)
                    if expected_exit == 0:
                        self.assertIsNone(report["reference_to_candidate"])
                    else:
                        delta = report["reference_to_candidate"]
                        self.assertEqual(delta["index"], len(IDLE) - 1)
                        self.assertEqual(delta["left"], IDLE[-1])
                        self.assertIsNone(delta["right"])

    def test_fixture_hex_bytes_and_relative_little_endian_read(self):
        case = case_from_json({
            "ring": 1, "budget": 1, "cursor": 3,
            "slots": [{"index": 3, "status": 0x80000005, "buffer_id": 6,
                       "metadata": "000102030405060708090a0b0c0d0e0f"}],
            "pops": [{"replacement_id": 9, "forward": {"reads": [[4, 4]], "band_after": 2}}],
            "stats": [[0, 0], [9, 2]],
        })
        history = expected_history(case)
        reads = [e for e in history if e.role == "forward" and e.op == "read"]
        self.assertEqual(reads, [Event("forward", "read", "ring[1].slot[3].metadata+0x04", 4, 0x07060504)])
        self.assertEqual(case.slots[3].status, 0x80000005)  # oracle does not mutate fixtures
        self.assertEqual(case.slots[3].buffer_id, 6)

    def test_strict_values_and_no_address_keys(self):
        case = case_from_json(IDLE_CASE)
        bad = IDLE[:-1] + [["source", "return", "invocation", 0, False]]
        with self.assertRaisesRegex(HistoryFormatError, "candidate event 6"):
            compare(case, IDLE, bad)
        bad = list(IDLE)
        bad[3] = ["source", "read", 32, 4, 0]
        with self.assertRaisesRegex(HistoryFormatError, "relative field name"):
            compare(case, IDLE, bad)
        bad[3] = ["source", "read", "0x20", 4, 0]
        self.assertEqual(compare(case, IDLE, bad).reference_to_candidate.index, 3)

    def test_case_rejects_out_of_scope_inputs_and_duplicate_slots(self):
        for ring in (-1, 2, 256, True):
            with self.subTest(ring=ring), self.assertRaisesRegex(HistoryFormatError, "case.ring"):
                expected_history(Case(ring, 0, 0))
        with self.assertRaisesRegex(HistoryFormatError, "case.cursor"):
            expected_history(Case(0, 0, 1024))
        with self.assertRaisesRegex(HistoryFormatError, "duplicate index"):
            case_from_json({**IDLE_CASE, "slots": [{"index": 0}, {"index": 0}]})

    def test_fixture_requires_complete_bounded_schedules(self):
        case = Case(0, 1, 0, {0: Slot(0x80000000, 4)})
        with self.assertRaisesRegex(HistoryFormatError, "missing scripted result"):
            expected_history(case)
        good = Pop(5, Forward(((0, 4),)))
        with self.assertRaisesRegex(HistoryFormatError, "unused scripted result"):
            expected_history(replace(case, pops=(good, Pop(None))))
        with self.assertRaisesRegex(HistoryFormatError, "script the successful metadata reads"):
            expected_history(replace(case, pops=(Pop(5, Forward(())),)))
        for reads in (((16, 1),), ((14, 4),), ((0, 8),), ((1, 2),)):
            with self.subTest(reads=reads), self.assertRaisesRegex(HistoryFormatError, "metadata read"):
                expected_history(replace(case, pops=(Pop(5, Forward(reads)),)))


if __name__ == "__main__":
    unittest.main()
