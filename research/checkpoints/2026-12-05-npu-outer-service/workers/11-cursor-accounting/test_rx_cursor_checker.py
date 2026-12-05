"""Hand-calculated completed-call records and targeted boundary/fault cases."""

from copy import deepcopy
import unittest

from rx_cursor_checker import TraceError, check, predict


def _ok(*bands):
    return [["ok", band] for band in bands]


def _call(ring, budget, ready):
    return {"ring": ring, "budget": budget, "ready": ready}


def _plan(calls, *, source=(1019, 80), last=(600, None), outgoing=(509, 1023), sizes=(512, 1024)):
    return {"band_sizes": list(sizes), "calls": calls,
            "initial": {"rx_next": list(source), "rx_last": list(last), "out_next": list(outgoing)}}


def _record(next_rx, last_rx, next_out, returned, *events):
    return {"state": {"rx_next": list(next_rx), "rx_last": list(last_rx), "out_next": list(next_out)},
            "returned": returned, "events": [list(event) for event in events]}


def _replace(obj, path, value):
    for key in path[:-1]:
        obj = obj[key]
    obj[path[-1]] = value


def _mixed_case():
    plan = _plan([
        _call(1, 0, []),
        _call(0, 20, _ok(0, 0, 1, 0, 1, 1, 1, 0)),
        _call(0, 20, []),
        _call(0, 20, _ok(1, 1, 0, 0, 0, 1, 0, 1) + [["refused"]] + _ok(1, 0)),
        _call(1, 1, _ok(0)),
        _call(0, 2, _ok(1, 0)),
        _call(1, 4, [["no_id"]]),
        _call(1, 3, []),
    ])
    observations = [
        _record((1019, 80), (600, None), (509, 1023), 0, ("rx_save", 1, 80)),
        _record((3, 80), (2, None), (1, 3), 1,
                ("rx_index", 0, 2), ("publish", 0, 8), ("out_index", 0, 1), ("rx_save", 0, 3)),
        _record((3, 80), (2, None), (1, 3), 0, ("rx_save", 0, 3)),
        _record((12, 80), (11, None), (5, 7), 1,
                ("rx_index", 0, 10), ("publish", 1, 8), ("out_index", 1, 7),
                ("rx_index", 0, 11), ("rx_save", 0, 12)),
        _record((12, 81), (11, 80), (6, 7), 1,
                ("rx_index", 1, 80), ("publish", 0, 1), ("out_index", 0, 6), ("rx_save", 1, 81)),
        _record((14, 81), (13, 80), (7, 8), 1,
                ("rx_index", 0, 13), ("publish", 0, 2), ("out_index", 0, 7), ("rx_save", 0, 14)),
        _record((14, 82), (13, 81), (7, 8), 1, ("rx_index", 1, 81), ("rx_save", 1, 82)),
        _record((14, 82), (13, 81), (7, 8), 0, ("rx_save", 1, 82)),
    ]
    return plan, observations


class AccountingTests(unittest.TestCase):
    def test_mixed_batches_wrap_empty_refusal_and_resume(self):
        plan, observed = _mixed_case()
        self.assertEqual(check(plan, observed), [])

    def test_eighth_attempt_refusal_uses_current_band_byte_and_seven_successes(self):
        for refusal, band, posting in [(["no_id"], 1, 2), (["refused"], 1, 2), (["refused", 0], 0, 1)]:
            with self.subTest(refusal=refusal):
                plan = _plan([_call(1, 8, _ok(1, 1, 0, 0, 1, 0, 1) + [refusal])],
                             source=(47, 1021), last=(12, None), outgoing=(510, 1022))
                observed = [_record((47, 5), (12, 4), (1, 2), 1, ("rx_index", 1, 4),
                                    ("publish", band, 7), ("out_index", band, posting), ("rx_save", 1, 5))]
                self.assertEqual(check(plan, observed), [])

    def test_seven_eight_nine_boundary_including_last_1023_and_last_zero(self):
        seven = [("rx_index", 0, 1023), ("publish", 1, 7), ("out_index", 1, 2)]
        eight = [("rx_index", 0, 0), ("publish", 1, 8), ("out_index", 1, 3)]
        ninth = [("rx_index", 0, 1), ("publish", 1, 1), ("out_index", 1, 4)]
        for budget, cursor, last, out, groups in [(7, 0, 1023, 2, seven), (8, 1, 0, 3, eight),
                                                  (9, 2, 1, 4, eight + ninth)]:
            with self.subTest(budget=budget):
                plan = _plan([_call(0, budget, _ok(*([1] * 9)))], source=(1017, 80), outgoing=(99, 1019))
                observed = [_record((cursor, 80), (last, None), (99, out), 1,
                                    *groups, ("rx_save", 0, cursor))]
                self.assertEqual(check(plan, observed), [])

    def test_budget_cap_and_unsigned_zero(self):
        for budget, consumed in [(1, 1), (127, 127), (128, 128), (129, 128), (0xFFFFFFFF, 128), (0, 130)]:
            with self.subTest(budget=budget):
                plan = _plan([_call(0, budget, _ok(*([1] * 130)))],
                             source=(1000, 80), outgoing=(123, 1000))
                result, = predict(plan)
                next_rx = (1000 + consumed) % 1024
                self.assertEqual(result["state"], {"rx_next": [next_rx, 80],
                                                  "rx_last": [(next_rx - 1) % 1024, None],
                                                  "out_next": [123, (1000 + consumed) % 1024]})
                full, tail = divmod(consumed, 8)
                sizes = [8] * full + ([tail] if tail else [])
                self.assertEqual([event[2] for event in result["events"] if event[0] == "publish"], sizes)
                self.assertEqual(result["returned"], 1)

    def test_full_source_cycle_keeps_cursor_but_returns_one(self):
        plan = _plan([_call(0, 0, _ok(*([0] * 256 + [1] * 768)))],
                     source=(37, 80), last=(36, None), outgoing=(7, 21))
        result, = predict(plan)
        self.assertEqual(result["state"], {"rx_next": [37, 80], "rx_last": [36, None], "out_next": [263, 789]})
        self.assertEqual(result["returned"], 1)
        self.assertEqual(len(result["events"]), 385)
        self.assertEqual(result["events"][-4:], [["rx_index", 0, 36], ["publish", 1, 8],
                                                  ["out_index", 1, 789], ["rx_save", 0, 37]])

    def test_non_power_of_two_outgoing_sizes_are_independent(self):
        plan = _plan([_call(0, 4, _ok(1, 0, 1, 1))], sizes=(3, 5), outgoing=(2, 4))
        observed = [_record((1023, 80), (1022, None), (0, 2), 1, ("rx_index", 0, 1022),
                            ("publish", 1, 4), ("out_index", 1, 2), ("rx_save", 0, 1023))]
        self.assertEqual(check(plan, observed), [])


class RejectionTests(unittest.TestCase):
    def test_observation_faults_are_reported_at_their_paths(self):
        plan, good = _mixed_case()
        only_band_count = ["publish", 0, 4]
        misordered = [good[1]["events"][i] for i in (1, 0, 2, 3)]
        for path, bad in [
            ((1, "events", 0, 2), 3),                       # RX index is not next.
            ((1, "state", "rx_next", 0), 2),               # Next is not last.
            ((1, "state", "rx_last", 0), 600),             # Last cannot remain stale on success.
            ((1, "state", "rx_next", 1), 81),              # Wrong/inactive RX ring.
            ((1, "state", "out_next", 1), 1023),           # Unposted band must still advance.
            ((1, "events", 1), only_band_count),            # Count spans both bands.
            ((1, "events", 1, 1), 1),                      # Wrong publisher band.
            ((1, "events", 2, 2), 8),                      # Not the count or an increment by it.
            ((1, "events"), misordered),
            ((2, "events"), []),                            # Idle still saves the next cursor.
            ((2, "events"), [["rx_index", 0, 2], ["rx_save", 0, 3]]),  # Duplicate posting on idle.
            ((2, "returned"), 1),
            ((6, "returned"), 0),                           # No handoff does not mean no RX index.
            ((3, "returned"), True),
            ((3, "returned"), 1.0),
            ((3, "returned"), None),                        # A pending call did not return status 0.
            ((1, "engine_completed"), True),
        ]:
            with self.subTest(path=path, bad=bad):
                observed = deepcopy(good)
                _replace(observed, path, bad)
                label = "observation" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in path)
                self.assertTrue(any(problem.startswith(label) for problem in check(plan, observed)), label)
        self.assertIn("observation: expected 8 entries, got 7", check(plan, good[:-1]))

    def test_invalid_stimuli_are_not_candidate_mismatches(self):
        plan, good = _mixed_case()
        for path, bad in [
            (("calls", 0, "ring"), 2), (("calls", 0, "ring"), True),
            (("calls", 0, "budget"), -1), (("calls", 0, "budget"), 1 << 32),
            (("calls", 0, "ready"), [["empty"]]),
            (("calls", 0, "ready"), [["ok", 2]]),
            (("calls", 0, "ready"), [["no_id", 0]]),
            (("calls", 0, "ready"), [["ok", 0]] * 1025),
            (("initial", "rx_next", 0), 1024),
            (("initial", "rx_last", 1), -1),
            (("initial", "out_next", 0), 512), (("band_sizes", 0), 0),
            (("calls", 5, "ready"), []),  # Cannot drop the unread suffix after the refusal.
        ]:
            with self.subTest(path=path):
                broken = deepcopy(plan)
                _replace(broken, path, bad)
                with self.assertRaises(TraceError):
                    check(broken, good)


if __name__ == "__main__":
    unittest.main()
