"""Unit assertions over synthetic observation records; no target is run."""

from copy import deepcopy
import unittest

from route import InputError, NOMINAL_ORDER, PIN_SCHEMA, TRACE_SCHEMA, classify


# Only the selected public entries/spans are sourced (s1). All identities,
# dispatcher and reply PCs, return PCs, and retail addresses below are made up.
PUBLIC = {
    18: (0x8400FF88, 20), 32: (0x8400FB84, 48), 8: (0x8400FEBE, 18),
    23: (0x8400FB2E, 18), 7: (0x8400FEAC, 18), 12: (0x8400FF0C, 20),
}
PHASES = (
    "dispatcher-call-issued", "wrapper-entry-observed", "wrapper-return-issued",
    "dispatcher-link-observed", "reply-path-observed",
)


def example_pins():
    return {
        "schema": PIN_SCHEMA,
        "selected": {
            "image_sha256": "a" * 64, "binding": "synthetic-current",
            "dispatcher": {"pc": 0x1004, "width": 4}, "reply_pc": 0x1040,
            "wrappers": {
                str(req): {"entry": pc, "return_pc": pc + span - 2}
                for req, (pc, span) in PUBLIC.items()
            },
        },
        "retail": {
            "image_sha256": "b" * 64, "binding": "synthetic-older",
            "dispatcher": {"pc": 0x2002, "width": 2}, "reply_pc": 0x2040,
            "wrappers": {
                str(req): {"entry": 0x3000 + 32 * i, "return_pc": 0x3004 + 32 * i}
                for i, req in enumerate(PUBLIC)
            },
        },
    }


def capture(pin, events):
    return {
        "schema": TRACE_SCHEMA, "image_sha256": pin["image_sha256"], "binding": pin["binding"],
        "capture": "synthetic-capture", "mode": "fixture", "events": events,
    }


def window(pin, request=18, attempt="a", start=10):
    call = pin["dispatcher"]["pc"]
    link = call + pin["dispatcher"]["width"]
    wrapper = pin["wrappers"][str(request)]
    entry = wrapper["entry"]
    context = {"attempt": attempt, "request": request}
    return [
        dict(context, seq=start, kind="dispatch", pc=call, target=entry, link=link, op="SET", length=12),
        dict(context, seq=start + 2, kind="arrive", pc=entry, ra=link, of=start),
        dict(context, seq=start + 4, kind="return", pc=wrapper["return_pc"], target=link, ra=link),
        dict(context, seq=start + 6, kind="arrive", pc=link, ra=link, of=start + 4),
        dict(context, seq=start + 8, kind="reply", pc=pin["reply_pc"]),
    ]


def series(pin, order):
    return [
        row for i, req in enumerate(order)
        for row in window(pin, req, f"attempt-{i}", 100 * i + 10)
    ]


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.pins = example_pins()
        self.selected = self.pins["selected"]
        self.rows = window(self.selected)

    def report(self, rows):
        return classify(self.pins, capture(self.selected, rows))

    def attempt(self, rows):
        result = self.report(rows)
        self.assertEqual(len(result["attempts"]), 1)
        return result["attempts"][0]

    def test_exact_prefix_at_every_trace_stop(self):
        for n, phase in enumerate(("none",) + PHASES):
            with self.subTest(n=n):
                rows = self.rows[:n] or [dict(seq=1, kind="block", attempt="a", request=18, pc=0x1004)]
                a = self.attempt(rows)
                self.assertEqual(a["phase"], phase)
                self.assertEqual(a["witnesses"], {p: row["seq"] for p, row in zip(PHASES, self.rows[:n])})
                self.assertEqual(a["status"], "complete" if n == 5 else "prefix-only")
                self.assertEqual(a["selected_route_observed"], n == 5)

    def test_block_at_exact_entry_link_or_reply_is_not_arrival(self):
        for n in (1, 3, 4):
            with self.subTest(n=n):
                row = self.rows[n]
                block = dict(seq=row["seq"], kind="block", attempt="a", request=18,
                             pc=row["pc"], ra=self.rows[0]["link"])
                a = self.attempt(self.rows[:n] + [block])
                self.assertEqual(a["phase"], PHASES[n - 1])
                self.assertEqual(a["status"], "prefix-only")
                # The same block before a real boundary also supplies no witness.
                block["seq"] -= 1
                a = self.attempt(self.rows[:n] + [block] + self.rows[n:])
                self.assertEqual(a["witnesses"][PHASES[n]], row["seq"])
                self.assertTrue(a["selected_route_observed"])

    def test_registration_is_neither_delivery_nor_a_precondition(self):
        register = dict(seq=1, kind="registration", request=18, entry=PUBLIC[18][0])
        different = dict(register, seq=2, entry=PUBLIC[32][0])
        r = self.report([register, different])
        self.assertEqual(r["attempts"], [])
        self.assertEqual([x["matches_pinned_entry"] for x in r["registrations"]], [True, False])
        self.assertTrue(self.attempt([different] + self.rows)["selected_route_observed"])
        self.assertTrue(self.attempt(self.rows)["selected_route_observed"])

    def test_exact_dispatch_return_and_arrival_fields(self):
        # A wrapper's internal native link (TXcheck fbaa) is not a dispatcher link.
        rows = window(self.selected, request=32)
        cases = (
            (0, "pc", 0x8400FBA6), (0, "target", PUBLIC[18][0]), (0, "link", 0x8400FBAA),
            (1, "ra", 0x8400FBAA), (1, "of", 0),
            (2, "pc", rows[2]["pc"] - 2), (2, "target", 0x8400FBAA), (2, "ra", 0x8400FBAA),
            (3, "pc", 0x8400FBAA), (3, "ra", 0x8400FBAA), (3, "of", rows[0]["seq"]),
            (4, "pc", rows[0]["link"]),
        )
        for index, field, value in cases:
            with self.subTest(index=index, field=field):
                edited = deepcopy(rows)
                edited[index][field] = value
                a = self.attempt(edited)
                self.assertEqual(a["phase"], (("none",) + PHASES)[index])
                self.assertEqual(a["status"], "unmatched-evidence")
                self.assertEqual(a["stop"]["field"], field)
                self.assertFalse(a["selected_route_observed"])

    def test_no_search_past_contradictory_successor(self):
        unexpected = dict(self.rows[1], seq=11, pc=PUBLIC[8][0])
        a = self.attempt(self.rows[:1] + [unexpected] + self.rows[1:])
        self.assertEqual(a["witnesses"], {PHASES[0]: 10})
        self.assertEqual(a["stop"]["seq"], 11)
        self.assertEqual(a["status"], "unmatched-evidence")

    def test_return_link_and_reply_cannot_skip_missing_boundaries(self):
        for rows, phase in (
            (self.rows[1:], "none"),                   # trace starts at entry
            (self.rows[:2] + self.rows[3:], PHASES[1]), # link without wrapper return
            (self.rows[:3] + self.rows[4:], PHASES[2]), # reply without link observation
        ):
            with self.subTest(phase=phase):
                a = self.attempt(rows)
                self.assertEqual(a["phase"], phase)
                self.assertEqual(a["status"], "unmatched-evidence")

    def test_gap_stops_progress_even_if_later_rows_look_right(self):
        gap = dict(seq=13, kind="gap", request=18, attempt="a")
        a = self.attempt(self.rows[:2] + [gap] + self.rows[2:])
        self.assertEqual(a["phase"], PHASES[1])
        self.assertEqual(a["status"], "prefix-only")
        self.assertEqual(a["stop"], {"seq": 13, "reason": "observation gap"})

    def test_neither_another_attempt_nor_a_reused_token_can_patch_a_prefix(self):
        second = window(self.selected, attempt="b", start=30)
        second[1]["of"] = self.rows[0]["seq"]
        a, b = self.report(self.rows[:1] + second)["attempts"]
        self.assertEqual(a["status"], "prefix-only")
        self.assertEqual(b["status"], "unmatched-evidence")
        self.assertEqual(b["stop"]["field"], "of")
        a = self.attempt(self.rows[:1] + window(self.selected, attempt="a", start=30))
        self.assertEqual(a["witnesses"], {PHASES[0]: 10})
        self.assertEqual(a["status"], "unmatched-evidence")

    def test_selected_fixed_six_sequence_needs_order_and_nonoverlap(self):
        self.assertEqual(NOMINAL_ORDER, (18, 32, 8, 23, 7, 12))
        r = self.report(series(self.selected, NOMINAL_ORDER))
        self.assertTrue(r["selected_nominal_sequence_observed"])
        r = self.report(series(self.selected, reversed(NOMINAL_ORDER)))
        self.assertTrue(all(a["selected_route_observed"] for a in r["attempts"]))
        self.assertFalse(r["selected_nominal_sequence_observed"])
        rows = (
            window(self.selected, 18, "attempt-0", 10)
            + window(self.selected, 32, "attempt-1", 11)
            + series(self.selected, NOMINAL_ORDER)[10:]
        )
        r = self.report(sorted(rows, key=lambda row: row["seq"]))
        self.assertTrue(all(a["selected_route_observed"] for a in r["attempts"]))
        self.assertFalse(r["selected_nominal_sequence_observed"])

    def test_retail_is_a_separate_comparator_not_a_fallback(self):
        retail = self.pins["retail"]
        events = series(retail, NOMINAL_ORDER)  # Includes the comparator's 2-byte link calculation.
        t = capture(retail, events)
        r = classify(self.pins, t)
        self.assertEqual(r["route"], "retail")
        self.assertTrue(all(a["status"] == "complete" for a in r["attempts"]))
        self.assertTrue(all(not a["selected_route_observed"] for a in r["attempts"]))
        self.assertFalse(r["selected_nominal_sequence_observed"])
        self.assertEqual(self.report(events)["attempts"][0]["status"], "unmatched-evidence")
        self.assertEqual(classify({k: v for k, v in self.pins.items() if k != "retail"}, t)["route"],
                         "unmatched-binding")
        mixed = dict(capture(self.selected, self.rows), binding=retail["binding"], mode="replay")
        r = classify(self.pins, mixed)
        self.assertEqual((r["route"], r["mode"]), ("unmatched-binding", "replay"))
        self.assertEqual(r["attempts"][0]["status"], "not-evaluated")
        self.assertEqual(r["attempts"][0]["witnesses"], {})

    def test_trace_order_is_not_repaired(self):
        with self.assertRaisesRegex(InputError, "strictly increasing"):
            self.report(self.rows[:2] + [self.rows[3], self.rows[2], self.rows[4]])
        with self.assertRaisesRegex(InputError, "strictly increasing"):
            self.report(self.rows[:2] + [dict(self.rows[2], seq=self.rows[1]["seq"])])

    def test_pin_must_not_relabel_a_wrapper_call_or_other_generation(self):
        for field in ("dispatcher", "wrapper", "identity", "reply"):
            with self.subTest(field=field):
                pins = deepcopy(self.pins)
                p = pins["selected"]
                if field == "dispatcher":
                    p["dispatcher"]["pc"] = 0x8400FBA6
                elif field == "wrapper":
                    p["wrappers"]["32"]["entry"] += 2
                elif field == "identity":
                    pins["retail"] = deepcopy(p)
                else:
                    p["reply_pc"] = 0x1008
                with self.assertRaises(InputError):
                    classify(pins, capture(self.selected, self.rows))

    def test_hex_addresses_and_distinct_instruction_widths(self):
        # Numeric spellings are normalized, not used to choose the binding.
        self.selected["dispatcher"]["pc"] = "0x1004"
        self.selected["wrappers"]["18"]["entry"] = "0x8400ff88"
        for row in self.rows:
            for key in ("pc", "target", "link", "ra"):
                if key in row:
                    row[key] = hex(row[key])
        self.assertTrue(self.attempt(self.rows)["selected_route_observed"])


if __name__ == "__main__":
    unittest.main()
