"""Pure record checks, plus opt-in canonical CPU fixture replays."""
import os
import unittest

from actual_locks import _ReplayFixture, _project, actual_inputs
from w26_locks import Access, Boundary, HistoryError, Mode


class ProjectionTests(unittest.TestCase):
    fixture = _ReplayFixture(7, 0x46510008, 0x46280100, 0x1D, 0x1C)

    @staticmethod
    def observation(accesses, marks, halt):
        return dict(events=[[a.mode.value, a.address, a.width, a.value] for a in accesses],
                    marks=marks, halt=halt, ret=None, stages=[])

    def pre_status_b(self):
        accesses = [
            Access(Mode.READ, 0x3E901BA8, 4, 0x1D),
            Access(Mode.WRITE, 0x1EC031F4, 4, 0x740),
            Access(Mode.READ, 0x1EC03C74, 4, 0x10700),
            Access(Mode.READ, 0x3E901B9C, 4, 0x1C),
            Access(Mode.WRITE, 0x1EC031F0, 4, 0x740),
        ]
        marks = [["reset", 0x84004E1C, self.fixture.caller_pc],
                 ["acquire-A", 0x840064B4, 0x84004E2C],
                 ["acquired-A", 0x84004E2C, 0x84004E2C],
                 ["acquire-B", 0x840064B4, 0x84004E38]]
        return accesses, marks

    def test_request_does_not_count_as_status_or_completion(self):
        accesses, marks = self.pre_status_b()
        row = self.observation(accesses, marks, 0x840064F4)
        summary = _project(self.fixture, row)
        self.assertEqual(summary["boundary"], Boundary.BEFORE_STATUS_B.value)
        self.assertEqual(summary["requests"], ["A", "B"])
        self.assertEqual(summary["matching_status_reads"], ["A"])
        self.assertEqual(summary["acquire_returns"], ["A"])
        self.assertEqual(summary["table_stores"], 0)

    def test_early_store_in_record_is_rejected_even_if_b_status_follows(self):
        accesses, marks = self.pre_status_b()
        accesses.extend((Access(Mode.WRITE, self.fixture.table, 2, 0),
                         Access(Mode.READ, 0x1EC03C70, 4, 0x10700)))
        with self.assertRaisesRegex(HistoryError, "wrong B status"):
            _project(self.fixture, self.observation(accesses, marks, 0x840064F4))

    def test_release_b_entry_and_write_are_not_caller_return(self):
        accesses, marks = self.pre_status_b()
        accesses.extend((Access(Mode.READ, 0x1EC03C70, 4, 0x10700),
                         Access(Mode.READ, 0x3E901B88, 4, self.fixture.table)))
        accesses.extend(Access(Mode.WRITE, self.fixture.table + 2 * i, 2, i) for i in range(0x4000))
        accesses.extend((Access(Mode.WRITE, 0x3E901BA4, 2, 0),
                         Access(Mode.WRITE, 0x3E901B80, 2, 0),
                         Access(Mode.READ, 0x3E901BA8, 4, 0x1D),
                         Access(Mode.WRITE, 0x1EC03E74, 4, 0x700),
                         Access(Mode.READ, 0x3E901B9C, 4, 0x1C)))
        marks.extend((["acquired-B", 0x84004E38, 0x84004E38],
                      ["release-A", 0x8400651C, 0x84004E66],
                      ["release-B", 0x8400651C, self.fixture.caller_pc]))
        row = self.observation(accesses, marks, 0x84006554)
        summary = _project(self.fixture, row)
        self.assertEqual(summary["boundary"], Boundary.BEFORE_RELEASE_B.value)
        self.assertEqual(summary["release_entries"], ["A", "B"])
        self.assertEqual(summary["release_stores"], ["A"])
        self.assertEqual(summary["release_returns"], ["A"])
        self.assertFalse(summary["caller_returned"])

        wrong_tail = marks[:-1] + [["release-B", 0x8400651C, 0x84004E76]]
        with self.assertRaisesRegex(HistoryError, "marks do not match"):
            _project(self.fixture, self.observation(accesses, wrong_tail, 0x84006554))
        accesses.append(Access(Mode.WRITE, 0x1EC03E70, 4, 0x700))
        with self.assertRaisesRegex(HistoryError, "marks do not match"):
            _project(self.fixture, self.observation(accesses, marks, None))


@unittest.skipUnless(os.environ.get("W26_ACTUAL") == "1", "canonical W26 replays are opt-in")
class ActualLocksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = actual_inputs()

    def test_h0_h7_normal_and_passive_prefix_projections(self):
        # events; requests, status reads, acquire returns; release entries,
        # stores, returns; pointer reads, table stores, cursor clears; next PC.
        expected = {
            Boundary.BEFORE_STATUS_A: (2, "A", "", "", "", "", "", 0, 0, 0, 0x840064F4),
            Boundary.BEFORE_STATUS_B: (5, "AB", "A", "A", "", "", "", 0, 0, 0, 0x840064F4),
            Boundary.BEFORE_RELEASE_A: (16394, "AB", "AB", "AB", "A", "", "", 1, 16384, 2, 0x84006554),
            Boundary.BEFORE_RELEASE_B: (16396, "AB", "AB", "AB", "AB", "A", "A", 1, 16384, 2, 0x84006554),
            Boundary.CALLER_RETURN: (16397, "AB", "AB", "AB", "AB", "AB", "AB", 1, 16384, 2, 0x46510008),
        }
        cases = self.report["cases"]
        self.assertEqual(set(cases), {f"h{h}:{b.value}" for h in (0, 7) for b in expected})
        for hart in (0, 7):
            for boundary, want in expected.items():
                with self.subTest(hart=hart, boundary=boundary):
                    row = cases[f"h{hart}:{boundary.value}"]
                    self.assertEqual((row["hart"], row["boundary"]), (hart, boundary.value))
                    self.assertEqual((row["events"], *(
                        "".join(row[k]) for k in ("requests", "matching_status_reads", "acquire_returns",
                                                  "release_entries", "release_stores", "release_returns")
                    ), row["table_pointer_reads"], row["table_stores"], row["cursor_clears"], row["next_pc"]), want)
                    self.assertIs(row["caller_returned"], boundary is Boundary.CALLER_RETURN)
        self.assertFalse(self.report["physical"])
        self.assertFalse(self.report["resumed_prefixes"])
        self.assertEqual(self.report["modeled_hartid_harts"], [7])
        self.assertEqual(self.report["modeled_callees"], [])

    def test_boot_context_is_same_pair_not_reinitializer_evidence(self):
        boot = self.report["boot"]
        self.assertEqual(boot["pair"], self.report["pair"])
        self.assertEqual(boot["schema"], "w26-pool-cold/v1")
        self.assertEqual(boot["reinit_public_entries_per_side"], 0)
        self.assertEqual(boot["getter_calls_per_side"], 3)
        self.assertEqual(boot["fill_halfwords"], {"small": 16384, "regular": 28672, "zero": 28672})
        self.assertEqual(boot["fixed_field_stores_per_side"], 15 if boot["sequence_present"] else None)


if __name__ == "__main__":
    unittest.main()
