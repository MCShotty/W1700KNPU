"""Regression tests for the measured inner call/arrival/link boundary."""
from copy import deepcopy
from dataclasses import replace
import os
from pathlib import Path
import unittest

import actual
from effects import EffectsError, read_report


class InnerArrivalsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = actual._load()
        cls.layout = actual._bind(cls.inputs)
        cls.chronology = read_report(Path(os.environ["W28_HERE"]) / "CHRONOLOGY.json")

    def setUp(self):
        self.worker = deepcopy(self.inputs.boot["workers"]["child"]["3"])
        self.trace = deepcopy(self.chronology["cohorts"]["child"]["3"])
        self.outer_link = self.worker["entry"][0][1]

    def _audit(self, worker=None, trace=None):
        actual._inner_arrivals(self.layout.code["child"], self.worker if worker is None else worker,
                               self.trace if trace is None else trace, self.outer_link, "child hart 3")

    def test_measured_inner_resume_is_not_an_outer_return(self):
        actual._worker_boundary(self.inputs, self.layout)
        block, guest_ret = 2214854834, 2214854922
        cases = (
            ("3", 2214878016, 0xFFFFA097, 1465942247, 2214853436, 2214780112, 2214595180),
            ("5", 2214875144, 0xFFFFB097, 182485223, 2214854660, 2214812960, 2214651904),
        )
        for side in ("parent", "child"):
            for hart, site, upper, jalr, issue_ra, sp, outer in cases:
                with self.subTest(side=side, hart=hart):
                    w = self.inputs.boot["workers"][side][hart]
                    trace = self.chronology["cohorts"][side][hart]
                    inner = site + 4
                    self.assertEqual(self.layout.code[side].read(site - 4, 8),
                                     upper.to_bytes(4, "little") + jalr.to_bytes(4, "little"))
                    self.assertEqual(w["entry"][0][1], outer)
                    self.assertNotEqual(inner, outer)
                    self.assertEqual(w["original_link_visits"], [])
                    self.assertEqual(w["park_call"], [[site, jalr, block, inner, sp]] * 2)
                    self.assertEqual(w["park_entry"], [[block, inner, sp, n] for n in (0, 1)])
                    self.assertEqual(w["park_link_visits"], [[inner, inner, sp]])
                    self.assertEqual(trace[4:], [
                        ["inner-call", site, issue_ra], ["inner-block", block, inner],
                        ["other-block", block, inner], ["guest-ret", guest_ret, inner],
                        ["inner-link", inner, inner],
                        ["inner-call", site, issue_ra], ["inner-block", block, inner],
                    ])

    def test_reject_outer_visit_even_when_inner_resume_is_valid(self):
        boot = deepcopy(self.inputs.boot)
        w = boot["workers"]["child"]["3"]
        _, outer, sp = w["entry"][0]
        w["original_link_visits"] = [[outer, outer, sp]]
        with self.assertRaisesRegex(EffectsError, "child hart 3 outgoing link observations"):
            actual._worker_boundary(replace(self.inputs, boot=boot), self.layout)

    def test_require_the_one_inner_resume_at_the_inner_link(self):
        visit = self.worker["park_link_visits"][0]
        for visits in ([], [visit, visit], [[self.outer_link, self.outer_link, visit[2]]]):
            with self.subTest(visits=visits):
                w = deepcopy(self.worker)
                w["park_link_visits"] = visits
                with self.assertRaisesRegex(EffectsError, "inner link visits"):
                    self._audit(worker=w)

    def test_each_arrival_matches_its_issue(self):
        block, _inner, sp, _ordinal = self.worker["park_entry"][1]
        for column, wrong in enumerate((block + 2, self.outer_link, sp + 16, 0)):
            with self.subTest(column=column):
                w = deepcopy(self.worker)
                w["park_entry"][1][column] = wrong
                with self.assertRaisesRegex(EffectsError, "park arrivals"):
                    self._audit(worker=w)
        self.worker["park_entry"].append([*self.worker["park_entry"][0][:3], 2])
        with self.assertRaisesRegex(EffectsError, "park arrivals"):
            self._audit()
        self.worker["park_call"].append(self.worker["park_call"][0][:])
        with self.assertRaisesRegex(EffectsError, "park calls"):
            self._audit()

    def test_other_block_is_not_an_issue_arrival(self):
        self.trace[6][0] = "inner-block"
        with self.assertRaisesRegex(EffectsError, "extra raw block"):
            self._audit()

    def test_guest_return_must_decode_and_precede_the_resume(self):
        trace = deepcopy(self.trace)
        trace[7], trace[8] = trace[8], trace[7]
        with self.assertRaisesRegex(EffectsError, "guest return chronology"):
            self._audit(trace=trace)
        self.trace[7][1] = self.worker["park_call"][0][0]  # The link-producing JALR is not a return.
        with self.assertRaisesRegex(EffectsError, "guest return CODE"):
            self._audit()

    def test_bind_both_call_words_and_the_effective_target(self):
        trace = deepcopy(self.trace)
        trace[4][2] += 4096  # Page-aligned but inconsistent with the copied AUIPC.
        with self.assertRaisesRegex(EffectsError, "park AUIPC CODE"):
            self._audit(trace=trace)
        w = deepcopy(self.worker)
        w["park_call"][0][1] ^= 1 << 20
        with self.assertRaisesRegex(EffectsError, "park JALR CODE"):
            self._audit(worker=w)
        self.worker["park_call"][0][2] += 2
        with self.assertRaisesRegex(EffectsError, "park target/link"):
            self._audit()


if __name__ == "__main__":
    unittest.main()
