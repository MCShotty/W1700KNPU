"""Evidence-contract tests and an explicit opt-in to the canonical host replay."""

import os
import unittest
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import patch

import actual_extent as a


def cold_sample(expanded):
    """Hand-authored metadata only; no firmware or emulator inputs."""
    counts = dict(small=0x4000, regular=0x7000, zero=0x7000)
    joins = dict(small=0x84004ede, regular=0x84004f02, zero=0x84004f28)
    build = dict(loops={k: dict(halfwords=n, join=joins[k]) for k, n in counts.items()},
                 symbols=dict(w26_index_fill=dict(pc=100), w26_zero_fill=dict(pc=120)))
    row = dict(public=[["entry", 0, 0x84004e76, 0x84000170], ["returned", 0, 0x84000170, 0]],
               getters=[[0x8a, 0x84004eca, 16], [0x12, 0x84004eee, 16], [0x1d, 0x84004f2c, 16]],
               pointer_publications_match=True, reinit_public_entries=0,
               rejoin_order=["small", "regular", "zero"], sources=[],
               loops={k: dict(halfwords=n, ordered=k, rejoin=joins[k]) for k, n in counts.items()})
    if expanded:
        row["sequence"] = [
            ["store", name + "-" + part, 4, value]
            for name, selector in (("secondary-pop", 0x1c), ("secondary-put", 0x1d),
                                   ("regular-pop", 0x13), ("regular-put", 0x14))
            for part, value in (("selector", selector), ("companion", 0))
        ] + [
            ["getter", 0x8a, 0x84004eca], ["store", "secondary-pointer", 4, "8a"],
            ["fill", "small", 0x4000, "small"], ["store", "secondary-consumer", 2, 0],
            ["store", "secondary-producer", 2, 0], ["getter", 0x12, 0x84004eee],
            ["store", "regular-pointer", 4, "12"], ["fill", "regular", 0x7000, "regular"],
            ["resident", 0x84004f0a, False], ["wait", 100, 0x84004f16],
            ["resident", 0x84004f16, True], ["fill", "zero", 0x7000, "zero"],
            ["getter", 0x1d, 0x84004f2c], ["store", "last-pointer", 4, "1d"],
            ["store", "regular-consumer", 2, 0], ["store", "regular-producer", 2, 0],
        ]
    images = {"parent": (b"mock-parent", b"mock-state"), "child": (b"mock-child", b"mock-state")}
    cohorts = {side: dict(pre={k: dict(sha256=sha256(buf).hexdigest())
                              for k, buf in zip(("code", "runtime_data"), pair)})
               for side, pair in images.items()}
    boot = dict(schema="w26-pool-cold/v1", pair="sample-pair",
                scope="two-loader-resets/normal-cold/pre-use-pool-initialization", physical=False,
                forced_ready=False, observer_writes=False, cohorts=cohorts,
                initializer={"parent": row, "child": deepcopy(row)})
    boot["initializer"]["child"]["sources"] = [dict(loop=k, count=n, entry=pc) for k, n, pc in
                                              (("small", 0x4000, 100), ("regular", 0x7000, 100),
                                               ("zero", 0x7000, 120))]
    return boot, "sample-pair", build, images


class EvidenceTests(unittest.TestCase):
    def test_cold_counts_and_optional_expanded_sequence(self):
        for expanded in (False, True):
            with self.subTest(expanded=expanded):
                evidence = a._verify_boot(*cold_sample(expanded))
                self.assertEqual(evidence["expanded_sequence_checked"], expanded)
                self.assertEqual(evidence["fill_halfwords"],
                                 dict(parent=dict(small=0x4000, regular=0x7000, zero=0x7000),
                                      child=dict(small=0x4000, regular=0x7000, zero=0x7000)))

    def test_reject_different_pair_count_or_publication(self):
        for problem in ("pair", "count", "sequence"):
            args = cold_sample(True)
            boot = args[0]
            child = boot["initializer"]["child"]
            if problem == "pair":
                boot["pair"] = "unrelated"
            elif problem == "count":
                child["loops"]["regular"]["halfwords"] = 0x4000
            else:
                row = next(e for e in child["sequence"] if e[:2] == ["store", "regular-producer"])
                row[2] = 4  # same event count and value, wrong access type
            with self.subTest(problem=problem), self.assertRaisesRegex(ValueError, "W26 actual:"):
                a._verify_boot(*args)

    def test_cuts_require_both_source_visits_and_completed_acquire(self):
        caller, site, select = 100, 200, 300
        route = SimpleNamespace(SITE=site, SELECT=select)
        visits = [("boundary", 10, caller + 8, 0), ("put", 10, caller + 24, 0x6fff),
                  ("acquired", 13, site, 0), ("select", 13, site, 0),
                  ("source", 13, select + 12, 0x6fff), ("source-return", 23, select + 12, 0x6fff),
                  ("epilogue", 23, site, 0x6fff)]
        self.assertEqual(a._cuts(dict(visits=visits, accesses=25), 25, caller, route), (10, 13, 23))
        with self.assertRaisesRegex(ValueError, "source route visit"):
            a._cuts(dict(visits=visits[:5] + visits[6:], accesses=25), 25, caller, route)
        with self.assertRaisesRegex(ValueError, "completed acquire"):
            wrong = visits[:2] + [("acquired", 13, site, 1)] + visits[3:]
            a._cuts(dict(visits=wrong, accesses=25), 25, caller, route)

    def test_actual_runner_requires_explicit_opt_in(self):
        with patch.dict(os.environ, {"W26_ACTUAL": "0"}):
            with self.assertRaisesRegex(ValueError, "set W26_ACTUAL=1"):
                a.actual_inputs()


@unittest.skipUnless(os.environ.get("W26_ACTUAL") == "1", "host replay requires W26_ACTUAL=1")
class ActualReplayTests(unittest.TestCase):
    def test_two_same_owner_handoffs_on_both_images(self):
        report = a.actual_inputs()
        self.assertIs(report["physical"], False)
        self.assertEqual(len(report["pair"]), 64)
        self.assertEqual(set(report["cases"]), {"penultimate", "last"})
        for name, old, nxt in (("penultimate", 0x6ffe, 0x6fff), ("last", 0x6fff, 0)):
            runs = report["cases"][name]
            self.assertEqual(set(runs), {"parent", "child"})
            for side, row in runs.items():
                with self.subTest(slot=name, image=side):
                    self.assertEqual(row, dict(old_producer=old, next_producer=nxt, ticket=0x6fff,
                                               fixture_limit=0x7000, consumer=old - 4, total=0, stat=0,
                                               index_stores=0x4000, regular_stores=1, body_accesses=10,
                                               w25_source_calls=1, w25_source_returns=1))
                    self.assertEqual(report["boot"]["fill_halfwords"][side]["regular"], 0x7000)


if __name__ == "__main__":
    unittest.main()
