"""Offline unit controls. All event labels, ordinals and values below are inert
metadata, not receipt formats, achieved runtime conditions or guest requests.
Run with: python -m unittest -v test_lifetime
"""

from dataclasses import replace
from hashlib import sha256
import json
import unittest

from lifetime import Access, Coverage, Point, Stage, WaitDecision, check_bootstrap, verify_lifetime


GEN = "unit-generation"
READ_PC, RESET_PC, OTHER_PC = 0x1000, 0x1002, 0x1004  # inert test coordinates
# Independent expected site/operation pairs from s2; no temporal order implied.
SITES = {"pkt": (8, 2214648786), "ba": (7, 2214648866),
         "txpkt": (23, 2214650576), "txcheck": (32, 2214650656)}


def digest(value, width=4):
    return sha256(value.to_bytes(width, "little")).hexdigest()


def at(stage, hart, ordinal):
    return Point(GEN, stage, hart, ordinal)


def pub(cell, point, stored, incoming=None):
    op, pc = SITES[cell]
    return Access(point, cell, "write", pc, digest=digest(stored), operation=op,
                  prior_digest=digest(0),
                  input_digest=digest(incoming) if incoming is not None else None)


def bootstrap_docs():
    # Exercising the s2/s3 fields actually consumed; not a W31 receipt.
    pair = "a" * 64
    resources = {"pair": pair, "cohorts": ["selected", "parent", "child"],
                 "exercised": ["parent", "child"], "physical": False,
                 "physical_backing_known": False, "native": {}}
    effects = {"pair": pair, "schema": "w30-effects/v1", "physical": False,
               "scope": "checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET",
               "cohorts": {n: {"resources": {}, "clear_halfwords": 28672}
                           for n in ("parent", "child")}}
    for i, (cell, (op, pc)) in enumerate(SITES.items(), 1):
        same = cell != "txcheck"
        incoming, stored = digest(i), digest(i if same else 0)
        resources["native"][cell] = {"operation": op, "store_pc": pc,
                                      "incoming": incoming, "stored": stored, "same_word": same}
        for cohort in effects["cohorts"].values():
            cohort["resources"][cell] = [{"pc": pc, "width": 4, "in_implementation": True,
                                          "input": incoming, "stored": stored, "prior": digest(0)}]
    return resources, effects


class LifetimeTests(unittest.TestCase):
    def test_reset_publication_and_reads_are_separate_timelines(self):
        stages = [Stage("late", 3), Stage("set", 2), Stage("early", 1), Stage("reset", 0)]
        events = [
            Access(at("reset", 0, 0), "pkt", "write", RESET_PC, digest=digest(0), reset=True),
            Access(at("reset", 0, 1), "txpkt", "write", RESET_PC, width=2, digest=digest(0, 2), reset=True),
            Access(at("reset", 0, 2), "txpkt", "write", RESET_PC, width=2, offset=2,
                   digest=digest(0, 2), reset=True),
            Access(at("early", 1, 1), "pkt", "read", READ_PC, digest=digest(0)),
            Access(at("early", 1, 4), "txpkt", "read", READ_PC, digest=digest(0)),
            pub("pkt", at("set", 0, 3), 11, 11),
            Access(at("set", 0, 4), "pkt", "read", READ_PC, digest=digest(11)),
            pub("ba", at("set", 0, 5), 12, 12),
            pub("txpkt", at("set", 0, 6), 13, 13),
            pub("txcheck", at("set", 0, 7), 0, 14),
            Access(at("late", 2, 0), "pkt", "read", READ_PC, digest=digest(11)),
        ]
        report = verify_lifetime(GEN, stages=stages, accesses=reversed(events))
        self.assertEqual(report["publication_status"], "four_observed")
        self.assertEqual(report["issues"], [])
        cells = report["cells"]
        self.assertEqual(set(cells), set(SITES))
        self.assertTrue(all(len(h["publications"]) == 1 for h in cells.values()))
        early, late, between = cells["pkt"]["reads"]  # grouped by label, not chronological
        self.assertEqual(early["at"], {"stage": "early", "hart": 1, "ordinal": 1})
        self.assertEqual(early["relative_to_publication"], "before")
        self.assertEqual(early["relative_to_all_publications"], "before_all")
        self.assertTrue(early["value_is_zero"])
        self.assertTrue(early["matches_last_observed_write"])
        self.assertEqual(early["last_observed_write"], {"stage": "reset", "hart": 0, "ordinal": 0})
        self.assertIsNone(early["matches_publication_word"])
        self.assertEqual(between["relative_to_publication"], "after")
        self.assertEqual(between["relative_to_all_publications"], "between")
        self.assertEqual(late["relative_to_all_publications"], "after_all")
        self.assertTrue(late["matches_publication_word"])
        self.assertEqual([r["offset"] for r in cells["txpkt"]["reset_writes"]], [0, 2])
        self.assertIsNone(cells["txpkt"]["reads"][0]["matches_last_observed_write"])
        # Neither zero publication nor zero prior proves a reset instruction.
        tc = cells["txcheck"]
        self.assertEqual(tc["reset_writes"], [])
        self.assertTrue(tc["publications"][0]["value_is_zero"])
        self.assertTrue(tc["publications"][0]["prior_is_zero"])
        self.assertIs(tc["publications"][0]["same_word_as_input"], False)
        self.assertIs(cells["pkt"]["publications"][0]["same_word_as_input"], True)
        self.assertNotIn(digest(11), json.dumps(report))
        self.assertFalse(report["physical_backing_known"])
        self.assertEqual(report["physical_ownership"], "not_established")
        self.assertEqual(report["data_plane_load"], "not_assessed")

    def test_read_counts_keep_zero_no_reader_and_unmeasured_distinct(self):
        samples = [Access(at("window", 3, 1), "pkt", "read", READ_PC, digest=digest(0)),
                   Access(at("window", 3, 2), "pkt", "read", READ_PC),
                   Access(at("window", 4, 1), "ba", "read", READ_PC, digest=digest(1))]
        r = verify_lifetime(GEN, stages=[Stage("window")], accesses=samples,
                            coverage=[Coverage(GEN, "window", 3, "ba", reads=True)])
        w = {(v["hart"], v["cell"]): v for v in r["windows"]}
        measured = w[3, "pkt"]
        self.assertEqual((measured["read_status"], measured["read_count"],
                          measured["zero_value_reads"], measured["unknown_value_reads"]),
                         ("observed", 2, 1, 1))
        self.assertIsNone(r["cells"]["pkt"]["reads"][1]["value_is_zero"])
        self.assertFalse(measured["reads_complete"])
        self.assertEqual((w[3, "ba"]["read_status"], w[3, "ba"]["read_count"]),
                         ("no_reader_observed", 0))
        self.assertEqual(w[4, "ba"]["read_status"], "observed")
        self.assertEqual((w[3, "txpkt"]["read_status"], w[3, "txpkt"]["read_count"]),
                         ("unmeasured", None))
        self.assertEqual(r["publication_status"], "incomplete")
        self.assertEqual(verify_lifetime(GEN)["windows"], [])

    def test_local_ordinals_are_not_shared_or_interstage_clocks(self):
        p = pub("ba", at("set", 1, 5), 9)
        r = Access(at("set", 0, 7), "ba", "read", READ_PC, digest=digest(9))
        later_label = replace(r, at=at("after", 1, 11))
        local = verify_lifetime(GEN, stages=[Stage("set"), Stage("after")],
                                accesses=[p, r, later_label])
        self.assertTrue(all(row["relative_to_publication"] == "unordered"
                            and row["matches_publication_word"] is None
                            for row in local["cells"]["ba"]["reads"]))
        shared = verify_lifetime(GEN, stages=[Stage("set", shared_ordinal=True)], accesses=[r, p])
        row = shared["cells"]["ba"]["reads"][0]
        self.assertEqual(row["relative_to_publication"], "after")
        self.assertTrue(row["matches_publication_word"])

    def test_intervening_or_unordered_write_does_not_imply_reads_from(self):
        p = pub("pkt", at("set", 1, 3), 11)
        w = Access(at("set", 0, 6), "pkt", "write", OTHER_PC, digest=digest(0))
        r = Access(at("set", 1, 9), "pkt", "read", READ_PC, digest=digest(0))
        local = verify_lifetime(GEN, stages=[Stage("set")], accesses=[p, w, r])
        row = local["cells"]["pkt"]["reads"][0]
        self.assertEqual(row["relative_to_publication"], "after")
        self.assertIs(row["matches_publication_word"], False)
        self.assertIsNone(row["last_observed_write"])
        self.assertEqual(local["issues"], [])
        shared = verify_lifetime(GEN, stages=[Stage("set", shared_ordinal=True)], accesses=[p, w, r])
        hist = shared["cells"]["pkt"]
        self.assertEqual(hist["reset_writes"], [])
        self.assertEqual(hist["reads"][0]["last_observed_write"], hist["other_writes"][0]["at"])
        self.assertTrue(hist["reads"][0]["matches_last_observed_write"])

    def test_missing_duplicate_and_misattributed_publication(self):
        s = [Stage("set")]
        p = pub("pkt", at("set", 0, 1), 7)
        r = Access(at("set", 0, 5), "pkt", "read", READ_PC, digest=digest(7))
        # A word or operation at a different PC cannot manufacture an anchor.
        missing = verify_lifetime(GEN, stages=s, accesses=[replace(p, pc=OTHER_PC), r])
        self.assertEqual(missing["publication_status"], "incomplete")
        self.assertEqual(missing["cells"]["pkt"]["reads"][0]["relative_to_publication"],
                         "publication_missing")
        for invalid in (replace(p, cell="ba"), replace(p, width=2, digest=digest(7, 2)),
                        replace(p, operation=18), replace(p, reset=True)):
            with self.subTest(invalid=invalid):
                report = verify_lifetime(GEN, stages=s, accesses=[invalid, r])
                self.assertEqual(report["publication_status"], "contradictory")
                self.assertEqual(report["issues"][0]["code"], "publication_site_mismatch")
                self.assertEqual(report["cells"][invalid.cell]["publications"], [])
        repeated = verify_lifetime(GEN, stages=s, accesses=[p, replace(p, at=at("set", 0, 2)), r])
        self.assertEqual(repeated["issues"][0]["code"], "multiple_publications")
        self.assertEqual(repeated["cells"]["pkt"]["reads"][0]["relative_to_publication"],
                         "publication_ambiguous")
        reset = Access(at("set", 0, 3), "ba", "write", RESET_PC, digest=digest(0), reset=True)
        bad_reset = verify_lifetime(GEN, stages=s, accesses=[p, reset])
        self.assertEqual(bad_reset["issues"][0]["code"], "initial_reset_after_publication")

    def test_generation_and_observation_identity_are_checked(self):
        a = Access(at("one", 0, 1), "pkt", "read", READ_PC)
        with self.assertRaisesRegex(ValueError, "mixed reset generations"):
            verify_lifetime(GEN, stages=[Stage("one")],
                            accesses=[a, replace(a, at=replace(a.at, generation="another-case"))])
        with self.assertRaisesRegex(ValueError, "duplicate access point"):
            verify_lifetime(GEN, stages=[Stage("one")], accesses=[a, a])
        with self.assertRaisesRegex(ValueError, "shared ordinal"):
            verify_lifetime(GEN, stages=[Stage("one", shared_ordinal=True)],
                            accesses=[a, replace(a, at=at("one", 1, 1))])

    def test_wait_decisions_remain_a_separate_observation_channel(self):
        first, retry = 0x84004F0A, 0x84004F16
        wait, span = 0x84004F0E, 0x84004F1A
        for site in (first, retry):
            for value, continuation in ((0, wait), (5, span)):
                with self.subTest(site=site, value=value):
                    reg = WaitDecision(at("builder", 1, 1), site, digest(value), continuation)
                    r = verify_lifetime(GEN, stages=[Stage("builder")], decisions=[reg])
                    self.assertTrue(r["wait_decisions"][0]["route_matches"])
                    self.assertEqual(r["wait_decisions"][0]["read_link"], "not_supplied")
                    self.assertTrue(all(not h["reads"] for h in r["cells"].values()))
                    self.assertTrue(all(w["read_count"] is None for w in r["windows"]))
        load = Access(at("builder", 1, 1), "pkt", "read", READ_PC, digest=digest(5))
        linked = WaitDecision(at("builder", 1, 2), retry, digest(5), span, load.at)
        missing = WaitDecision(at("builder", 1, 4), first, next_pc=wait, read_at=at("builder", 1, 3))
        r = verify_lifetime(GEN, stages=[Stage("builder")], accesses=[load], decisions=[missing, linked])
        a, b = r["wait_decisions"]
        self.assertEqual(a["read_link"], "observed")
        self.assertTrue(a["a5_matches_read"])
        self.assertEqual(b["read_link"], "missing")
        self.assertIsNone(b["route_matches"])
        self.assertIsNone(b["a5_is_zero"])
        self.assertEqual(len(r["cells"]["pkt"]["reads"]), 1)

    def test_disagreement_in_witnessed_register_route_or_link_is_reported(self):
        load = Access(at("builder", 1, 1), "ba", "read", READ_PC, digest=digest(0))
        mismatch = WaitDecision(at("builder", 1, 2), 0x84004F16, digest(5), 0x84004F0E, load.at)
        invalid = replace(mismatch, at=at("builder", 2, 3), next_pc=0x84004F1A)
        result = verify_lifetime(GEN, stages=[Stage("builder")], accesses=[load],
                                 decisions=[mismatch, invalid])
        self.assertEqual({i["code"] for i in result["issues"]},
                         {"wait_continuation_mismatch", "a5_read_disagreement", "invalid_decision_read_link"})
        self.assertEqual(result["wait_decisions"][1]["read_link"], "invalid")

    def test_bootstrap_reference_does_not_become_dynamic_evidence(self):
        r, e = bootstrap_docs()
        result = check_bootstrap(r, e)
        self.assertEqual(result["status"], "reference_checked")
        self.assertFalse(result["dynamic_timeline"])
        self.assertEqual(set(result["cohorts"]), {"parent", "child"})
        for cohort in result["cohorts"].values():
            self.assertEqual(set(cohort), set(SITES))
            self.assertIs(cohort["txcheck"]["same_word_as_input"], False)
            self.assertTrue(cohort["pkt"]["prior_is_zero"])
        self.assertNotIn("windows", result)
        self.assertEqual(check_bootstrap(None, e)["status"], "missing")
        e["cohorts"]["parent"]["resources"]["pkt"] = []
        self.assertEqual(check_bootstrap(r, e)["status"], "missing")

    def test_bootstrap_disagreement_is_not_accepted(self):
        r, e = bootstrap_docs()
        e["cohorts"]["child"]["resources"]["ba"][0]["width"] = 2
        with self.assertRaisesRegex(ValueError, "bootstrap effect disagreement"):
            check_bootstrap(r, e)


if __name__ == "__main__":
    unittest.main()
