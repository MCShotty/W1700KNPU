"""Synthetic, independent normalized rows; no import of the implementation's catalogue."""
import unittest
from dataclasses import replace

import w26_families as f


# Source-derived test vectors, not copies obtained from REFERENCE_SITES at runtime.
BOOT_SECONDARY = f.SiteFacts(
    0x84004e76, 0x84004ed2, "index-fill", "gp+0x7e0",
    ("0x3e901ba4", "gp+0x7d8"), (("setup", "0x3e901b9c"), ("setup", "0x3e901ba8")),
    0x4000, (0x84005200, 0x8a),
)
BOOT_REGULAR = f.SiteFacts(
    0x84004e76, 0x84004ef6, "index-fill", "gp+0x7dc",
    ("0x3e901bb4", "gp+0x7ec"), (("setup", "0x3e901bb8"), ("setup", "0x3e901bc4")),
    0x7000, (0x84005200, 0x12),
)
REINIT = f.SiteFacts(
    0x84004e1c, 0x84004e42, "index-fill", "gp+0x7e0", ("0x3e901ba4", "gp+0x7d8"),
    (("acquire", "0x3e901ba8"), ("acquire", "0x3e901b9c"),
     ("release", "0x3e901ba8"), ("tail-release", "0x3e901b9c")), 0x4000,
)
REGULAR_PUT = f.SiteFacts(
    0x84004b96, 0x84004be8, "put", "gp+0x7dc", ("gp+0x7ec",),
    (("acquire", "0x3e901bc4"), ("tail-release", "0x3e901bc4")), wrap_operand="gp-0x7e8",
)
REGULAR_POP = f.SiteFacts(
    0x84004c16, 0x84004c9a, "pop", "gp+0x7dc", ("0x3e901bb4", "gp+0x7ec"),
    (("inline-acquire", "0x3e901bb8"), ("inline-release", "0x3e901bb8")),
    wrap_operand="gp-0x7e8",
)
SECONDARY_PUT = f.SiteFacts(
    0x84004d0e, 0x84004d44, "put", "gp+0x7e0", ("gp+0x7d8",),
    (("acquire", "0x3e901ba8"), ("tail-release", "0x3e901ba8")), wrap_operand=0x4000,
)
SECONDARY_POP = f.SiteFacts(
    0x84004d80, 0x84004dea, "pop", "gp+0x7e0", ("0x3e901ba4", "gp+0x7d8"),
    (("acquire", "0x3e901b9c"), ("release", "0x3e901b9c")), wrap_operand=0x4000,
)
W20 = f.SiteFacts(
    "w19_id_ring_init", None, "index-fill", "0x3e904634", ("0x3e903950", "0x3e901f40"),
    halfwords=0x2000, getter=(0x84005200, 0x106),
)
SCRATCH = f.SiteFacts(0x84004e76, 0x84004f1e, "zero-fill", "0x3e90469c", halfwords=0x7000)
PUBLISH = f.SiteFacts(0x84004e76, 0x84004f34, "publish", "0x3e901bc0", getter=(0x84005200, 0x1d))


def original(*facts):
    return tuple(f.Observation("original", row) for row in facts)


ALL = original(BOOT_SECONDARY, BOOT_REGULAR, REINIT, REGULAR_PUT, REGULAR_POP,
               SECONDARY_PUT, SECONDARY_POP, W20, SCRATCH, PUBLISH)


def s9_fixture():
    """An invented s9-shaped example, not a generated or authenticated receipt."""
    rows = {}
    for hart in (0, 7):
        for suffix, old_slot, next_slot in (("penultimate", 0x3ffe, 0x3fff), ("last", 0x3fff, 0)):
            for stats in (False, True):
                rows[f"h{hart}:{suffix}:{int(stats)}"] = dict(
                    old_slot=old_slot, next=next_slot, id=0x3fff, total=0,
                    stats=0 if stats else 0xffffffff, stats_present=stats,
                    consumer=old_slot - 4, ordered="synthetic-events", whole_table="synthetic-table",
                    table_storage_bytes=0x8008,
                )
    return dict(pair="synthetic-pair", cases=rows, primary_table_entries=0x4000, physical=False,
                scope=("Pre-owned fixture matching the native initializer's first table extent, "
                       "not a live device mapping."))


class CodeEvidenceTests(unittest.TestCase):
    def test_joins_complete_only_with_matching_sites(self):
        report = f.join_code(ALL)
        self.assertEqual([row.status for row in report.findings], ["matched"] * 10)
        by_family = {join.family: join for join in report.families}
        self.assertEqual({family: join.matched for family, join in by_family.items()}, {
            "regular_w25": ("boot.regular", "regular.put", "regular.pop"),
            "secondary_native": ("boot.secondary", "reinit.secondary", "secondary.put", "secondary.pop"),
            "w20_106": ("w20.startup",),
        })
        self.assertTrue(all(j.complete for j in by_family.values()))
        self.assertIn("boot.scratch", report.accepted_sites)
        self.assertIn("boot.1d", report.accepted_sites)
        self.assertEqual(report.conflicts, ())
        partial = f.join_code(original(BOOT_REGULAR, REGULAR_PUT, REGULAR_PUT))
        reg = next(j for j in partial.families if j.family == f.REGULAR)
        self.assertFalse(reg.complete)
        self.assertEqual(reg.missing, ("regular.pop",))

    def test_transposed_4000_7000_counts_cannot_join(self):
        obs = original(replace(BOOT_SECONDARY, halfwords=0x7000),
                       replace(BOOT_REGULAR, halfwords=0x4000), replace(REINIT, halfwords=0x7000))
        got = f.join_code(obs)
        self.assertEqual(got.accepted_sites, ())
        self.assertEqual({row.differences for row in got.findings}, {("halfwords",)})
        for family, wrong, right in ((f.REGULAR, 0x4000, 0x7000), (f.SECONDARY, 0x7000, 0x4000)):
            with self.subTest(family=family):
                self.assertEqual(f.classify_claim(obs, family, "initial_fill", wrong).status, "unresolved")
                self.assertEqual(f.classify_claim(ALL, family, "initial_fill", right).status, "supported")
                bad = f.classify_claim(ALL, family, "initial_fill", wrong)
                self.assertEqual((bad.status, bad.proved_value), ("contradicted", right))

    def test_all_anchor_fields_matter_at_the_same_pc(self):
        vector = (
            (BOOT_SECONDARY, "getter", (0x84005200, 0x12)),
            (BOOT_SECONDARY, "entry", 0x84004e1c),
            (BOOT_REGULAR, "slot", "gp+0x7e0"),
            (BOOT_REGULAR, "cursors", BOOT_SECONDARY.cursors),
            (REINIT, "slot", "gp+0x7dc"),
            (REINIT, "getter", (0x84005200, 0x8a)),
            (REINIT, "sync", REINIT.sync[:2] + (("release", "0x3e901b9c"), ("tail-release", "0x3e901ba8"))),
            (REGULAR_PUT, "sync", REGULAR_POP.sync),
            (REGULAR_POP, "cursors", REGULAR_POP.cursors[::-1]),
            (W20, "sync", (("setup", "0x3e901b9c"),)),
            (W20, "slot", "gp+0x7e0"),
        )
        for row, field, wrong in vector:
            with self.subTest(entry=row.entry, field=field):
                got = f.classify_site(original(replace(row, **{field: wrong}))[0])
                self.assertEqual((got.status, got.differences), ("contradicted", (field,)))

    def test_quarantine_beats_matching_shape_even_at_known_original_pc(self):
        selected = f.Observation("selected_redirect", BOOT_REGULAR)
        self.assertEqual(f.classify_site(selected), f.SiteFinding("quarantined"))
        self.assertEqual(f.classify_site(f.Observation("selected_redirect", object())).status, "quarantined")
        self.assertEqual(f.classify_site(f.Observation("unknown", BOOT_REGULAR)).status, "unresolved")
        self.assertEqual(f.classify_claim([selected], f.REGULAR, "initial_fill", 0x7000).status, "unresolved")
        self.assertEqual(f.join_code((*original(BOOT_REGULAR), selected)).accepted_sites, ("boot.regular",))
        self.assertEqual(f.classify_site(original(replace(BOOT_REGULAR, anchor=0x84059000))[0]).status,
                         "unresolved")

    def test_contradictory_original_observations_block_only_their_site(self):
        obs = original(BOOT_REGULAR, replace(BOOT_REGULAR, halfwords=0x4000), BOOT_SECONDARY)
        for records in (obs, obs[::-1]):
            got = f.join_code(records)
            self.assertEqual(got.conflicts, ("boot.regular",))
            self.assertEqual(got.accepted_sites, ("boot.secondary",))
            self.assertEqual(f.classify_claim(records, f.REGULAR, "initial_fill", 0x7000).status, "unresolved")

    def test_scratch_publish_and_reinit_do_not_establish_a_second_boot_fill(self):
        aux = original(SCRATCH, PUBLISH, REINIT)
        self.assertEqual(f.classify_claim(aux, f.REGULAR, "initial_fill", 0x7000).status, "unresolved")
        self.assertEqual(f.classify_claim(aux, f.SECONDARY, "initial_fill", 0x4000).status, "unresolved")
        self.assertEqual(f.classify_claim(aux, f.SECONDARY, "reinit_fill", 0x4000).status, "supported")
        self.assertEqual(f.classify_claim(aux, f.REGULAR, "reinit_fill", 0x7000).status, "unresolved")
        got = f.classify_site(original(replace(SCRATCH, operation="index-fill"))[0])
        self.assertEqual((got.status, got.differences), ("contradicted", ("operation",)))
        self.assertEqual(f.W26_SH_REJOINS, ((0x84004ed2, 0x84004ede), (0x84004ef6, 0x84004f02),
                                           (0x84004f1e, 0x84004f28), (0x84004e42, 0x84004e4e)))

    def test_runtime_wrap_operand_is_not_the_fill_extent(self):
        self.assertEqual(f.classify_claim(ALL, f.REGULAR, "wrap_operand", "gp-0x7e8").status, "supported")
        for wrong in (0x4000, 0x7000, "gp+0x7e8"):
            got = f.classify_claim(ALL, f.REGULAR, "wrap_operand", wrong)
            self.assertEqual((got.status, got.proved_value), ("contradicted", "gp-0x7e8"))
        self.assertEqual(f.classify_claim(ALL, f.SECONDARY, "wrap_operand", 0x4000).status, "supported")
        self.assertEqual(f.classify_claim(original(SECONDARY_PUT), f.SECONDARY,
                                          "wrap_operand", 0x4000).status, "unresolved")
        self.assertEqual(f.classify_claim(ALL, f.W20, "initial_fill", 0x2000).status, "supported")
        self.assertEqual(f.classify_claim(ALL, f.W20, "wrap_operand", 0x2000).status, "unresolved")

    def test_false_runtime_claims_do_not_gain_support(self):
        for family in (f.REGULAR, f.SECONDARY, f.W20):
            for kind, value in (("runtime_capacity", 0x4000), ("runtime_capacity", 0x7000),
                                ("runtime_capacity", 0x2000), ("live_configuration", 0x7000),
                                ("alias", (f.REGULAR, f.SECONDARY)), ("alias", False),
                                ("physical_ring", True), ("physical_ring", False)):
                with self.subTest(family=family, kind=kind, value=value):
                    got = f.classify_claim(ALL, family, kind, value)
                    self.assertEqual((got.status, got.proved_value), ("unresolved", None))

    def test_batch_and_shape_bounds(self):
        with self.assertRaises(ValueError):
            f.join_code([ALL[0]] * 65)
        with self.assertRaises(ValueError):
            f.join_code(iter(ALL))
        for row in (replace(BOOT_SECONDARY, halfwords=16384.0), replace(BOOT_SECONDARY, anchor=True),
                    replace(BOOT_SECONDARY, slot="x" * 65), replace(BOOT_SECONDARY, sync=(("setup",),))):
            self.assertEqual(f.classify_site(original(row)[0]).status, "invalid")
        self.assertEqual(f.classify_claim(ALL, f.REGULAR, "initial_fill", True).status, "invalid")


class ReceiptTests(unittest.TestCase):
    def test_fixture_extent_is_not_a_code_join(self):
        got = f.classify_receipt(s9_fixture())
        self.assertEqual((got.status, got.fixture_entries, got.case_count, got.family),
                         ("fixture_only", 0x4000, 8, None))
        self.assertEqual(f.classify_receipt(s9_fixture(), path="original").status, "fixture_only")
        self.assertEqual(f.classify_claim([got], f.SECONDARY, "initial_fill", 0x4000).status, "unresolved")

    def test_fixture_binding_requires_original_regular_pair_not_matching_number(self):
        regular = f.FixtureBinding(*original(REGULAR_PUT, REGULAR_POP))
        self.assertEqual(f.classify_receipt(s9_fixture(), binding=regular).status, "fixture_only")
        joined = f.classify_receipt(s9_fixture(), path="original", binding=regular)
        self.assertEqual((joined.status, joined.family, joined.fixture_entries),
                         ("joined_fixture", f.REGULAR, 0x4000))
        for bad in (f.FixtureBinding(*original(SECONDARY_PUT, SECONDARY_POP)),
                    f.FixtureBinding(*original(REGULAR_PUT, replace(REGULAR_POP, cursors=REINIT.cursors))),
                    f.FixtureBinding(*original(REGULAR_PUT, replace(REGULAR_POP, wrap_operand=0x4000)))):
            got = f.classify_receipt(s9_fixture(), path="original", binding=bad)
            self.assertEqual((got.status, got.family), ("fixture_only", None))

    def test_selected_redirect_receipts_remain_quarantined(self):
        regular = f.FixtureBinding(*original(REGULAR_PUT, REGULAR_POP))
        redirected = replace(regular, put=f.Observation("selected_redirect", REGULAR_PUT))
        for payload, path, binding in ((None, "selected_redirect", regular),
                                       (s9_fixture(), "selected_redirect", regular),
                                       (s9_fixture(), "original", redirected)):
            got = f.classify_receipt(payload, path=path, binding=binding)
            self.assertEqual((got.status, got.fixture_entries, got.family, got.case_count),
                             ("quarantined", None, None, 0))

    def test_bad_scope_extent_and_runtime_fields_fail_closed(self):
        for change in (dict(primary_table_entries=0x7000), dict(physical=True), dict(physical=0),
                       dict(scope="live device"), dict(runtime_capacity=0x4000), dict(alias=False),
                       dict(pair="a" * 129), dict(cases={})):
            with self.subTest(change=change):
                receipt = s9_fixture()
                receipt.update(change)
                got = f.classify_receipt(receipt)
                self.assertEqual((got.status, got.family), ("invalid", None))

    def test_receipt_projects_all_cases_and_checks_present_and_absent_stats(self):
        for key, field, wrong in (("h7:last:1", "next", 0x4000), ("h0:penultimate:0", "next", 0),
                                  ("h0:last:0", "stats", 0), ("h0:last:1", "stats_present", 1),
                                  ("h7:penultimate:1", "total", False), ("h0:last:0", "id", 0x4000),
                                  ("h7:last:0", "table_storage_bytes", (1 << 20) + 1)):
            with self.subTest(case=key, field=field):
                receipt = s9_fixture()
                receipt["cases"][key][field] = wrong
                got = f.classify_receipt(receipt)
                self.assertEqual(got.status, "invalid")
                self.assertIn(key, got.reason)
        receipt = s9_fixture()
        del receipt["cases"]["h0:last:0"]
        self.assertEqual(f.classify_receipt(receipt).status, "invalid")


if __name__ == "__main__":
    unittest.main()
