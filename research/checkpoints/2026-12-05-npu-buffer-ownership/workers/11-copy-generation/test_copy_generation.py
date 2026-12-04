"""Inert matcher fixtures and integration checks against the actual catalogue."""

from dataclasses import replace
import json
import os
import unittest

from engine_ticket import Lane, Record, Ticket, compare_window
from verify_copy_generation import EvidenceError, read_catalog, verify_documents


LANE = Lane("fixture-trace", "fixture-gdma", 0)
TAG = Ticket("fixture-owner", "fixture-boot", "fixture-session", 3, 12, "ticket-8")
PROGRAM = Record(LANE, 10, "programmed", TAG)
COMPLETION = Record(LANE, 16, "engine_completion", TAG)
ROOT = os.environ.get("GDMA_SOURCE_ROOT")


class TicketComparison(unittest.TestCase):
    def test_exact_identity_matches_only_the_record_not_retirement(self):
        # Independent lane samples do not acquire the ticket or a new value.
        busy = Record(LANE, 12, "bus_busy", value=True)
        done = Record(LANE, 13, "done_bit", value=True)
        result = compare_window(PROGRAM, [COMPLETION, done, busy], through=20)
        self.assertEqual(result["ticket_status"], "matched")
        self.assertTrue(result["matching_engine_ticket"])
        self.assertEqual(result["matching_completion_ordinal"], 16)
        self.assertEqual(result["lane_samples_not_bound_to_ticket"], {
            "ct0_enable": [], "bus_busy": [{"ordinal": 12, "value": True}],
            "done_bit": [{"ordinal": 13, "value": True}],
        })
        self.assertFalse(result["physical_retirement_proven"])
        self.assertFalse(result["all_five_drain_domains_protected_proven"])
        self.assertFalse(result["reclaim_or_restart_authorized"])

    def test_different_generation_or_other_tag_component_not_a_match(self):
        for field, value in (("generation", 11), ("ticket_id", "another-ticket"),
                             ("session", "another-session"), ("owner", "another-owner"),
                             ("boot", "another-boot"), ("hart", 2)):
            with self.subTest(field=field):
                candidate = replace(COMPLETION, ticket=replace(TAG, **{field: value}))
                result = compare_window(PROGRAM, [candidate], through=20)
                self.assertEqual(result["ticket_status"], "identity_mismatch")
                self.assertFalse(result["matching_engine_ticket"])
                self.assertEqual(result["rejected_completion_records"][0]["different_fields"], [field])

    def test_cannot_join_a_nearby_channel_instance_or_capture(self):
        for field, value in (("channel", 3), ("engine_instance", "another-gdma"),
                             ("capture", "another-trace")):
            with self.subTest(field=field):
                other = replace(LANE, **{field: value})
                candidate = replace(COMPLETION, lane=other, ordinal=11)
                raw = Record(other, 14, "done_bit", value=True)
                result = compare_window(PROGRAM, [candidate, raw], through=20)
                self.assertEqual(result["ticket_status"], "identity_mismatch")
                self.assertEqual(result["rejected_completion_records"][0]["different_fields"], [field])
                self.assertEqual(result["lane_samples_not_bound_to_ticket"]["done_bit"], [])

    def test_ambiguous_absence_enable_clear_no_done_no_coverage(self):
        samples = [Record(LANE, 12, "ct0_enable", value=False),
                   Record(LANE, 13, "done_bit", value=False)]
        result = compare_window(PROGRAM, samples, through=20)
        self.assertTrue(result["command_programmed"])
        self.assertEqual(result["ticket_status"], "ambiguous")
        self.assertIn("coverage", result["reason"])
        self.assertEqual(result["lane_samples_not_bound_to_ticket"]["bus_busy"], [])
        self.assertIsNone(result["matching_completion_ordinal"])
        covered = compare_window(PROGRAM, samples, through=20, complete_event_coverage=True)
        self.assertEqual(covered["ticket_status"], "absent_in_covered_window")
        self.assertFalse(covered["physical_retirement_proven"])

    def test_done_bit_or_untagged_events_never_supply_identity(self):
        for candidate in (Record(LANE, 12, "done_bit", value=True), replace(COMPLETION, ticket=None)):
            with self.subTest(kind=candidate.kind):
                result = compare_window(PROGRAM, [candidate], through=20, complete_event_coverage=True)
                self.assertEqual(result["ticket_status"], "ambiguous")
                self.assertFalse(result["matching_engine_ticket"])
        result = compare_window(replace(PROGRAM, ticket=None), [COMPLETION], through=20)
        self.assertEqual(result["ticket_status"], "ambiguous")
        self.assertIn("programming event", result["reason"])

    def test_earlier_or_later_record_cannot_fill_the_window(self):
        early = compare_window(PROGRAM, [replace(COMPLETION, ordinal=9)], through=20)
        self.assertFalse(early["matching_engine_ticket"])
        self.assertEqual(early["rejected_completion_records"][0]["reason"], "outside_program_window")
        late = compare_window(PROGRAM, [COMPLETION], through=15, complete_event_coverage=True)
        self.assertEqual(late["ticket_status"], "absent_in_covered_window")
        self.assertIsNone(late["matching_completion_ordinal"])

    def test_ticket_reuse_duplicate_completion_and_intervening_unknown_launch(self):
        for extra in (replace(PROGRAM, ordinal=11), replace(COMPLETION, ordinal=17),
                      replace(PROGRAM, ordinal=11, ticket=None)):
            with self.subTest(extra=extra):
                result = compare_window(PROGRAM, [COMPLETION, extra], through=20)
                self.assertEqual(result["ticket_status"], "ambiguous")
                self.assertIsNone(result["matching_completion_ordinal"])


@unittest.skipUnless(ROOT, "Set GDMA_SOURCE_ROOT to run against the original s1–s7 checkout")
class RealCatalogue(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = read_catalog(ROOT)

    def mutate_json(self, sid, mutate):
        inputs = dict(self.inputs)
        value = json.loads(inputs[sid])
        mutate(value)
        inputs[sid] = json.dumps(value).encode("utf-8")
        return inputs

    def test_checked_projections_and_non_links(self):
        report = verify_documents(self.inputs)
        self.assertEqual(set(report["sources"]), {f"s{i}" for i in range(1, 8)})
        routes = report["known_routes"]
        self.assertEqual([(r["hart"], r["route"][-1]["call"], r["channel"]) for r in routes["routes"]],
                         [(2, "0x8400eb32", 1), (3, "0x8400f198", 0), (3, "0x8400f58e", 3)])
        self.assertFalse(routes["owner_inventory_closed"])
        guard = report["guard_receipt"]
        self.assertEqual(guard["reported_success_case_count"], 48)
        self.assertEqual(guard["rejected_owner_limit_count"], 65)
        self.assertEqual(guard["poll_limit_in_receipt"], 64)
        self.assertNotEqual(guard["reported_test_elf_sha256"], guard["reported_default_elf_separately_in_s4"]["sha256"])
        failures = guard["failure_retention"]
        self.assertEqual(len(failures), 9)
        busy = failures["busy_before_start"]["device"]
        self.assertTrue(busy["recorded_enable"])
        self.assertFalse(busy["command_programmed_in_model"])
        self.assertIsNone(busy["independent_bus_busy_sample"])
        preclear = failures["preclear_not_observed"]["device"]
        self.assertEqual(preclear["done_clear_write_count"], 1)
        self.assertFalse(preclear["command_programmed_in_model"])
        self.assertEqual(failures["done_while_active"]["device"], failures["missing_completion"]["device"])
        for name in ("done_while_active", "missing_completion", "idle_without_done"):
            with self.subTest(name=name):
                row = failures[name]
                self.assertEqual(row["guard_result"], "TIMEOUT")
                self.assertTrue(row["retained_after_late_modeled_completion"])
                self.assertEqual(row["device"]["programmed_ct0"], "0x4c0023")
                self.assertFalse(row["device"]["recorded_enable"])
                self.assertIsNone(row["device"]["raw_done_bit_history"])
                self.assertIsNone(row["device"]["independent_bus_busy_sample"])
                self.assertIsNone(row["device"]["explicit_engine_ticket"])
        ack = failures["postclear_not_observed"]
        self.assertEqual(ack["guard_result"], "ACK_FAILED")
        self.assertEqual(ack["device"]["done_clear_write_count"], 2)  # A write isn't a clear readback.
        self.assertTrue(guard["stop_inflight_in_model"]["no_ack_from_copy_helper"])
        stop = report["mailbox_stop_receipt"]
        self.assertTrue(stop["reported_lineage_within_receipt"]["discover_nonce_equals_bind_nonce"])
        self.assertTrue(stop["control_checks"]["10"]["workers_parked_by_words"])
        self.assertFalse(stop["control_checks"]["10"]["reclaimable_by_words"])
        generation = report["generation_identity"]
        self.assertIsNone(generation["engine_generation_observed"])
        self.assertFalse(generation["matching_engine_ticket_established"])
        self.assertFalse(generation["copy_to_mailbox_stop_generation_link_established"])
        drain = report["drain_protection"]
        self.assertEqual(drain["modeled_drain_fields_named_in_s7"], ["INGRESS"])
        self.assertEqual(drain["five_named_retirement_edges_in_s7"], dict.fromkeys(
            ("adapter_retire", "copy_retire", "ppe_tunnel_retire", "qdma_retire", "wfdma_retire"), "unproven"))
        self.assertFalse(drain["all_five_drain_domains_protected_proven"])
        self.assertEqual(drain["pending_tx_owner"], "retain")

    def test_changed_site_rejected_even_with_same_image_label(self):
        def change(value):
            value["known_root_routes"][0]["route"][-1]["call"] = "0x8400f198"
        with self.assertRaisesRegex(EvidenceError, r"s2\.known_root_routes"):
            verify_documents(self.mutate_json("s2", change))

    def test_cannot_treat_ambiguous_guard_record_as_success(self):
        def change(value):
            value["failure_retention"]["idle_without_done"]["result"] = 0
        with self.assertRaisesRegex(EvidenceError, r"s3\.failure_retention"):
            verify_documents(self.mutate_json("s3", change))

    def test_altered_guard_source_rejected(self):
        inputs = dict(self.inputs)
        original = inputs["s5"]
        inputs["s5"] = original.replace(b" && !(read32(base + 8) & GDMA_ENABLE)", b"", 1)
        self.assertNotEqual(original, inputs["s5"])
        with self.assertRaisesRegex(EvidenceError, "s5 source"):
            verify_documents(inputs)

    def test_artifact_identity_not_a_substitute_for_stop_capture_owner(self):
        digest = json.loads(self.inputs["s3"])["elf_sha256"]
        with self.assertRaisesRegex(EvidenceError, r"s7\.full_owner"):
            verify_documents(self.mutate_json("s7", lambda value: value.update(full_owner=digest)))

    def test_new_platform_retirement_claim_rejected(self):
        def change(value):
            value["ownership_graph"]["edge_platform_retirement"]["copy_retire"] = "proven"
        with self.assertRaisesRegex(EvidenceError, r"s7\.ownership_graph"):
            verify_documents(self.mutate_json("s7", change))

    def test_duplicate_receipt_key_rejected(self):
        inputs = dict(self.inputs)
        inputs["s2"] = inputs["s2"].replace(b"{", b'{"passed": true,', 1)
        with self.assertRaisesRegex(EvidenceError, "duplicate key"):
            verify_documents(inputs)


if __name__ == "__main__":
    unittest.main()
