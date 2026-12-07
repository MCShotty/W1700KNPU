"""Focused offline tests: python -m unittest -v test_continuity.

Historical fixtures use the checked field subset of s2/s3. The later cases are
in-memory observations for unit control only: no measured post-SET receipt
format, firmware behavior or wire/protocol constants are implied by them.
"""
from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest

from continuity import ExpectedCall, ObservedCall, PostSetObservations, main, verify


def historical_pair():
    calls = [dict(to=symbol) for symbol in (
        "mt7996_mmio_probe", "mt76_alloc_device", "mt76_npu_init", "airoha_npu_get")]
    calls.extend([
        dict(caller="mt76_npu_init", to="airoha_npu_wlan_init_session",
             kind="BLR", call_pc=285274600, link=285274604, entry=302005072,
             target_matches=True),
        dict(caller="airoha_npu_wlan_init_session", to="airoha_npu_wlan_init_memory",
             kind="BL", call_pc=302005468, link=302005472, entry=302004832,
             target_matches=True),
    ])
    frames, callbacks = [], []
    for i, (api, link) in enumerate(zip((18, 32, 8, 23, 7, 12),
            (302004908, 302004956, 302004956, 302004956, 302004956, 302004988))):
        digest = f"{i + 100:064x}"
        frames.append(dict(serial=i + 2, api=api, header=17 if not i else 16,
                           bytes=12, flags=7, host_service_link=301992108,
                           request=digest, reply=digest))
        callbacks.append(dict(replied=True, reply=digest, status=[7], result=0,
                              entry=302004008, ret=302004172, link=link, resume=link))
        calls.append(dict(caller="airoha_npu_wlan_init_memory", to="airoha_npu_wlan_cmd_with_retry",
                          call_pc=link - 4, entry=302004008, link=link, kind="BL", target_matches=True))
    pci_cohort = dict(physical=False, companion_returned=True, zero_radio_before_pci=True,
                       primary_returned=False, endpoint_entered=False, discovery=[dict(serial=1)],
                       calls=calls, frames=frames, commands=callbacks,
                       inner_return=dict(link=302005472, pc=302005004, result=0),
                       module_pins={
                           "airoha_npu.ko": "b25e74a7abd43348317c1356d74d49fc26919f8a718bbec226470bfc6da20e29",
                           "mt76-connac-lib.ko": "d31505522029992b45f9c553f6ad35bc2e61ef1a4f8e180b11ffb32bbb7e9118",
                           "mt76.ko": "8a040f3bef89fcfe4863e5b643ff6358895e036d89765be0caca76421b571b62",
                           "mt7996e.ko": "257f54d17723c75dd3508550e838f73b12e5459d9c5ef446a8fb0e693b2e525d",
                       })
    outer_cohort = dict(indirect=[dict(link=285274604, pc=285274600, receiver="published-provider",
                                      register=1, target=302005072, word=3594453024)],
                        success_prefix=[[302005472, 704644086], [302005476, 905968000],
                                        [302005480, 2853635040], [302005484, 1384120353]],
                        next_call=dict(operation="BIND", entered=False, returned=False, pc=302005488,
                                       symbol="npu_linux_control_exchange", target=302018896,
                                       word=2483031320))
    pci = dict(schema="w30-pci/v1", physical=False,
               scope="checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET",
               cohorts=dict(parent=pci_cohort, child=deepcopy(pci_cohort)))
    outer = dict(schema="w30-outer-boundary/v1", physical=False, additional_requests=0,
                 primary_returned=False,
                 scope="normal-real-PCI/success-fallthrough/stop-before-next-control-call",
                 pci="4bbd69a5bcdbc246b51e12b2192d6be81bd9aaa57e1c071ade050abc0febbcdf",
                 cohorts=dict(parent=outer_cohort, child=deepcopy(outer_cohort)))
    return pci, outer


def sample_observations(first_sequence=41):
    plan = (ExpectedCall("BIND", 302005488, 302018896, 302005492),
            ExpectedCall("unit-poll", 100, 200, 104, status_poll=True))
    rows = []
    for step, seq in zip(plan, (first_sequence, first_sequence + 9)):
        rows.append(ObservedCall(step.operation, step.call_pc, step.entry_pc, step.resume_pc,
                                 guest_executed=True, firmware_accepted=True, host_accepted=True,
                                 reply_observed=True, reply_for_request=True,
                                 request_sequence=seq, reply_sequence=seq,
                                 next_expected_sequence=seq + 9,
                                 same_session=True, same_boot=True, same_owner=True))
    return PostSetObservations(pinned_pci_reset_run=True,
                               completed_set_apis=(18, 32, 8, 23, 7, 12), ordered_same_run=True,
                               sequence_at_boundary=first_sequence, plan=plan, exchanges=tuple(rows),
                               provider_returned=True, provider_resume_pc=285274604,
                               provider_succeeded=True, endpoint_entered=False)


class HistoricalTests(unittest.TestCase):
    def test_six_callbacks_and_static_next_call_are_not_continuation(self):
        result = verify(*historical_pair())
        self.assertEqual(result["historical_baseline"]["state"], "verified")
        self.assertEqual(result["post_set"]["state"], "missing_evidence")
        for cohort in ("parent", "child"):
            old = result["historical_baseline"]["cohorts"][cohort]
            self.assertEqual(old["matching_set_returns"], 6)
            self.assertIs(old["control_bind_entered_at_cutoff"], False)
            new = result["post_set"]["cohorts"][cohort]
            self.assertIsNone(new["control_bind_entry_observed"])
            self.assertIsNone(new["provider_returned"])

    def test_echo_does_not_substitute_for_callback_return(self):
        pci, outer = historical_pair()
        pci["cohorts"]["parent"]["commands"][5]["result"] = False  # not integer zero
        result = verify(pci, outer)["historical_baseline"]["cohorts"]
        self.assertIn("set[5].callback.result", result["parent"]["disagreements"])
        self.assertEqual(result["parent"]["matching_set_returns"], 5)
        self.assertEqual(result["child"]["matching_set_returns"], 6)

    def test_correlates_consumed_set_reply_and_checks_historical_cutoff(self):
        pci, outer = historical_pair()
        pci["cohorts"]["child"]["commands"][0]["reply"] = "f" * 64
        outer["cohorts"]["child"]["next_call"]["entered"] = True
        result = verify(pci, outer)["historical_baseline"]["cohorts"]["child"]
        self.assertIn("set[0].recorded_echo", result["disagreements"])
        self.assertIn("outer.next_call.entered", result["disagreements"])
        self.assertIsNone(result["control_bind_entered_at_cutoff"])

    def test_cli_reports_missing_and_never_echoes_bad_receipt(self):
        pci, outer = historical_pair()
        with tempfile.TemporaryDirectory() as root:
            p, o = Path(root) / "p.json", Path(root) / "o.json"
            p.write_text(json.dumps(pci), encoding="utf-8")
            o.write_text(json.dumps(outer), encoding="utf-8")
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main([str(p), str(o)]), 2)
            self.assertEqual(json.loads(out.getvalue())["post_set"]["state"], "missing_evidence")
            p.write_text('{"schema":"input-marker", "schema":"duplicate"}', encoding="utf-8")
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main([str(p), str(o)]), 1)
            self.assertNotIn("input-marker", out.getvalue())


class PostSetTests(unittest.TestCase):
    def setUp(self):
        self.parent = sample_observations()
        self.child = sample_observations(first_sequence=291)

    def paired(self, parent):
        return verify(post_set=dict(parent=parent, child=self.child))["post_set"]

    def parent_exchange(self, index, **updates):
        rows = list(self.parent.exchanges)
        rows[index] = replace(rows[index], **updates)
        return self.paired(replace(self.parent, exchanges=tuple(rows)))["cohorts"]["parent"]

    def test_status_poll_needs_no_readiness_and_sequences_are_cohort_local(self):
        result = self.paired(self.parent)
        self.assertEqual(result["state"], "verified")
        self.assertIs(result["same_verified_control_path"], True)
        parent = result["cohorts"]["parent"]
        self.assertEqual(parent["verified_control_prefix"], 2)
        self.assertEqual(parent["verified_status_polls"], 1)
        self.assertIs(parent["control_bind_entry_observed"], True)
        self.assertIs(parent["pci_endpoint_entered"], False)

    def test_sequence_checked_against_boundary_predecessor_and_reply(self):
        row = self.parent_exchange(0, request_sequence=7, reply_sequence=7)
        self.assertIn("exchange[0].sequence_continuation", row["disagreements"])
        row = self.parent_exchange(1, request_sequence=51, reply_sequence=49)
        self.assertIn("exchange[1].sequence_continuation", row["disagreements"])
        self.assertIn("exchange[1].reply_sequence_matches_request", row["disagreements"])
        self.assertEqual(row["verified_control_prefix"], 1)
        row = self.parent_exchange(0, next_expected_sequence=None)
        self.assertIn("exchange[0].next_expected_sequence", row["missing"])
        self.assertEqual(row["state"], "missing_evidence")

    def test_equality_reply_and_acceptance_are_independent_observations(self):
        for key in ("same_session", "same_boot", "same_owner", "guest_executed",
                    "firmware_accepted", "host_accepted", "reply_observed", "reply_for_request"):
            with self.subTest(key=key):
                row = self.parent_exchange(1, **{key: None})
                self.assertEqual(row["state"], "missing_evidence")
                self.assertIn(f"exchange[1].{key}", row["missing"])
                row = self.parent_exchange(1, **{key: False})
                self.assertEqual(row["state"], "not_verified")
                self.assertIn(f"exchange[1].{key}", row["disagreements"])
                self.assertEqual(row["verified_status_polls"], 0)

    def test_reordering_or_repeating_runtime_rows_does_not_prove_continuity(self):
        bind, poll = self.parent.exchanges
        reordered = self.paired(replace(self.parent, exchanges=(poll, bind)))
        self.assertIn("exchange[0].operation", reordered["cohorts"]["parent"]["disagreements"])
        repeated = self.paired(replace(self.parent, exchanges=(bind, poll, poll)))
        self.assertIn("exchanges.rows", repeated["cohorts"]["parent"]["disagreements"])
        incomplete = self.paired(replace(self.parent, exchanges=(bind,), provider_returned=None,
                                         provider_resume_pc=None, provider_succeeded=None))
        self.assertEqual(incomplete["state"], "missing_evidence")
        self.assertIn("exchanges.rows", incomplete["cohorts"]["parent"]["missing"])
        self.assertIsNone(incomplete["same_verified_control_path"])

    def test_parent_can_run_same_controls_without_childs_provider_return(self):
        result = self.paired(replace(self.parent, provider_returned=False,
                                     provider_resume_pc=None, provider_succeeded=None))
        self.assertEqual(result["state"], "not_verified")
        self.assertIs(result["same_verified_control_path"], True)
        self.assertIs(result["cohorts"]["parent"]["provider_returned"], False)
        self.assertEqual(result["cohorts"]["child"]["state"], "verified")

    def test_endpoint_and_inner_return_do_not_substitute_for_provider_boundary(self):
        result = self.paired(replace(self.parent, endpoint_entered=True,
                                     provider_resume_pc=302005472))["cohorts"]["parent"]
        self.assertIs(result["control_bind_entry_observed"], True)
        self.assertIs(result["pci_endpoint_entered"], True)
        self.assertIn("pci_endpoint_entered", result["disagreements"])
        self.assertIn("provider_resume_pc", result["disagreements"])

    def test_no_current_scope_or_plan_is_filled_from_history(self):
        parent = replace(self.parent, pinned_pci_reset_run=None, plan=None)
        result = verify(*historical_pair(), post_set={"parent": parent})["post_set"]
        self.assertEqual(result["state"], "missing_evidence")
        self.assertIn("compiler_plan", result["cohorts"]["parent"]["missing"])
        self.assertIn("pinned_pci_reset_run", result["cohorts"]["parent"]["missing"])
        self.assertIn("current_run", result["cohorts"]["child"]["missing"])


if __name__ == "__main__":
    unittest.main()
