"""Keep host/software observations separate from unobserved engine retirement."""
import hashlib
import json
from pathlib import Path
import unittest


BASE = Path(__file__).resolve().parents[1] / "research/checkpoints"
RX = BASE / "2026-12-05-npu-rx-startup-integration"
INGRESS = BASE / "2026-12-05-npu-ingress-workers"
COLD = BASE / "2026-12-04-npu-cold-admission"


def receipt(directory, name):
    return json.loads((directory / (name + ".json")).read_bytes())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class IngressWorkerEvidence(unittest.TestCase):
    def test_direct_workers_finish_and_local_revisions_are_pinned(self):
        for directory, calls, cases, compiled in ((RX, 98, 102, 2), (INGRESS, 60, 66, 6)):
            w = receipt(directory, "WORKERS")
            qa = receipt(directory, "QUALIFIED")
            adjustments = receipt(directory, "INTEGRATIONS")
            self.assertEqual((w["route"], w["model"], w["effort"]), ("https://api.openai.com/v1/responses", "gpt-6.2-sol", "max"))
            self.assertEqual(len(w["workers"]), 12)
            self.assertEqual(set(qa), set(w["workers"]))
            self.assertEqual(w["confirmed_responses"], calls)
            self.assertEqual(sum(r["completed"] for row in w["workers"].values() for r in row["runs"]), calls)
            self.assertEqual(sum(x.get("tests", 0) for x in qa.values()), cases)
            self.assertEqual(sum(x.get("hosted", False) for x in qa.values()), compiled)
            for role, row in w["workers"].items():
                with self.subTest(cohort=directory.name, role=role):
                    self.assertTrue(all(r["status"] == "submitted" for r in row["runs"]))
                    actual = {p.name: digest(p) for p in (directory / "workers" / role).iterdir() if p.is_file()}
                    self.assertEqual(row["integrated"], actual)
                    diff = {f: {"submitted": row["files"][f], "integrated": h}
                            for f, h in actual.items() if row["files"][f] != h}
                    self.assertEqual(diff, adjustments.get(role, {}))
                    if qa[role].get("hosted"):
                        self.assertTrue(qa[role]["rv32"])
                    else:
                        self.assertGreater(qa[role]["tests"], 0)
                        self.assertEqual(qa[role]["skipped"], 0)

    def test_early_stop_already_closed_and_reads_only_the_epoch_state(self):
        s = receipt(RX, "STOP_OWNER")
        self.assertEqual(s["full_owner"], digest(COLD / "GATE_OWNER.json"))
        self.assertEqual((s["matched"], s["stopped_before"]), (10, 11))
        self.assertEqual([r["serial"] for r in s["rows"]], list(range(1, 11)))
        stop, status = s["rows"][8:10]
        self.assertEqual([stop[k] for k in ("serial", "sequence", "operation", "epoch", "reply_flags", "drain", "ready")],
                         [9, 3, 2, 1, 7, 0, 0])
        self.assertEqual((stop["parked"], status["parked"], status["released"]), (0, 255, 0))
        self.assertEqual(s["observed_state_before_stop"], s["observed_state_after_stop"])
        t = s["traces"]["9"]
        self.assertEqual([(a["op"], a["address"], a["value"]) for a in t["mutation_path"]],
                         [("write", 0x3e906100, 1), ("read", 0x3e906000, 1),
                          ("read", 0x3e906010, 0), ("read", 0x3e906004, 0)])
        self.assertEqual({name for name, hit in t["hits"].items() if hit}, {
            "npu_control_v2_dispatch_gate", "npu_admission_control", "inline_close_store",
            "call_stop", "npu_barrier_stop", "returned_stop"})
        barrier = next(e for e in t["entries"] if e["event"] == "npu_barrier_stop")
        self.assertEqual((barrier["pc"], barrier["ra"]), (0x8404006e, 0x8404099a))
        self.assertFalse(s["observer_guest_writes"] or s["hardware"])

    def test_mailbox_and_gate_observe_the_same_packet(self):
        s = receipt(RX, "STOP_OWNER")
        t = s["traces"]["9"]
        irq = t["irq"]
        self.assertEqual((irq["hart"], irq["source"]), (0, 8))
        self.assertEqual([i["value"] for i in irq["input_reads"]], [1, 80, 0x83000000])
        self.assertTrue(all(i["pc"] < i["retired_at"] and i["op"] == "read" for i in irq["input_reads"]))
        gate = next(e for e in t["entries"] if e["event"] == "npu_control_v2_dispatch_gate")
        self.assertEqual((gate["a3"], gate["a4"]), (0x43000000, 80))
        self.assertEqual(len(t["packet_words"]), 44)
        self.assertTrue(all(gate["a3"] <= a["address"] and a["address"] + a["width"] <= gate["a3"] + gate["a4"]
                            for a in t["packet_words"]))
        self.assertEqual(t["other_bus_accesses"], [])
        owners = receipt(INGRESS, "OWNERS")
        mailbox = owners["mailbox"]
        self.assertEqual(owners["stop_prefix"], digest(RX / "STOP_OWNER.json"))
        self.assertEqual((mailbox["serial"], mailbox["gate_a3"], mailbox["gate_a4"], mailbox["wire_sha256"]),
                         (9, gate["a3"], gate["a4"], s["wire"]))
        self.assertFalse(mailbox["authorizes_reclaim_or_restart"])
        self.assertTrue(all(owners["lineage"].values()))
        self.assertEqual(len(set(owners["mutations"])), 5)
        graph = owners["ownership_graph"]
        self.assertEqual(graph["pending_tx_owner"], "retain")
        self.assertFalse(graph["platform_retirement_proven"] or graph["reclaimable_proven"])
        self.assertEqual(set(graph["edge_platform_retirement"].values()), {"unproven"})
        host = receipt(RX, "ACTUAL_HOST")
        self.assertEqual(host["actual_early_stop"], owners["stop_prefix"])
        self.assertFalse(host["hardware"] or host["audit"]["witness_credit"])

    def test_legacy_stop_is_not_buffer_reset_or_a_completed_poll(self):
        d = receipt(INGRESS, "CONTROL_FAMILY")
        self.assertEqual(d["checked_stop"], digest(RX / "STOP_OWNER.json"))
        self.assertFalse(d["physical"] or d["drain_credited"])
        self.assertEqual(set(d["native"]), {"retail", "selected", "startup"})
        for image in d["native"].values():
            stop, reset = [image["results"][n] for n in ("4", "6")]
            self.assertEqual([e["role"] for e in stop["events"]], ["diagnostic"])
            self.assertEqual(len(stop["status_stores"]), 6)
            self.assertTrue(stop["returned"])
            self.assertEqual((reset["events"][-1]["role"], reset["stop"]), ("index_wait", 0x8400990e))
            self.assertFalse(reset["returned"] or reset["queued_buffer_reset_executed"])
        waits = d["wait_suites"]
        self.assertEqual(waits["selected"]["cases"], waits["startup"]["cases"])
        cases = waits["selected"]["cases"]
        self.assertEqual(len(cases), 14)
        self.assertEqual(cases["990e_still_unequal"]["outcome"], "incomplete")
        self.assertEqual(cases["9960_still_busy"]["outcome"], "incomplete")
        self.assertEqual(cases["9960_busy_then_quiet"]["outcome"], "tail_boundary")

    def test_ppe_configuration_returns_without_retirement_evidence(self):
        p = receipt(RX, "PPE_NATIVE")
        self.assertEqual(len(set(v["code"] for v in p["cohorts"].values())), 3)
        self.assertEqual(p["cohorts"]["integrated"]["code"], receipt(RX, "PAIR")["build"]["code"])
        self.assertEqual(p["cohorts"]["tx7"]["code"], receipt(RX, "STOP_OWNER")["code"])
        self.assertEqual(len(p["cases"]), 14)
        for case in p["cases"].values():
            self.assertEqual(case["returned"], 1)
            self.assertEqual(set(case["executed_entries"]), {0x84005eae, 0x840075d6, 0x84007c08, 0x84008c94})
            self.assertGreater(case["instructions"], 0)
        self.assertFalse(p["physical"] or p["epoch_read"] or p["drain_credit"])
