"""Independent source-derived cases. All words/tags here are synthetic unless noted.

The public API is the only import from the implementation. The geometry oracle
uses occupied pages, not the classifier's pairwise interval inequalities.
"""
from copy import deepcopy
import unittest

from transition_classifier import classify


BASES = [0x81001000, 0x81100000, 0x81200000, 0x81300000]


def refresh(cached=0):
    # Test-only bootstrap constants; these are not recovered firmware constants.
    identity = dict(boot_lo=0xA1, boot_hi=0xA2, nonce_lo=0xB1, nonce_hi=0xB2)
    regs = dict(base=BASES[:], tx_count=[1024, 512])
    sample = dict(regs, epoch=7, iteration="this-iteration")
    return {
        "profile": dict(bootstrap_magic=0x10203040, bootstrap_steps=9),
        "barrier": dict(request=7, fault=0, released=7, armed=0, prepared=7, ready=[0] * 8),
        "admission": dict(closed=1, fault=0, active=0, deferred=[0] * 6, nonce_lo=0xB1, nonce_hi=0xB2),
        "bootstrap": dict(magic=0x10203040, failed=0, inflight=0, step=9,
                          request_region=dict(base=0x81000080, bytes=256)),
        "session": identity,
        "cold": dict(identity, failed=0, inflight=0, completed=24,
                     endpoint_base=0x20000000, endpoint_bytes=0xD5000),
        "gate": dict(cached=cached, iteration="this-iteration",
                     observed=deepcopy(sample), confirmed=deepcopy(sample),
                     saved=deepcopy(regs) if cached == 7 else None),
    }


def run_snapshot():
    s = refresh(7)
    s["barrier"]["ready"][0] = s["barrier"]["armed"] = 7
    del s["gate"]["confirmed"]
    return s


def page_oracle(region, regs):
    addr = region["base"]
    if region["bytes"] != 256 or addr % 4 or not 0x80000000 <= addr < 0xC0000000:
        return False
    mailbox = addr // 4096
    if (addr + 255) // 4096 != mailbox or regs["tx_count"] != [1024, 512]:
        return False
    allocation = range((mailbox // 4096) * 4096, (mailbox // 4096 + 1) * 4096)
    occupied = {mailbox}
    for addr, count in zip(regs["base"], (52, 26, 3, 3)):
        if addr % 4096:
            return False
        pages = set(range(addr // 4096, addr // 4096 + count))
        if not occupied.isdisjoint(pages) or not all(page in allocation for page in pages):
            return False
        occupied.update(pages)
    return True


class BarrierTests(unittest.TestCase):
    def test_poll_partitions(self):
        # s4:63–83. Later words may be unknown when the earlier branch decides.
        cases = [
            (0, None, None, None, None, "FAULT", "ZERO_REQUEST", False),
            (7, 2, None, None, None, "FAULT", "BARRIER_FAULT_LATCHED", False),
            (7, 0, 6, None, None, "PARK", "UNRELEASED", True),
            (7, 0, 7, 6, None, "REFRESH", "NOT_READY", False),
            (7, 0, 7, 7, 6, "PARK", "NOT_ARMED", False),
            (7, 0, 7, 7, 7, "RUN", "READY_AND_ARMED", False),
            (7, 0, 7, None, 7, "UNKNOWN", "INSUFFICIENT_EVIDENCE", None),
        ]
        for request, fault, released, ready, armed, action, reason, ack in cases:
            with self.subTest(action=action, reason=reason):
                state = dict(request=request, fault=fault, released=released, armed=armed,
                             ready=[None, None, None, ready, None, None, None, None])
                p = classify({"barrier": state}, hart=3)["poll"]
                self.assertEqual((p["action"], p["reason"], p["park_ack_path"]), (action, reason, ack))
                if action == "UNKNOWN":
                    self.assertEqual(p["gap"]["field"], "barrier.ready[3]")
        self.assertEqual(classify({}, hart=8)["poll"]["reason"], "INVALID_HART")
        self.assertEqual(classify({})["poll"]["action"], "UNKNOWN")

    def test_cold_closed_is_not_stop_history(self):
        s = {"barrier": dict(request=1, fault=0, released=0, armed=0, prepared=0,
                             parked=[0] * 8, ready=[0] * 8, drained=[0] * 5),
             "admission": dict(closed=1, active=0, fault=0, nonce_lo=0, nonce_hi=0, deferred=[0] * 6)}
        out = classify(s)
        self.assertIs(out["barrier"]["cold_init_shape"], True)
        self.assertIs(out["barrier"]["stopped"], True)
        self.assertEqual(out["barrier"]["generation"], "INITIAL_UNRELEASED")
        self.assertEqual(out["gate"]["phase"], "PARK_UNRELEASED")
        self.assertEqual(out["gate"]["sample_path"], [])
        s["barrier"]["parked"] = [1] * 8
        self.assertIs(classify(s)["barrier"]["cold_init_shape"], False)
        self.assertEqual(classify(s)["barrier"]["generation"], "INITIAL_UNRELEASED")
        s["barrier"].update(released=1, ready=[1] * 8)
        out = classify(s)
        self.assertIs(out["admission"]["closed"], True)
        self.assertIs(out["barrier"]["stopped"], False)
        self.assertEqual(out["gate"]["phase"], "PARK_UNARMED")
        self.assertIs(out["gate"]["poll"]["park_ack_path"], False)

    def test_drain_slots_do_not_equate_absence_zero_and_wrong_epoch(self):
        b = dict(request=12, released=11, fault=0, prepared=12, parked=[12] * 8,
                 drained=[None, 0, 11, 12, 13])
        s = {"barrier": b}
        out = classify(s)["barrier"]
        self.assertEqual(out["generation"], "UNRELEASED")
        domains = out["domains"]
        self.assertEqual({k: v["status"] for k, v in domains.items()}, {
            "INGRESS": "UNOBSERVED", "COPY": "UNRECORDED", "PPE_TUNNEL": "WRONG_EPOCH",
            "WIFI_DMA": "MATCH", "IRQ_PUBLICATION": "WRONG_EPOCH",
        })
        self.assertIs(out["workers_parked"], True)
        self.assertIsNone(out["reclaimable_words"])
        b["drained"][0] = 12
        self.assertIs(classify(s)["barrier"]["release_checks"], False)
        b["drained"] = [12] * 5
        self.assertIs(classify(s)["barrier"]["release_checks"], True)
        b["prepared"] = 11
        self.assertIs(classify(s)["barrier"]["release_checks"], False)
        b["parked"][7] = 11
        self.assertIs(classify(s)["barrier"]["workers_parked"], False)


class GateTests(unittest.TestCase):
    def test_early_guards_and_fault_modes(self):
        cases = [
            (dict(active=1, fault=9, closed=0), 8, "ACTIVE"),
            (dict(active=0, fault=9, closed=0), 8, "ADMISSION_FAULT_LATCHED"),
            (dict(active=0, fault=0, closed=0), 8, "BARRIER_FAULT_LATCHED"),
        ]
        for a, bfault, phase in cases:
            with self.subTest(phase=phase):
                g = classify({"admission": a, "barrier": {"fault": bfault}})["gate"]
                self.assertEqual((g["phase"], g["disposition"]), (phase, "IRQ_WINDOW"))
                self.assertIsNone(g["poll"])
                self.assertEqual(g["sample_path"], [])
        s = refresh()
        s["barrier"]["request"] = 0
        g = classify(s)["gate"]
        self.assertEqual((g["phase"], g["disposition"]), ("POLL_FAULT", "IRQ_WINDOW"))
        self.assertEqual(g["poll"]["action"], "FAULT")

    def test_open_consistency_is_strictly_before_poll(self):
        for section, word, bad in [("gate", "cached", 0), ("barrier", "request", 8),
                                   ("barrier", "released", 6), ("barrier", "armed", 6)]:
            with self.subTest(word=word):
                s = run_snapshot()
                s["admission"]["closed"] = 0
                s[section][word] = bad
                g = classify(s)["gate"]
                self.assertEqual((g["phase"], g["detail"]), ("OPEN_EPOCH_MISMATCH", section + "." + word))
                self.assertIsNone(g["poll"])
                self.assertEqual(g["disposition"], "FAULT_THEN_IRQ_WINDOW")
                self.assertEqual(g["sample_path"], [])
        s = run_snapshot()
        s["admission"]["closed"] = 0
        s["barrier"]["ready"][0] = 6
        del s["profile"]
        g = classify(s)["gate"]
        self.assertEqual(g["poll"]["action"], "REFRESH")
        self.assertEqual(g["phase"], "REFRESH_OPEN")
        self.assertEqual(g["sample_path"], [])

    def test_each_binding_failure_precedes_refresh_samples(self):
        failures = [
            ("bootstrap", "magic", 1), ("bootstrap", "failed", 2), ("bootstrap", "inflight", 1),
            ("bootstrap", "step", 8), ("cold", "failed", 1), ("cold", "inflight", 1),
            ("cold", "completed", 16), ("cold", "endpoint_base", 0),
            ("cold", "endpoint_base", 0x20000001), ("cold", "endpoint_base", 0xC0000000),
            ("cold", "endpoint_base", 0xBFF2C000), ("cold", "endpoint_bytes", 0xD4000),
            ("cold", "endpoint_bytes", 0xD45CC), ("session", "boot_lo", 6), ("session", "boot_hi", 6),
            ("session", "nonce_lo", 6), ("session", "nonce_hi", 6),
            ("admission", "nonce_lo", 6), ("admission", "nonce_hi", 6),
        ]
        for section, field, bad in failures:
            with self.subTest(section=section, field=field, bad=bad):
                s = refresh()
                s[section][field] = bad
                g = classify(s)["gate"]
                self.assertEqual((g["phase"], g["sample_path"]), ("REFRESH_UNBOUND", []))
                self.assertIs(g["cache_publication"], False)
        for pair in ("boot", "nonce"):
            s = refresh()
            for obj in ("session", "cold") + (("admission",) if pair == "nonce" else ()):
                s[obj][pair + "_lo"] = s[obj][pair + "_hi"] = 0
            self.assertEqual(classify(s)["gate"]["detail"], "session." + pair + ".zero")
        s = refresh()
        s["cold"].update(completed=0xFFFFFFFF, endpoint_base=0xBFF2B000, boot_lo=0, nonce_hi=0)
        s["session"].update(boot_lo=0, nonce_hi=0)
        s["admission"]["nonce_hi"] = 0
        self.assertEqual(classify(s)["gate"]["phase"], "REFRESH_READY_PATH")
        del s["profile"]
        g = classify(s)["gate"]
        self.assertEqual((g["phase"], g["sample_path"]), ("UNKNOWN", []))
        self.assertEqual(g["gap"]["field"], "profile.bootstrap_magic")

    def test_exact_refresh_geometry_with_independent_page_oracle(self):
        cases = [
            ("adjacent rings", 0x81000080, 256, [BASES[0], 0x81035000, *BASES[2:]], [1024, 512], True),
            ("ring overlap", 0x81000080, 256, [BASES[0], 0x81034000, *BASES[2:]], [1024, 512], False),
            ("pool end fits", 0x81000080, 256, [*BASES[:3], 0x81FFD000], [1024, 512], True),
            ("pool overrun", 0x81000080, 256, [*BASES[:3], 0x81FFE000], [1024, 512], False),
            ("below pool", 0x81000080, 256, [0x80FFF000, *BASES[1:]], [1024, 512], False),
            ("misaligned ring", 0x81000080, 256, [BASES[0] + 1, *BASES[1:]], [1024, 512], False),
            ("TX count", 0x81000080, 256, BASES, [1024, 511], False),
            ("mailbox page overlap", 0x81001080, 256, BASES, [1024, 512], False),
            ("request last legal page offset", 0x81000F00, 256, BASES, [1024, 512], True),
            ("request crosses page", 0x81000F04, 256, BASES, [1024, 512], False),
            ("request unaligned", 0x81000081, 256, BASES, [1024, 512], False),
            ("request size", 0x81000080, 255, BASES, [1024, 512], False),
            ("request too low", 0x7FFFFF00, 256, BASES, [1024, 512], False),
            ("request highest base", 0xBFFFFF00, 256,
             [x + 0x3E000000 for x in BASES], [1024, 512], True),
            ("request beyond highest", 0xBFFFFF04, 256,
             [x + 0x3E000000 for x in BASES], [1024, 512], False),
        ]
        for name, base, size, rings, counts, expected in cases:
            with self.subTest(name=name):
                s = refresh()
                region = s["bootstrap"]["request_region"] = dict(base=base, bytes=size)
                for role in ("observed", "confirmed"):
                    s["gate"][role].update(base=rings[:], tx_count=counts[:])
                self.assertIs(page_oracle(region, s["gate"]["observed"]), expected)
                g = classify(s)["gate"]
                self.assertEqual(g["phase"], "REFRESH_READY_PATH" if expected else "REFRESH_INVALID_RING")
                self.assertEqual(g["sample_path"], ["observed", "confirmed"])
                self.assertIs(g["cache_publication"], expected)

    def test_saved_change_beats_geometry_and_instability(self):
        for role in ("observed", "confirmed"):
            s = refresh(7)
            s["gate"][role]["base"][0] += 1
            g = classify(s)["gate"]
            self.assertEqual(g["phase"], "REFRESH_RING_CHANGED")
            self.assertEqual(g["disposition"], "FAULT_THEN_IRQ_WINDOW")
            self.assertEqual(g["sample_path"], ["observed", "confirmed"])
            self.assertIs(g["cache_publication"], False)
        s = refresh(6)  # Old saved set is not used to qualify a refresh for epoch 7.
        s["gate"]["confirmed"]["base"][0] += 4096
        self.assertEqual(classify(s)["gate"]["phase"], "REFRESH_UNSTABLE")
        s["gate"]["observed"]["tx_count"][0] = 1023
        del s["gate"]["confirmed"]["epoch"]
        self.assertEqual(classify(s)["gate"]["phase"], "REFRESH_INVALID_RING")

    def test_publish_and_ready_are_distinct_and_no_input_is_written(self):
        s = refresh(6)
        s["admission"]["deferred"][5] = 1
        before = deepcopy(s)
        g = classify(s)["gate"]
        self.assertEqual((g["phase"], g["disposition"]), ("REFRESH_DEFERRED", "IRQ_WINDOW"))
        self.assertIs(g["cache_publication"], True)
        self.assertIs(g["ready_path"], False)
        self.assertEqual(s, before)
        s["admission"]["deferred"][5] = None
        g = classify(s)["gate"]
        self.assertEqual(g["gap"]["field"], "admission.deferred[5]")
        self.assertIs(g["cache_publication"], True)
        self.assertIsNone(g["ready_path"])
        g = classify(refresh(7))["gate"]
        self.assertEqual((g["phase"], g["disposition"]), ("REFRESH_READY_PATH", "IRQ_WINDOW"))
        self.assertIs(g["cache_publication"], False)
        self.assertIs(g["ready_path"], True)

    def test_samples_from_other_epochs_or_iterations_are_evidence_gaps(self):
        for role, key, value, kind in [
            ("observed", "epoch", 6, "STALE_SAMPLE_EPOCH"),
            ("confirmed", "iteration", "previous-iteration", "STALE_SAMPLE_ITERATION"),
            ("observed", "epoch", None, "UNOBSERVED"),
        ]:
            with self.subTest(role=role, kind=kind):
                s = refresh()
                s["gate"][role][key] = value
                g = classify(s)["gate"]
                self.assertEqual(g["phase"], "UNKNOWN")
                self.assertEqual(g["gap"], {"field": "gate." + role + "." + key, "kind": kind})
                self.assertEqual(g["sample_path"], ["observed", "confirmed"])
                self.assertIsNone(g["cache_publication"])

    def test_run_validation_order_and_separate_admission(self):
        s = run_snapshot()
        del s["bootstrap"]["request_region"]  # RUN doesn't check valid().
        s["barrier"]["prepared"] = 6         # RUN is weaker than admission.running().
        out = classify(s)
        g = out["gate"]
        self.assertEqual((g["phase"], g["sample_path"], g["disposition"]),
                         ("RUN_RETURN", ["observed"], "RETURN_TO_WRAPPER"))
        self.assertIs(g["cache_publication"], False)
        self.assertEqual(out["admission"]["legacy_begin"], "DENIED")
        self.assertIs(out["admission"]["running_words"], False)
        s["gate"]["observed"]["base"][3] += 4096
        g = classify(s)["gate"]
        self.assertEqual((g["phase"], g["disposition"]), ("RUN_RING_CHANGED", "FAULT_THEN_IRQ_WINDOW"))
        s["cold"]["boot_hi"] ^= 1
        g = classify(s)["gate"]
        self.assertEqual((g["phase"], g["sample_path"]), ("RUN_UNBOUND", []))
        s["gate"]["cached"] = 6
        del s["profile"]
        g = classify(s)["gate"]
        self.assertEqual((g["phase"], g["sample_path"]), ("RUN_CACHE_EPOCH", []))

    def test_arm_open_and_begin_have_different_preconditions(self):
        s = run_snapshot()
        out = classify(s)
        self.assertIs(out["barrier"]["arm_checks"], False)  # Hart 0 ready isn't all workers ready.
        self.assertIs(out["admission"]["open_checks"], True)
        self.assertEqual(out["admission"]["legacy_begin"], "DENIED")  # Still closed.
        s["barrier"].update(ready=[7] * 8, armed=0)
        out = classify(s)
        self.assertIs(out["barrier"]["arm_checks"], True)
        self.assertEqual(out["gate"]["phase"], "PARK_UNARMED")
        s["barrier"]["armed"] = 7
        s["admission"].update(closed=0, active=5, deferred=[1, None, None, None, None, None])
        out = classify(s)
        self.assertIs(out["admission"]["pending"], True)
        self.assertIs(out["admission"]["open_checks"], False)
        self.assertEqual(out["admission"]["legacy_begin"], "ELIGIBLE")
        self.assertEqual(out["gate"]["phase"], "ACTIVE")
        s["admission"]["active"] = 0xFFFFFFFF
        self.assertEqual(classify(s)["admission"]["legacy_begin"], "OVERFLOW_FAULT")

    def test_owner_audit_mode_only_does_not_supply_gate_evidence(self):
        # s9:293–331: selected terminal native values, NOT struct npu_admission.
        s = {"native": dict(mode=3, service=1, start=0, feature=0, admission=0),
             "barrier": {"parked": [1] * 8}}
        out = classify(s)
        self.assertEqual(out["native"], dict(startup=False, outer_mode=True, staging_feature=False))
        self.assertIsNone(out["admission"]["closed"])
        self.assertEqual(out["gate"]["phase"], "UNKNOWN")
        self.assertEqual(out["barrier"]["parked"][0]["status"], "UNRESOLVED_EPOCH")
        self.assertEqual(out["barrier"]["domains"]["INGRESS"]["status"], "UNOBSERVED")


if __name__ == "__main__":
    unittest.main()
