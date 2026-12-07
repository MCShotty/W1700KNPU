"""Offline unit controls. No emulator, message producer, or device access.

The unit_* records exercise joins and evidence predicates over inert metadata;
they are not measured captures. Historical projections use only fields visible
in s2-s4 and must not be accepted as scheduled evidence.
"""

import unittest
from copy import deepcopy
from dataclasses import replace

import parking as p


def unit_run(name="unit", harts=(0, 2), mask=5):
    g = p.Generation(name, "reset", "pci-session")
    m = lambda n: p.Mark(g, n)
    task, sp = "unit-task", 0x8000
    image = "a" * 64
    base, cut = m(0), m(120)
    audit = p.Audit(base, cut, observer_writes=0, intervening_resets=0,
                    forced_ready=False, synthetic_success=False, fixture_producer=False,
                    physical=False, endpoint_entered=False, ordinary_pci=True)

    def frame(at, pc, ret, resume, result=0):
        call = p.Call(m(at), task, pc, pc + 4, sp)
        return p.ReturnEdge(call, p.HostPC(m(ret), task, 0x3000, sp), pc + 4, result,
                            p.HostPC(m(resume), task, pc + 4, sp))

    sets = []
    for i, api in enumerate(p.SET_APIS):
        n, serial = 4 + i * 8, i + 2
        sets.append(p.SetCompletion(api, p.Tag(m(n + 1), serial), p.Tag(m(n + 3), serial),
                                    frame(n, 0x2000, n + 4, n + 5)))
    w = p.Sleep(p.Call(m(63), task, 0x5000, 0x5004, sp), p.HostPC(m(100), task, 0x5004, sp))
    sites = p.ParkSites(image, tuple((0x9000 + 2 * h,) for h in p.HARTS))
    slices = tuple(p.HartSlice(w.call.at, p.HartSample(m(65 + 3*h), h, 0x8800, 12),
                              p.HartSample(m(66 + 3*h), h, sites.inside[h][0], 22, True))
                   for h in harts)
    q = p.Query("unit-operation", p.Tag(m(60), 8), p.MaskReply(p.Tag(m(90), 8), mask),
                p.Tag(m(101), 8), (p.NativeRead(p.Tag(m(61), 8), task, 0x5008, "status", 0),
                                  p.NativeRead(p.Tag(m(102), 8), task, 0x5010, "status", 7)))
    return p.RunEvidence(name, base, cut, task, image=image, module_pins=(("airoha_npu.ko", "b"*64),),
                         workload="unit-workload", policy=f"unit-policy-{len(harts)}", audit=audit,
                         waits=(w,), slices=slices, sites=sites, sets=tuple(sets), queries=(q,),
                         inner_return=frame(2, 0x4000, 52, 53),
                         provider_return=frame(1, 0x1000, 118, 120))


def recut(run, seq, **changes):
    cut = replace(run.cut, seq=seq)
    return replace(run, cut=cut, audit=replace(run.audit, through=cut), **changes)


class SchedulingTests(unittest.TestCase):
    def test_mask_domain_keeps_missing_and_zero_distinct(self):
        for value, kind in [(None, "not-observed"), (0, "empty"), (1, "partial"),
                            (0x80, "partial"), (0xff, "full")]:
            with self.subTest(value=value):
                self.assertEqual(p.classify_mask(value), kind)
        for value in (-1, 256, True, 255.0, "ff"):
            with self.subTest(value=value), self.assertRaises(p.EvidenceError):
                p.classify_mask(value)

    def test_audited_scope_cannot_be_filled_by_other_good_fields(self):
        r = unit_run()
        for a, missing in [(None, "audit"),
                           (replace(r.audit, observer_writes=None), "audit.observer_writes"),
                           (replace(r.audit, first=replace(r.begin, seq=1)), "audit.coverage")]:
            with self.subTest(missing=missing):
                report = p.verify(replace(r, audit=a))
                self.assertFalse(report["scope_qualified"])
                self.assertIsNone(report["observations"])
                self.assertIn(missing, report["missing"])
        for field, value in {"observer_writes": 1, "synthetic_success": True,
                             "forced_ready": True, "fixture_producer": True,
                             "intervening_resets": 1, "endpoint_entered": True,
                             "ordinary_pci": False, "physical": True}.items():
            with self.subTest(field=field), self.assertRaisesRegex(p.EvidenceError, field):
                p.verify(replace(r, audit=replace(r.audit, **{field: value})))

    def test_no_stitching_points_from_a_separate_reset(self):
        r = unit_run()
        s = r.slices[0]
        other = replace(s.after.at.run, reset="other-reset")
        s = replace(s, after=replace(s.after, at=replace(s.after.at, run=other)))
        with self.assertRaisesRegex(p.EvidenceError, "another capture/reset/session"):
            p.verify(replace(r, slices=(s,)))
        q = r.queries[0]
        wrong = replace(q.firmware, event=replace(q.firmware.event, serial=9))
        with self.assertRaisesRegex(p.EvidenceError, "transaction identity"):
            p.verify(replace(r, queries=(replace(q, firmware=wrong),)))

    def test_checks_real_resume_and_rv32_wait_bracket(self):
        r = unit_run()
        w, s = r.waits[0], r.slices[0]
        for changed in (replace(w.resume, task="other-task"), replace(w.resume, pc=w.resume.pc + 4),
                        replace(w.resume, sp=w.resume.sp + 16)):
            with self.subTest(resume=changed), self.assertRaises(p.EvidenceError):
                p.verify(replace(r, waits=(replace(w, resume=changed),)))
        for bad_after in (replace(s.after, at=w.resume.at),
                          replace(s.after, instructions=s.before.instructions - 1),
                          replace(s.after, hart=1)):
            with self.subTest(hart_sample=bad_after), self.assertRaises(p.EvidenceError):
                p.verify(replace(r, slices=(replace(s, after=bad_after),)))
        q = r.queries[0]
        read = replace(q.reads[0], event=replace(q.reads[0].event, at=s.after.at))
        with self.assertRaisesRegex(p.EvidenceError, "inside its observed blocked interval"):
            p.verify(replace(r, queries=(replace(q, reads=(read,)),)))

    def test_missing_resume_is_not_a_held_cut_or_a_progress_bracket(self):
        r = unit_run()
        w = replace(r.waits[0], resume=None)
        r = recut(r, 89, waits=(w,), provider_return=None, queries=None)
        missing = p.verify(r)
        self.assertEqual(missing["stop"], "unclassified-prefix-cut")
        self.assertIsNone(missing["observations"]["scheduled_instruction_deltas"])
        self.assertIn("observed wait coverage for RV32 slices", missing["missing"])
        held = p.verify(replace(r, waits=(replace(w, held_through=r.cut),)))
        self.assertEqual(held["stop"], "linux-wait-at-cut")
        self.assertEqual(held["observations"]["native_resumes"], 0)
        self.assertEqual(held["observations"]["scheduled_instruction_deltas"], {0: 10, 2: 10})

    def test_full_indication_cannot_fill_missing_execution_or_admission(self):
        r = unit_run(harts=(0, 1, 2, 3), mask=0xff)
        a, b, c, d = r.slices
        already_there = replace(b, before=replace(b.before, pc=b.after.pc))
        pc_without_execution = replace(c, after=replace(c.after, instructions=c.before.instructions))
        unknown_admission = replace(d, after=replace(d.after, admission_closed=None))
        result = p.verify(replace(r, slices=(a, already_there, pc_without_execution, unknown_admission)))
        o = result["observations"]
        self.assertEqual(o["entered_closed_harts"], [0])
        self.assertEqual(o["scheduled_instruction_deltas"], {0: 10, 1: 10, 2: 0, 3: 10})
        q = o["queries"][0]
        self.assertEqual(q["reply_class"], "full")
        self.assertEqual(q["indicated_without_entry_witness"], list(range(1, 8)))
        self.assertIn("closed admission sample for hart 3", result["missing"])
        self.assertEqual(result["device_completion"], "not-established")
        self.assertEqual(result["device_retirement"], "not-established")

    def test_progress_after_emission_cannot_corroborate_the_previous_mask(self):
        r = unit_run()
        q = r.queries[0]
        early = replace(q.firmware, event=replace(q.firmware.event, at=replace(r.begin, seq=64)))
        o = p.verify(replace(r, queries=(replace(q, firmware=early),)))["observations"]
        self.assertEqual(o["entered_closed_harts"], [0, 2])
        self.assertEqual(o["queries"][0]["closed_entries_before_reply"], [])
        self.assertEqual(o["queries"][0]["indicated_without_entry_witness"], [0, 2])

    def test_post_delivery_status_and_mask_consumption_are_separate(self):
        r = unit_run(mask=7)  # status and mask happen to have the same value
        q = r.queries[0]

        def reported(query):
            return p.verify(replace(r, queries=(query,)))["observations"]["queries"][0]

        row = reported(q)
        self.assertEqual(row["native_status_without_linked_delivery"], [0])
        self.assertEqual(row["native_status_after_delivery"], [7])
        self.assertEqual(row["native_mask_reads"], [])
        unlinked = reported(replace(q, delivery=None))
        self.assertEqual(unlinked["native_status_without_linked_delivery"], [0, 7])
        self.assertIsNone(unlinked["native_status_after_delivery"])
        self.assertIsNone(reported(replace(q, reads=None))["native_status_after_delivery"])
        self.assertEqual(reported(replace(q, reads=()))["native_status_after_delivery"], [])
        mask_read = replace(q.reads[-1], kind="mask")
        self.assertEqual(reported(replace(q, reads=(mask_read,)))["native_mask_reads"], [7])
        with self.assertRaisesRegex(p.EvidenceError, "disagrees with linked reply"):
            reported(replace(q, reads=(replace(mask_read, value=5),)))

    def test_linked_same_run_set_prefix_and_missing_mask(self):
        r = unit_run(mask=None)
        row = p.verify(r)["observations"]["queries"][0]
        self.assertIsNone(row["firmware_mask"])
        self.assertEqual(row["reply_class"], "not-observed")
        self.assertEqual(row["native_status_after_delivery"], [7])
        missing = p.verify(replace(r, sets=None))
        self.assertIn("SET prefix for control queries", missing["missing"])
        self.assertIsNone(missing["observations"]["queries"])
        with self.assertRaisesRegex(p.EvidenceError, "before six completed SETs"):
            p.verify(replace(r, sets=r.sets[:-1]))

    def test_stop_needs_executed_continuation_not_just_a_ret_target(self):
        r = unit_run()
        inner = recut(r, 53, waits=(), slices=(), queries=(), provider_return=None)
        self.assertEqual(p.verify(inner)["stop"], "init-memory-return-to-provider")
        edge = r.provider_return
        ret_only = recut(r, 118, provider_return=replace(edge, resume=None))
        self.assertEqual(p.verify(ret_only)["stop"], "provider-ret-without-caller-resume")
        self.assertIsNone(p.verify(ret_only)["observations"]["provider_result"])
        failure = p.verify(replace(r, provider_return=replace(edge, result=-110)))
        self.assertEqual(failure["stop"], "provider-return-to-mt76")
        self.assertEqual(failure["observations"]["provider_result"], -110)
        with self.assertRaisesRegex(p.EvidenceError, "did not stop"):
            p.verify(recut(r, 121))

    def test_compare_separate_cohorts_and_stop_boundaries_not_pass_flags(self):
        left = unit_run("unit-a")
        right = unit_run("unit-b", p.HARTS, p.FULL_MASK)
        pending = p.Sleep(replace(left.waits[0].call, at=replace(left.begin, seq=110)),
                          held_through=replace(left.cut, seq=112))
        left = recut(left, 112, waits=left.waits + (pending,), provider_return=None)
        comparison = p.compare(left, right)
        self.assertTrue(comparison["matched_experiment_context"])
        self.assertFalse(comparison["same_scheduling_policy"])
        self.assertFalse(comparison["same_stop_class"])
        self.assertEqual(comparison["left"]["stop"], "linux-wait-at-cut")
        self.assertEqual(comparison["right"]["stop"], "provider-return-to-mt76")
        paired, = comparison["aligned_query_prefix"]
        self.assertEqual((paired["left"]["reply_class"], paired["right"]["reply_class"]), ("partial", "full"))
        self.assertEqual(paired["right"]["closed_entries_before_reply"], list(p.HARTS))
        self.assertIsNone(p.compare(left, left)["aligned_query_prefix"])
        self.assertIsNone(p.compare(left, replace(right, workload="different"))["aligned_query_prefix"])
        other = replace(right.queries[0], operation="unmatched-operation")
        self.assertEqual(p.compare(left, replace(right, queries=(other,)))["unmatched_query_counts"], [1, 1])


# Copied values of s3/s4's six-command observation rows, not runtime messages.
_LINKS = (302004908, 302004956, 302004956, 302004956, 302004956, 302004988)
_REPLIES = (
    "465096b47991ab6a9b3f5e27b35f5bea8c3150e2156be9690dc99683e6e9ecd8",
    "72740f761beeb3e33f8a2a46381744f1d6485493f2819136857687c72a8a11a8",
    "b883df7703600bb3a3d9b7a4a767625cb29d6eb641ef7fc493235af7a427d409",
    "956209b565946ada96dcca5f117d405fdd2863adb5c3f807809bdc5ff1c59741",
    "70d996fe692059c8afe7f76cb995fa648516c536f0b64cff0d52623c22f9637d",
    "77d9b2037709e0886a2debe79e68745400af630bd69f43d03be4b656124cc8e8",
)


def historical_projections():
    pci, rows = {"physical": False, "endpoint_entered": False, "primary_returned": False,
                 "companion_returned": True, "zero_radio_before_pci": True, "frames": [], "commands": [],
                 "calls": [{"caller": "airoha_npu_wlan_init_session", "to": "airoha_npu_wlan_init_memory",
                            "kind": "BL", "target_matches": True, "call_pc": 302005468, "link": 302005472}],
                 "inner_return": {"link": 302005472, "pc": 302005004, "result": 0},
                 "events": [["inner-resume", "airoha_npu_wlan_init_session"]]}, []
    for api, link, digest in zip((18, 32, 8, 23, 7, 12), _LINKS, _REPLIES):
        pci["frames"].append({"api": api, "reply": digest})
        pci["commands"].append({"replied": True, "reply": digest, "entry": 302004008, "ret": 302004172,
                                "link": link, "resume": link, "sp": 1096871296, "result": 0, "status": [7]})
        rows.append({"api": api, "bus_reply": digest, "phase": "replied", "entry": 302004008,
                     "events": ["bus-return", "regmap-status", "command-ret", "caller-resume"],
                     "link": link, "resume": link, "sp": 1096871520,
                     "real_return": [302004172, link, 1096871520, 0], "post_reply_flag_reads": [7],
                     "post_reply_source_reads": []})
    provider = "077128e0c761dd2cf1fe85fc7839b181ec3047ea69a18b5b0fe56e03bf6c9eca"
    delivery = "631c418038164c6c7c827d1caa0baace0ec9e25ab2f8045aad653adb15993961"
    fixture = {"samples": [{"admission": 0, "parked": [1] * 8} for _ in range(2)]}
    return ({"schema": "w30-nominal-cold/v1", "physical": False, "fixture_producer": True, "forced_ready": False,
             "cohorts": {"parent": fixture, "child": deepcopy(fixture)}},
            {"schema": "w30-pci/v1", "physical": False, "previous": provider, "guest_previous": delivery,
             "cohorts": {"parent": pci, "child": deepcopy(pci)}},
            {"schema": "w29-host-completion/v1", "physical": False, "provider": provider, "delivery": delivery,
             "new_messages": False, "includes_modeled_kernel_memcpy": False,
             "cohorts": {"parent": rows, "child": deepcopy(rows)}})


class HistoricalTests(unittest.TestCase):
    def test_fixture_full_flags_and_six_native_returns_are_not_scheduling(self):
        boot, pci, host = historical_projections()
        out = p.historical_context(boot, pci, host)
        self.assertTrue(out["historical_lineage_matches"])
        self.assertEqual(out["scheduled_run_evidence"], "missing")
        self.assertEqual(out["device_completion"], "not-established")
        self.assertEqual(out["historical"][boot["schema"]]["cohorts"]["parent"]["indicated_parked_counts"], [8, 8])
        self.assertEqual(out["historical"][pci["schema"]]["boundary"],
                         "historical-init-memory-return-not-public-provider-return")
        self.assertEqual(out["historical"][host["schema"]]["cohorts"]["child"],
                         {"native_status_reads": [[7]] * 6, "post_reply_source_read_counts": [0] * 6})

    def test_historical_missing_and_unsupported_are_not_defaulted(self):
        self.assertEqual(p.historical_context()["scheduled_run_evidence"], "missing")
        with self.assertRaisesRegex(p.EvidenceError, "unsupported"):
            p.historical_context({"schema": "unit-unknown-receipt"})
        _, pci, host = historical_projections()
        host["cohorts"]["child"][0]["post_reply_flag_reads"] = [6]
        with self.assertRaisesRegex(p.EvidenceError, "observations disagree"):
            p.historical_context(pci, host)
        del host["cohorts"]["child"][0]["real_return"]
        with self.assertRaisesRegex(p.EvidenceError, "missing or malformed"):
            p.historical_context(host)


if __name__ == "__main__":
    unittest.main()
