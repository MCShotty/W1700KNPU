"""Self-contained standard-library tests using isolated bytearrays, not guest code."""
from collections import deque
from dataclasses import replace
from hashlib import sha256
import json
from struct import pack_into, unpack_from
import unittest

import w26_handoff as w


class Ram:
    """Tiny fixture driver, independent of the checker's oracles and digests."""

    def __init__(self, limit=4, ci=0):
        self.limit, self.ci = limit, ci
        # Deliberately not in address order. Scratch and regular have the same size.
        self.bases = {"secondary": 0x00180000, "regular": 0x00100000, "scratch": 0x00140000}
        self.mem = {"secondary": bytearray(b"\x55\x25" * 0x4000),
                    "regular": bytearray(b"\xaa\x5a" * 0x7000),
                    "scratch": bytearray(b"\x6e\x01" * 0x7000)}
        self.secondary_ptr = self.regular_ptr = 0
        self.scratch_ptr = self.bases["scratch"]
        self.sec = (7, 11)
        self.reg = (1, 0)
        self.aux = 8
        self.idle = None
        self.resident = None
        self.pre_use = True

    def sample(self):
        # The observations are independent copies of all bytes, not model hashes.
        regions = tuple(w.Region(role, self.bases[role], bytes(self.mem[role]))
                        for role in ("scratch", "regular", "secondary"))
        return w.Frame(regions, self.secondary_ptr, self.regular_ptr, self.scratch_ptr,
                       self.aux, self.sec, self.reg, self.idle)

    def trace(self, label="fixture", reader=None):
        slot = ("0x3e901bb4", "gp+0x7ec")[self.ci]
        return w.Trace(label, self.sample if reader is None else reader,
                       regular_limit=self.limit, regular_consumer=slot)

    def _pass(self, role):
        base = addr = self.bases[role]
        tag = role + ("_clear" if role == "scratch" else "_fill")
        count = 0
        for offset in range(0, len(self.mem[role]), 2):
            pack_into("<H", self.mem[role], offset, 0 if role == "scratch" else count)
            addr += 2
            count += 1
        event = (tag, base, count, addr)
        return event if role == "scratch" else (*event, count)

    def boot(self):
        assert self.resident is None
        self.secondary_ptr = self.bases["secondary"]
        s = self._pass("secondary")
        self.sec = (0, 0)
        self.regular_ptr = self.bases["regular"]
        r = self._pass("regular")
        z = self._pass("scratch")
        self.aux = 0x12345678
        self.reg = (0, 0)
        self.resident = deque(range(self.limit))
        return (("entry", 0x84004e76), ("get", 0x8a, self.secondary_ptr), s,
                ("get", 0x12, self.regular_ptr), r, ("resident_read", self.scratch_ptr), z,
                ("get", 0x1d, self.aux), ("return", 0))

    def reinit(self):
        assert self.pre_use and self.resident is not None
        fill = self._pass("secondary")
        self.sec = (0, 0)
        return (("entry", 0x84004e1c), ("acquired", 0x3e901ba8), ("acquired", 0x3e901b9c),
                ("secondary_load", self.secondary_ptr), fill, ("released", 0x3e901ba8),
                ("tail_release", 0x3e901b9c), ("return",))

    def cpu(self, kind, ticket=None):
        assert self.resident is not None
        self.pre_use = False
        c, p = self.reg[self.ci], self.reg[1 - self.ci]
        if kind == "put":
            assert 0 <= ticket < self.limit and ticket not in self.resident and len(self.resident) < self.limit
            pack_into("<H", self.mem["regular"], 2 * p, ticket)
            self.resident.append(ticket)
            event = (("put", ticket), ("regular_store", self.regular_ptr, p, ticket), ("return", 0))
            p = (p + 1) % self.limit
        elif len(self.resident) == 1:
            assert kind == "pop"
            event = (("pop",), ("return", 0xffffffff))
        else:
            assert kind == "pop"
            value = unpack_from("<H", self.mem["regular"], 2 * c)[0]
            assert value == self.resident.popleft()
            event = (("pop",), ("regular_read", self.regular_ptr, c, value), ("return", value))
            c = (c + 1) % self.limit
        self.reg = (c, p) if self.ci == 0 else (p, c)
        return event


def observe(ram, trace, kind, ticket=None):
    trace.begin(kind, ticket=ticket)
    if kind == "boot":
        events = ram.boot()
    elif kind == "reinit":
        events = ram.reinit()
    else:
        events = ram.cpu(kind, ticket)
    return trace.end(events)


class HandoffTests(unittest.TestCase):
    def test_real_byte_handoff_through_reinit_and_regular_ops(self):
        ram = Ram()
        trace = ram.trace()
        boot = observe(ram, trace, "boot")
        reset = observe(ram, trace, "reinit")
        pop0 = observe(ram, trace, "pop")
        pop1 = observe(ram, trace, "pop")
        put1 = observe(ram, trace, "put", 1)
        report = w.check_handoff(boot, reset, pop0, pop1, put1)
        self.assertEqual(report["status"], "composed")
        self.assertFalse(report["reasons"])
        self.assertEqual(report["edges"], [{"same_owner": True, "consecutive": True,
                                            "exact_state_equal": True}] * 4)
        b, r, p0, p1, put = report["phases"]
        for role, count, slot in (("secondary", 0x4000, "gp+0x7e0"),
                                  ("regular", 0x7000, "gp+0x7dc"),
                                  ("scratch", 0x7000, "0x3e90469c")):
            with self.subTest(role=role):
                loop = b["loops"][role]
                region = b["after"]["regions"][role]
                self.assertEqual((loop["stores"], loop["cursor_halfwords"]), (count, count))
                self.assertEqual(loop["index_end"], None if role == "scratch" else count)
                self.assertEqual(loop["end"], ram.bases[role] + count * 2)
                self.assertEqual((region["base"], region["pointer"], region["slot"]),
                                 (ram.bases[role], ram.bases[role], slot))
                self.assertNotEqual(b["before"]["regions"][role]["sha256"], region["sha256"])
        self.assertEqual(b["after"]["cursors"]["secondary"], {"0x3e901ba4": 0, "gp+0x7d8": 0})
        self.assertEqual(b["after"]["cursors"]["regular"], {"0x3e901bb4": 0, "gp+0x7ec": 0})
        self.assertEqual(b["after"]["aux_1d"], 0x12345678)
        self.assertEqual(set(r["loops"]), {"secondary"})
        self.assertEqual(r["before"]["state_sha256"], r["after"]["state_sha256"])
        self.assertEqual(p0["events"][-1], ("return", 0))
        self.assertEqual(p1["events"][-1], ("return", 1))
        self.assertEqual(p0["regular_limit"], 4)
        self.assertEqual(p0["regular_fifo"]["after"], {"resident": 3, "readable": 2})
        self.assertEqual(put["after"]["cursors"]["regular"], {"0x3e901bb4": 2, "gp+0x7ec": 1})
        self.assertNotEqual(put["before"]["regions"]["regular"]["sha256"],
                            put["after"]["regions"]["regular"]["sha256"])
        self.assertEqual(put["after"]["regions"]["regular"]["sha256"],
                         sha256(bytes(ram.mem["regular"])).hexdigest())
        for role in ("secondary", "scratch"):
            self.assertEqual(put["before"]["regions"][role], put["after"]["regions"][role])
        self.assertEqual(json.loads(json.dumps(report))["status"], "composed")

    def test_idle_and_equal_tables_cannot_prove_external_drain(self):
        ram = Ram(limit=2, ci=1)
        trace = ram.trace()
        boot = observe(ram, trace, "boot")
        take = observe(ram, trace, "pop")
        ram.idle = True
        empty = observe(ram, trace, "pop")
        give = observe(ram, trace, "put", 0)  # advances producer without touching the scratch/secondary rings
        again = observe(ram, trace, "pop")    # normal wrap of consumer in the configured capacity
        report = w.check_handoff(boot, take, empty, give, again)
        self.assertEqual(report["status"], "composed")
        p = report["phases"][2]
        self.assertTrue(p["completed"])
        self.assertTrue(p["before"]["cpu_idle"] and p["after"]["cpu_idle"])
        self.assertEqual(p["events"][-1], ("return", 0xffffffff))
        self.assertEqual(p["regular_fifo"]["after"], {"resident": 1, "readable": 0})
        self.assertEqual(p["before"]["state_sha256"], p["after"]["state_sha256"])
        self.assertEqual(p["after"]["cursors"]["regular"], {"0x3e901bb4": 0, "gp+0x7ec": 1})
        self.assertEqual(report["phases"][-1]["after"]["cursors"]["regular"]["gp+0x7ec"], 0)
        self.assertEqual(report["external_drain"], "not_assessed")
        self.assertTrue(all(row["external_drain"] == "not_assessed" for row in report["phases"]))

    def test_equal_addresses_contents_cursors_and_labels_are_still_independent(self):
        first, second = Ram(), Ram()
        trace_a, trace_b = first.trace("same label"), second.trace("same label")
        boot = observe(first, trace_a, "boot")
        second.boot()  # different initialized fixture, not part of trace_a
        second.idle = True
        for kind in ("reinit", "pop"):
            with self.subTest(kind=kind):
                use = observe(second, trace_b, kind)
                report = w.check_handoff(boot, use)
                self.assertEqual(report["status"], "independent")
                self.assertEqual(report["edges"], [{"same_owner": False, "consecutive": False,
                                                    "exact_state_equal": True}])
                a, b = report["phases"]
                self.assertTrue(a["verified"] and b["verified"])
                self.assertEqual(a["trace_label"], b["trace_label"])
                self.assertNotEqual(a["owner_group"], b["owner_group"])
                self.assertEqual(a["after"]["state_sha256"], b["before"]["state_sha256"])
                self.assertEqual(report["external_drain"], "not_assessed")

    def test_swapped_same_size_region_roles_do_not_bind(self):
        ram = Ram()
        ram.boot()
        frame = ram.sample()
        roles = {"regular": "scratch", "scratch": "regular"}
        bad = replace(frame, regions=tuple(replace(r, role=roles.get(r.role, r.role)) for r in frame.regions))
        with self.assertRaisesRegex(w.EvidenceError, "resident scratch slot"):
            ram.trace(reader=lambda: bad).begin("reinit")

    def test_swapped_published_pointers_do_not_bind(self):
        ram = Ram()
        ram.boot()
        frame = ram.sample()
        bad = replace(frame, secondary_ptr=frame.regular_ptr, regular_ptr=frame.secondary_ptr)
        with self.assertRaisesRegex(w.EvidenceError, "secondary pointer"):
            ram.trace(reader=lambda: bad).begin("reinit")

    def test_wrong_role_in_getter_events_is_not_excused_by_good_post_bytes(self):
        ram = Ram()
        trace = ram.trace()
        trace.begin("boot")
        facts = list(ram.boot())
        facts[1] = ("get", 0x8a, ram.regular_ptr)
        facts[3] = ("get", 0x12, ram.secondary_ptr)
        with self.assertRaisesRegex(w.EvidenceError, "boot milestone 1"):
            trace.end(tuple(facts))

    def test_each_pass_count_is_checked_even_if_post_bytes_are_right(self):
        ram = Ram()
        trace = ram.trace()
        trace.begin("boot")
        facts = list(ram.boot())
        tag, base, stores, end = facts[6]
        facts[6] = (tag, base, stores - 1, end)
        with self.assertRaisesRegex(w.EvidenceError, "scratch_clear"):
            trace.end(tuple(facts))

    def test_missing_reinit_completion_even_with_equal_bytes(self):
        ram = Ram()
        trace = ram.trace()
        boot = observe(ram, trace, "boot")
        ram.idle = True
        trace.begin("reinit")
        partial = trace.end(ram.reinit()[:-1])  # tail release entry, but no observed caller return
        report = w.check_handoff(boot, partial)
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("phase[1]:completion_absent", report["reasons"])
        p = report["phases"][1]
        self.assertTrue(p["has_bytes"])
        self.assertFalse(p["verified"])
        self.assertEqual(p["before"]["state_sha256"], p["after"]["state_sha256"])
        self.assertEqual(report["external_drain"], "not_assessed")
        with self.assertRaisesRegex(w.EvidenceError, "sealed"):
            trace.begin("pop")

    def test_no_boot_completion_or_post_frame_does_not_make_initializer_evidence(self):
        ram = Ram()
        trace = ram.trace()
        trace.begin("boot")
        boot = trace.end(ram.boot()[:-1], capture_after=False)
        report = w.check_handoff(boot)
        self.assertEqual(report["status"], "incomplete")
        self.assertFalse(report["phases"][0]["completed"])
        self.assertIsNone(report["phases"][0]["after"])

    def test_pop_without_caller_return_does_not_complete(self):
        ram = Ram()
        trace = ram.trace()
        boot = observe(ram, trace, "boot")
        trace.begin("pop")
        partial = trace.end(ram.cpu("pop")[:-1])
        self.assertEqual(w.check_handoff(boot, partial)["status"], "incomplete")

    def test_return_with_unavailable_snapshot_bytes_cannot_join(self):
        ram = Ram()
        omit = False

        def sample():
            actual = ram.sample()
            if not omit:
                return actual
            return replace(actual, regions=tuple(replace(r, data=None) if r.role == "scratch" else r
                                                 for r in actual.regions))

        trace = ram.trace(reader=sample)
        boot = observe(ram, trace, "boot")
        omit = True
        reset = observe(ram, trace, "reinit")
        report = w.check_handoff(boot, reset)
        self.assertEqual(report["status"], "unproven")
        self.assertTrue(report["phases"][1]["completed"])
        self.assertIn("phase[1]:snapshot_bytes_missing", report["reasons"])
        self.assertIsNone(report["edges"][0]["exact_state_equal"])
        self.assertIsNone(report["phases"][1]["before"]["state_sha256"])

    def test_gap_changes_bytes_or_cursors_even_with_identical_owner(self):
        for change in ("scratch bytes", "secondary cursors"):
            with self.subTest(change=change):
                ram = Ram()
                trace = ram.trace()
                boot = observe(ram, trace, "boot")
                # Model an unrecorded change in offline fixture memory.
                if change == "scratch bytes":
                    ram.mem["scratch"][91] ^= 0x10
                else:
                    ram.sec = (1, 2)
                reset = observe(ram, trace, "reinit")
                report = w.check_handoff(boot, reset)
                self.assertEqual(report["status"], "unproven")
                self.assertTrue(report["edges"][0]["same_owner"])
                self.assertFalse(report["edges"][0]["exact_state_equal"])
                self.assertIn("edge[0]:boundary_mismatch", report["reasons"])

    def test_identical_boundary_does_not_allow_skipping_a_phase(self):
        ram = Ram()
        trace = ram.trace()
        boot = observe(ram, trace, "boot")
        observe(ram, trace, "reinit")
        use = observe(ram, trace, "pop")
        report = w.check_handoff(boot, use)
        self.assertEqual(report["status"], "unproven")
        self.assertEqual(report["edges"], [{"same_owner": True, "consecutive": False,
                                            "exact_state_equal": True}])
        with self.assertRaisesRegex(w.EvidenceError, "not issued"):
            w.check_handoff(boot, replace(use, ordinal=1))

    def test_reinit_preserves_regular_cursor_pair_and_release_order(self):
        for tamper in ("regular cursor", "release order"):
            with self.subTest(tamper=tamper):
                ram = Ram()
                trace = ram.trace()
                observe(ram, trace, "boot")
                trace.begin("reinit")
                events = list(ram.reinit())
                if tamper == "regular cursor":
                    ram.reg = (0, 1)  # corrupt the sample, not the locks
                    message = "regular cursor effect"
                else:
                    events[5], events[6] = events[6], events[5]
                    message = "reinit milestone 5"
                with self.assertRaisesRegex(w.EvidenceError, message):
                    trace.end(tuple(events))

    def test_cpu_cannot_mutate_tail_outside_live_limit(self):
        ram = Ram(limit=2)
        trace = ram.trace()
        observe(ram, trace, "boot")
        trace.begin("pop")
        events = ram.cpu("pop")
        ram.mem["regular"][-1] ^= 1  # impossible effect in this fixture's ordinary pop trace
        with self.assertRaisesRegex(w.EvidenceError, "regular byte effect"):
            trace.end(events)

    def test_overlapping_bounds_and_hashes_passed_as_payload_are_invalid(self):
        ram = Ram()
        frame = ram.sample()
        for mode, error in (("overlap", "overlap"), ("digest", "immutable bytes")):
            with self.subTest(mode=mode):
                def mutate(r):
                    if r.role != "regular":
                        return r
                    return (replace(r, base=frame.scratch_ptr + 2) if mode == "overlap"
                            else replace(r, data=sha256(r.data).hexdigest()))

                bad = replace(frame, regions=tuple(mutate(r) for r in frame.regions))
                with self.assertRaisesRegex(w.EvidenceError, error):
                    ram.trace(reader=lambda: bad).begin("boot")

    def test_requires_configured_cpu_limit_and_stays_pre_use_and_bounded(self):
        ram = Ram(limit=2)
        with self.assertRaisesRegex(w.EvidenceError, "configured limit"):
            w.Trace("no cursor mapping", ram.sample, regular_limit=2)
        with self.assertRaisesRegex(w.EvidenceError, "CPU limit missing"):
            w.Trace("no capacity", ram.sample).begin("pop")
        trace = ram.trace()
        observe(ram, trace, "boot")
        for _ in range(w.MAX_CPU_OPS):
            observe(ram, trace, "pop")
        with self.assertRaisesRegex(w.EvidenceError, "phase budget"):
            trace.begin("pop")
        with self.assertRaisesRegex(w.EvidenceError, "fresh pre-use"):
            trace.begin("reinit")
        with self.assertRaisesRegex(w.EvidenceError, "first phase"):
            trace.begin("boot")
        trace.seal()
        with self.assertRaisesRegex(w.EvidenceError, "sealed"):
            trace.begin("pop")


if __name__ == "__main__":
    unittest.main()
