"""Synthetic verifier tests and one opt-in replay of the canonical local inputs."""
from copy import deepcopy
import json
import os
from struct import pack
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

import actual_handoff as a
from w26_handoff import EvidenceError


def caller_words(target):
    # These words are data for the synthetic hook driver; it runs no machine code.
    hi = (target + 0x800) & 0xFFFFF000
    lo = (target - hi) & 0xFFF
    return pack("<II", hi | (5 << 7) | 0x37, (lo << 20) | (5 << 15) | (1 << 7) | 0x67)


class Fixture:
    def __init__(self, last=True):
        reset, put, token = 0x84004E1C, 0x84004B96, 0x6FFF
        # Encode the particular LUI a0,0x7 and ADDI a0,a0,-1 independently.
        words = caller_words(reset) + pack("<II", 0x7537, 0xFFF50513) + caller_words(put)
        s = a._Table(0x80100, 0x2000C, 0x20010, 0x20012, 0x4000, 0x9000)
        r = a._Table(0x60100, 0x20018, 0x2001C, 0x2001E, 0x7000, 0xF000)
        self.p = a._Plan(0x10000, reset, put, 0x840064B4, 0x8400651C, 0x84004BAA,
                         s, r, 0x20000, 0x30000, 0x20020, 0x20024, 0x6FFF if last else 0x6FFE,
                         token, words)
        p = self.p
        self.ram = {base: bytearray(n) for base, n in p.ranges}
        self.ram[s.mapping[0]][:] = b"\xa5" * s.mapped_bytes
        self.ram[r.mapping[0]][:] = b"\x5a" * r.mapped_bytes
        self.c = p.old_producer - 4
        for address, width, value in (
                (s.pointer, 4, s.base), (r.pointer, 4, r.base), (s.consumer, 2, 71), (s.producer, 2, 94),
                (r.consumer, 2, self.c), (r.producer, 2, p.old_producer), (p.limit_word, 4, 0x7000),
                (p.total_word, 4, 0xFFFFFFFF)):
            self.write(address, width, value)
        for i in range(4):
            self.write(r.base + 2 * (self.c + i), 2, i)
        self.ra, self.a0 = 0, 0
        self.events = []
        self.journal = a._DirectCaller(p, self.read, lambda: (self.ra, self.a0, (0x5550, 0x7E0, 23)))

    def read(self, addr, n):
        if self.p.caller <= addr < self.p.caller + len(self.p.code):
            i = addr - self.p.caller
            return self.p.code[i:i + n]
        for base, data in self.ram.items():
            if 0 <= addr - base <= len(data) - n:
                return bytes(data[addr - base:addr - base + n])
        raise AssertionError("read outside fixture")

    def write(self, addr, n, value):
        for base, data in self.ram.items():
            if 0 <= addr - base <= len(data) - n:
                data[addr - base:addr - base + n] = value.to_bytes(n, "little")
                return
        raise AssertionError("write outside fixture")

    def snap(self):
        return {base: bytes(data) for base, data in self.ram.items()}

    def pc(self, pc, ra=None, a0=None):
        if ra is not None:
            self.ra = ra
        if a0 is not None:
            self.a0 = a0
        self.journal.visit(pc, 4)

    def event(self, op, addr, n, v):
        if op == "w":
            self.journal.guest_store()
            self.write(addr, n, v)
        self.events.append([op, addr, n, v])
        self.journal.fixture_event()

    def reset(self):
        p, s = self.p, self.p.secondary
        self.before = self.snap()
        self.journal.start()
        self.pc(p.caller)
        self.pc(p.caller + 4)
        self.pc(p.reset, ra=p.caller + 8)
        self.event("r", s.pointer, 4, s.base)
        for i in range(0x4000):
            self.event("w", s.base + 2 * i, 2, i)
        self.event("w", s.consumer, 2, 0)
        self.event("w", s.producer, 2, 0)
        self.pc(p.caller + 8, a0=0)
        self.mid = self.snap()

    def put_effects(self):
        p, r = self.p, self.p.regular
        self.event("r", r.pointer, 4, r.base)
        self.event("w", r.base + 2 * p.old_producer, 2, p.ticket)
        self.event("w", r.producer, 2, (p.old_producer + 1) % 0x7000)
        self.event("w", p.total_word, 4, 0)

    def put(self, *, link_delta=0, token_delta=0, complete=True):
        p = self.p
        self.pc(p.caller + 12, a0=0x7000)
        self.pc(p.caller + 16, a0=p.ticket + token_delta)
        self.pc(p.caller + 20)
        self.pc(p.put, ra=p.caller + 24 + link_delta)
        self.put_effects()
        if complete:
            self.pc(p.caller + 24, a0=0)
        self.journal.finish()

    def export(self):
        return dict(events=self.events, stages=[self.mid], after=self.snap(), marks=self.p.marks(), ret=0, halt=None)


class ReplayWitnessTests(unittest.TestCase):
    def test_true_resumes_observed_bytes_and_single_slot(self):
        for last in (False, True):
            with self.subTest(last=last):
                f = Fixture(last=last)
                f.reset()
                f.put()
                v = a.verify_continuous_handoff(f.journal, f.export(), f.before)
                self.assertEqual(v["status"], "observed_same_guest")
                self.assertEqual([x["link"] for x in v["public"]], [f.p.caller + 8, f.p.caller + 24])
                self.assertEqual([x["resumed_at"] for x in v["public"]], [f.p.caller + 8, f.p.caller + 24])
                self.assertEqual(v["caller_pcs"][3:8], [f.p.caller + k for k in (8, 12, 16, 20)] + [f.p.put])
                c = v["continuity"]
                self.assertTrue(c["exact_boundary_equal"] and c["canonical_intermediate_matches"])
                self.assertEqual((c["bridge_events"], c["guest_bridge_writes"], c["host_memory_patches"]), (0, 0, 0))
                shas = c["snapshot_sha256_by_range"]
                self.assertEqual(shas["reset_resume"], shas["put_entry"])
                sec, reg = (v["tables"][k] for k in ("secondary", "regular"))
                self.assertNotEqual(sec["base"], reg["base"])
                self.assertNotEqual(sec["pointer_slot"], reg["pointer_slot"])
                self.assertNotEqual(sec["sha256"]["reset_entry"], sec["sha256"]["reset_resume"])
                self.assertEqual(sec["sha256"]["reset_resume"], sec["sha256"]["put_resume"])
                self.assertEqual(reg["sha256"]["reset_entry"], reg["sha256"]["put_entry"])
                self.assertNotEqual(reg["sha256"]["put_entry"], reg["sha256"]["put_resume"])
                self.assertEqual(sec["cursors"]["reset_resume"], [0, 0])
                self.assertEqual(reg["cursors"]["put_entry"], [f.c, f.p.old_producer])
                put = v["regular_put"]
                self.assertEqual(put["new_producer"], 0 if last else 0x6FFF)
                self.assertEqual((put["old_slot_value"], put["new_slot_value"], put["held_id"]), (0x5A5A, 0x6FFF, 0x6FFF))
                self.assertEqual(put["slot_address"], f.p.regular.base + 2 * f.p.old_producer)
                self.assertEqual((v["secondary_stores"], v["regular_stores"]), (0x4000, 1))
                self.assertEqual(v["external_drain"], "not_assessed")

    def test_identical_standalone_snapshots_are_not_a_witness(self):
        reset_run, put_run = Fixture(), Fixture()
        reset_run.reset()
        reset_run.journal.finish()  # stopped after reset; no bridge, put or final resume
        put_run.ram = {base: bytearray(data) for base, data in reset_run.mid.items()}
        put_before = put_run.snap()
        put_run.put_effects()      # independent CPU-owned byte fixture
        self.assertEqual(reset_run.mid, put_before)
        self.assertIsNot(reset_run.journal, put_run.journal)
        purported = dict(events=reset_run.events + put_run.events, stages=[reset_run.mid],
                         after=put_run.snap(), marks=reset_run.p.marks(), ret=0, halt=None, same_guest=True)
        with self.assertRaisesRegex(EvidenceError, "not standalone snapshots"):
            a.verify_continuous_handoff((reset_run.journal, put_before), purported, reset_run.before)
        with self.assertRaisesRegex(EvidenceError, "missing sequential public completion"):
            a.verify_continuous_handoff(reset_run.journal, purported, reset_run.before)

    def test_canonical_middle_must_be_the_actual_full_snapshot(self):
        f = Fixture()
        f.reset()
        f.put()
        r = f.export()
        different = dict(f.mid)
        different[f.p.ram] = b"\x01" + different[f.p.ram][1:]
        r["stages"] = [different]
        with self.assertRaisesRegex(EvidenceError, "canonical snapshots differ"):
            a.verify_continuous_handoff(f.journal, r, f.before)

    def test_gap_in_memory_outside_either_table_is_visible(self):
        f = Fixture()
        f.reset()
        # An unrealistically bypassed observer in this negative input, not a real VM write.
        f.ram[f.p.ram][0] ^= 1
        f.put()
        with self.assertRaisesRegex(EvidenceError, "exact intermediate bytes changed"):
            a.verify_continuous_handoff(f.journal, f.export(), f.before)

    def test_swapped_pointer_slots_rejected_even_with_good_table_writes(self):
        f = Fixture()
        s, r = f.p.secondary, f.p.regular
        f.write(s.pointer, 4, r.base)
        f.write(r.pointer, 4, s.base)
        f.reset()
        f.put()
        with self.assertRaisesRegex(EvidenceError, "table pointer"):
            a.verify_continuous_handoff(f.journal, f.export(), f.before)

    def test_missing_final_resume_cannot_be_reconstructed_from_good_bytes(self):
        f = Fixture()
        f.reset()
        f.put(complete=False)
        with self.assertRaisesRegex(EvidenceError, "missing sequential public completion"):
            a.verify_continuous_handoff(f.journal, f.export(), f.before)

    def test_wrong_public_link_or_ticket_or_bridge_pc(self):
        for mode, message in (("link", "wrong put public link"), ("ticket", "wrong guest-loaded held token"),
                              ("pc", "unexpected instruction in direct caller path"), ("store", "guest store in direct caller bridge")):
            with self.subTest(mode=mode):
                f = Fixture()
                f.reset()
                with self.assertRaisesRegex(EvidenceError, message):
                    if mode == "pc":
                        f.pc(f.p.caller + 16)
                    elif mode == "store":
                        f.journal.guest_store()
                    else:
                        f.put(**({"link_delta": -4} if mode == "link" else {"token_delta": -1}))

    def test_proxy_rejects_live_host_patch_without_calling_vm(self):
        raw = Mock()
        probe = a._GuestProbe(raw, SimpleNamespace(UC_HOOK_CODE=1, UC_HOOK_MEM_WRITE=2), Fixture().p, 0)
        probe.journal.start()
        with self.assertRaisesRegex(EvidenceError, "host memory patch"):
            probe.mem_write(0x20000, b"\0")
        with self.assertRaisesRegex(EvidenceError, "host remap"):
            probe.mem_map(0x20000, 4096, 3)
        raw.mem_write.assert_not_called()
        raw.mem_map.assert_not_called()


def cold_fixture():
    pair = "a" * 64
    views = {side: (str(i) * 64, "d" * 64) for i, side in enumerate(("parent", "child"))}
    symbols = {"w26_index_fill": {"pc": 0x100, "bytes": 20}, "w26_zero_fill": {"pc": 0x150, "bytes": 20}}
    build = {"symbols": symbols, "loops": {}}
    boot = dict(schema="w26-pool-cold/v1", scope="two-loader-resets/normal-cold/pre-use-pool-initialization", pair=pair,
                physical=False, forced_ready=False, observer_writes=False, initializer={}, cohorts={})
    for side, hashes in views.items():
        boot["cohorts"][side] = {"pre": {k: {"sha256": h} for k, h in zip(("code", "runtime_data"), hashes)}}
        loops, sources = {}, []
        reads = [[0x84004F0A, False], [0x84004F16, False], [0x84004F16, True]]
        for i, (key, _, n, resume, _, _) in enumerate(a.BOOT_LOOPS):
            site, route = resume - 12, 0x500 + 0x100 * i
            build["loops"][key] = {"site": site}
            symbols[f"w26_{key}_route"] = {"pc": route, "bytes": 100}
            data, ordered = a._fill(key)
            target = 0x150 if key == "zero" else 0x100
            loops[key] = dict(halfwords=n, rejoin=resume, all_registers_matched=True, ordered=ordered,
                              contents=a._sha(data), store_pcs=[site if side == "parent" else target + 4])
            if side == "child":
                sources.append(dict(loop=key, count=n, entry=target, link=route + 40))
        boot["initializer"][side] = dict(
            public=[["entry", 0, 0x84004E76, 0x84000170], ["returned", 0, 0x84000170, 0]],
            reinit_public_entries=0, pointer_publications_match=True, getters=[[x[-2], x[-1], 0x4000] for x in a.BOOT_LOOPS],
            resident_reads=reads, wait_entries=2, loops=loops, rejoin_order=["small", "regular", "zero"], sources=sources,
            sequence=a._boot_sequence(loops, reads))
    return boot, pair, views, build


class ColdEvidenceTests(unittest.TestCase):
    def test_pair_and_counts_not_an_exact_boot_file_digest(self):
        boot, pair, views, build = cold_fixture()
        refreshed = json.loads(json.dumps(boot, indent=4, sort_keys=True))
        report = a._cold_report(refreshed, pair, views, build)
        self.assertEqual(report["fixed_field_chronology"], "verified")
        self.assertFalse(report["live_owner_link_to_replay"])
        self.assertFalse(report["pointer_bases_exported"])
        c = report["images"]["child"]
        self.assertEqual(c["fixed_field_stores"], 15)
        self.assertEqual({key: v["stores"] for key, v in c["passes"].items()},
                         {"secondary": 0x4000, "regular": 0x7000, "scratch": 0x7000})
        legacy = deepcopy(boot)
        for row in legacy["initializer"].values():
            del row["sequence"]
        self.assertEqual(a._cold_report(legacy, pair, views, build)["fixed_field_chronology"], "unavailable_in_record")
        with self.assertRaisesRegex(EvidenceError, "cold PAIR"):
            a._cold_report(boot, "b" * 64, views, build)
        boot["initializer"]["child"]["loops"]["zero"]["halfwords"] -= 1
        with self.assertRaisesRegex(EvidenceError, "cold scratch pass mismatch"):
            a._cold_report(boot, pair, views, build)

    def test_expanded_chronology_rejects_swapped_publication_stores(self):
        boot, pair, views, build = cold_fixture()
        for row in boot["initializer"].values():
            seq = row["sequence"]
            sec = seq.index(["store", "secondary-pointer", 4, "8a"])
            reg = seq.index(["store", "regular-pointer", 4, "12"])
            seq[sec], seq[reg] = seq[reg], seq[sec]
        with self.assertRaisesRegex(EvidenceError, "cold fixed-field/loop chronology mismatch"):
            a._cold_report(boot, pair, views, build)


@unittest.skipUnless(os.environ.get("W26_ACTUAL") == "1", "canonical offline replay is opt-in")
class ActualInputTests(unittest.TestCase):
    def test_canonical_direct_caller_and_independent_cold_builder(self):
        report = a.actual_inputs()
        self.assertEqual(report["boot_to_fixture"], {"status": "independent", "same_owner": False, "composed": False})
        self.assertFalse(report["physical"] or report["cold_builder"]["live_owner_link_to_replay"])
        self.assertEqual(report["external_drain"], "not_assessed")
        self.assertEqual(set(report["cases"]), {f"h{hart}:{order}" for hart in (0, 2, 7) for order in (0, 1)})
        for case in report["cases"].values():
            self.assertTrue(case["independent_parent_child_vms"])
            self.assertEqual(case["reset_status_reads"], [1, 1])
            self.assertEqual([s["loop"] for s in case["child_sources"]], ["reset"])
            for image in ("parent", "child"):
                result = case[image]
                self.assertEqual(result["status"], "observed_same_guest")
                self.assertTrue(result["continuity"]["canonical_intermediate_matches"])
                self.assertEqual(result["continuity"]["guest_bridge_writes"], 0)
                self.assertEqual(result["continuity"]["host_memory_patches"], 0)
                self.assertEqual((result["secondary_stores"], result["regular_stores"]), (0x4000, 1))
                self.assertEqual([e["link"] for e in result["public"]], [e["resumed_at"] for e in result["public"]])
                self.assertEqual(result["regular_put"]["held_id"], 0x6FFF)
                self.assertEqual(result["regular_put"]["new_producer"], 0x6FFF if case["swapped_address_order"] else 0)
        self.assertEqual(json.loads(json.dumps(report))["schema"], "w26-actual-handoff/v1")


if __name__ == "__main__":
    unittest.main()
