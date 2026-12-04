"""Host QA: pure decoder tests plus non-skipping tests with the real local inputs."""

from copy import deepcopy
import json
import os
from pathlib import Path
import re
import unittest
from unittest.mock import patch

import core2_admission as c
import core2_receipts as r


def mutate(doc, path, value):
    node = doc
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value


class DecoderTests(unittest.TestCase):
    def test_signed_mixed_width_and_unlinked_jump(self):
        # -4 JAL ra; -2 C.JAL; -4 JAL x0. At 0x1002 a wide JAL is legal.
        code = c.Code(bytes.fromhex("eff0dfff fd3f 6ff0dfff"), 0x1002)
        insns = code.walk(0x1002, 0x100C)
        self.assertEqual(list(insns), [0x1002, 0x1006, 0x1008])
        for pc, size, target, link, rd in (
            (0x1002, 4, 0x0FFE, 0x1006, 1),
            (0x1006, 2, 0x1004, 0x1008, 1),
            (0x1008, 4, 0x1004, None, 0),
        ):
            t = insns[pc].transfer()
            self.assertEqual((t["width"], t["target"], t["link"], t["rd"]), (size, target, link, rd))
        with self.assertRaises(c.CheckError):
            c.direct_call(insns, 0x1004, 2)  # Would start in the middle of a JAL.
        with self.assertRaises(c.CheckError):
            c.direct_call(insns, 0x1008, 4)  # Jump isn't a call through ra.
        with self.assertRaises(c.CheckError):
            code.walk(0x1002, 0x1004)  # Window ends in a JAL.

    def test_branches_and_indirect_links(self):
        for bits, width, kind, target, fall, rs1 in (
            (0xFE000EE3, 4, "beq", 0x0FFE, 0x1006, 0),
            (0xC011, 2, "c.beqz", 0x1006, 0x1004, 8),
            (0xFFFD, 2, "c.bnez", 0x1000, 0x1004, 15),
            (0x9282, 2, "c.jalr", None, None, 5),
        ):
            with self.subTest(kind=kind):
                t = c.Instruction(0x1002, width, bits).transfer()
                self.assertEqual((t["op"], t["target"], t["fallthrough"], t["rs1"]), (kind, target, fall, rs1))
                self.assertEqual(t["link"], 0x1004 if kind == "c.jalr" else None)
        with self.assertRaises(c.CheckError):
            c.Code(b"\x6f\x00", 0).at(0)  # Truncated four-byte instruction.

    def test_receipt_parser_refuses_duplicate_members_and_non_json_numbers(self):
        for bad in (b'{"barrier":{"parked":0,"parked":1}}', b'{"x":NaN}', b'[]'):
            with self.subTest(bad=bad), self.assertRaises(r.CheckError):
                r.read_json(bad, "s7")


class RealInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {}
        for role, var in (("parent", "W23_PARENT"), ("tx7", "W23_TX7"), ("retail", "W23_RETAIL")):
            if not os.environ.get(var):
                raise AssertionError(f"real-input QA requires {var}; see README.md")
            cls.raw[role] = Path(os.environ[var]).read_bytes()
        cls.docs, cls.receipt_hashes = r.load_receipts()
        cls.report = c.build_report(cls.raw, cls.docs, cls.receipt_hashes)
        cls.codes = {role: c.locate_code(raw) for role, raw in cls.raw.items()}

    def test_three_images_call_sites_and_links(self):
        images = self.report["images"]
        self.assertEqual({k: v["sha256"] for k, v in images.items()}, r.CODE_PINS)
        for role, image in images.items():
            with self.subTest(role=role):
                self.assertEqual(image["startup_entry"], 0x8400EE0A)
                self.assertEqual(image["worker_entry"], 0x8400EC48)
                for band, credit, credit_link, service, service_link in (
                    (1, 0x8400ED20, 0x8400ED22, 0x8400ED8E, 0x8400ED92),
                    (0, 0x8400ED68, 0x8400ED6A, 0x8400EDD8, 0x8400EDDC),
                ):
                    paths = image["branch_dependent_ring_paths"][str(band)]
                    edge = paths["credit_call"]
                    self.assertEqual((edge["pc"], edge["target"], edge["link"], edge["width"]),
                                     (credit, 0x8400E87A, credit_link, 2))
                    edge = paths["service_call"]
                    self.assertEqual((edge["pc"], edge["target"], edge["link"], edge["width"]),
                                     (service, 0x84009DA4, service_link, 4))
                    self.assertEqual(paths["conditional_service_edge"]["pc"], credit_link)
                    self.assertEqual(paths["conditional_service_edge"]["target"], service - 6)
                hook_sites = image["selected_admission_sites"]
                self.assertEqual(set(hook_sites), {"startup", "outer", "idle"})
                for phase, rows in hook_sites.items():
                    self.assertEqual(bool(rows), role != "retail")
                    for row in rows:
                        t = row["selected"]
                        self.assertTrue(any(lo <= t["pc"] < hi for lo, hi in c.PHASES[phase]))
                        self.assertEqual(t["link"], t["pc"] + t["width"] if t["rd"] else None)
                        self.assertNotIn(t["target"], (0x8400E87A, 0x84009DA4))
                        self.assertTrue(row["retail_overlapping_instructions"])
                cold = image["cold_wrapper_comparison"]
                self.assertEqual(cold["selected_owner_call"], role != "retail")
                if role != "retail":
                    edge = cold["transfer_at_comparison_address"]
                    self.assertEqual((edge["pc"], edge["target"], edge["link"]),
                                     (0x8400E37A, 0x84047000, 0x8400E37E))
        [thunk] = images["retail"]["startup_thunk_transfers"]
        self.assertEqual((thunk["pc"], thunk["target"], thunk["link"], thunk["width"]),
                         (0x8400EE0E, 0x8400EC48, 0x8400EE10, 2))
        guards = self.report["retail_native_conditions"]
        self.assertEqual([t["address"] for t in guards["startup_loads"]], [0x3E904708, 0x3E9046FA, 0x3E9046F9])
        self.assertEqual(guards["receipt_mode_byte"], 0x3E9046F8)
        self.assertEqual(guards["outer_and_idle_mode_load_pcs"], [0x8400ECC2, 0x8400ECE6])
        later = images["parent"]["later_service_calls"]
        self.assertEqual({name: (t["pc"], t["target"], t["link"]) for name, t in later.items()}, {
            "original_id_pop": (0x84009E74, 0x84004C16, 0x84009E78),
            "ordinary_handoff": (0x84009EB6, 0x8400F1EA, 0x84009EBA),
            "batch_publish": (0x84009F58, 0x8400F1B4, 0x84009F5C),
            "partial_publish": (0x84009F9E, 0x8400F1B4, 0x84009FA2),
        })

    def test_real_owner_vectors_pc_counts_and_scope(self):
        owner = self.report["natural_owner"]
        barrier = owner["terminal"]["barrier"]
        self.assertEqual(barrier, dict(armed=0, drained=[0]*5, fault=0, parked=[1]*8,
                                       prepared=0, ready=[0]*8, released=0, request=1))
        self.assertEqual(owner["terminal"]["admission"], dict(active=0, closed=1, deferred=[0]*6, fault=0))
        self.assertEqual(owner["terminal"]["worker"], dict(feature=0, mode=3, service=1, start=0))
        self.assertEqual(owner["anchor_1_after_selected_fields"]["barrier"]["parked"], [0]*8)
        self.assertEqual(owner["pcs"]["gate_return"], 0x8400E37E)
        self.assertEqual(owner["pcs"]["start_store"], 0x8400E38A)
        self.assertEqual({k: v for k, v in owner["observed_pc_entries"].items() if v},
                         dict(wrapper=1, gate_call=1, w1700k_cold_ring_gate=1, npu_barrier_poll=9))
        self.assertNotIn(0x8400EC48, owner["pcs"].values())
        self.assertEqual(owner["park_interpretation"]["hart2_worker_entry_or_park_pc"], "not established by this receipt")
        self.assertEqual(owner["observed_adapter_accesses"], [])
        self.assertIs(owner["observer_guest_writes"], False)
        self.assertIs(owner["observer_mmio_reads"], False)
        self.assertIn("excludes pre-wire execution", owner["window"])
        self.assertIn("isolated accelerated RRO slices", owner["window"])

    def test_real_contexts_do_not_inherit_natural_admission(self):
        boot = self.report["boot_context"]
        self.assertEqual(boot["runs"]["child"]["coordinator"]["hart"], 0)
        self.assertEqual(boot["runs"]["child"]["gate"][-1]["ra"], 0x8400E37E)
        self.assertEqual(boot["runs"]["parent"]["closed_samples"][-1]["parked"], [1]*8)
        self.assertIs(boot["child_startup_pop"]["hardware_grant_observed"], False)
        run = self.report["runtime_context"]
        self.assertIs(run["device_irq"], False)
        self.assertIs(run["modeled_hart_id"], True)
        self.assertEqual(run["runtime_return"], 0x84009E78)
        self.assertEqual(run["startup_pop"]["link"], 0x84055C34)
        for band in (0, 1):
            cases = run["service_cases"]
            self.assertIsNone(cases[f"{band}:no-descriptor:boundary"]["pop_link"])
            self.assertEqual(cases[f"{band}:empty-pop:pop-return"]["pop_a0"], 0xFFFFFFFF)
            self.assertEqual(cases[f"{band}:owned:boundary"]["pc"], 0x8400F1EA)
            self.assertEqual(cases[f"{band}:owned:boundary"]["stop"], "helper-entry")
        self.assertIs(self.report["pair_context"]["s9"]["production_selected"], False)
        self.assertIs(self.report["pair_context"]["s10"]["production_selected"], False)

    def test_image_refusals_precede_decode(self):
        changed = bytearray(self.raw["parent"])
        changed[-1] ^= 1  # Outside checked instruction landmarks if the file has a trailer.
        refusals = (
            {**self.raw, "parent": bytes(changed)},
            {**self.raw, "tx7": self.raw["tx7"][:-1]},
            {**self.raw, "retail": self.raw["tx7"], "tx7": self.raw["retail"]},
        )
        with patch.object(c, "locate_code", side_effect=AssertionError("decoded unpinned input")):
            for altered in refusals:
                with self.assertRaisesRegex(c.CheckError, "whole CODE SHA-256 mismatch"):
                    c.build_report(altered, self.docs, self.receipt_hashes)

    def test_structure_refusals_on_decoded_real_windows(self):
        code = self.codes["parent"]
        insns = {**code.walk(c.WORKER, c.STARTUP), **code.walk(c.STARTUP, c.STARTUP_END)}
        pc = 0x8400ED8E
        wide = insns[pc]
        with self.assertRaises(c.CheckError):
            c.direct_call(insns, pc+2, 2)
        # Decoder-only negative control on an in-memory instruction record.
        with self.assertRaises(c.CheckError):
            c.direct_call({pc: c.Instruction(pc, 4, wide.bits & ~(31 << 7))}, pc, 4, c.SERVICE)
        with self.assertRaises(c.CheckError):
            c.direct_call({pc: c.Instruction(pc, 4, wide.bits ^ (1 << 21))}, pc, 4, c.SERVICE)
        pc = 0x8400ED22
        with self.assertRaises(c.CheckError):
            c.guard({pc: c.Instruction(pc, 4, insns[pc].bits ^ (1 << 12))}, pc, c.RING_GUARDS[pc])
        lo, hi = c.PHASES["outer"][0]
        stock_code = self.codes["retail"]
        stock = {**stock_code.walk(c.WORKER, c.STARTUP), **stock_code.walk(c.STARTUP, c.STARTUP_END)}
        no_outer = {pc: ins for pc, ins in insns.items() if not lo <= pc < hi}
        no_outer.update({pc: ins for pc, ins in stock.items() if lo <= pc < hi})
        with self.assertRaisesRegex(c.CheckError, r"parent\.outer"):
            c.phase_sites("parent", no_outer, stock)

    def test_owner_refusals_on_modified_real_receipt(self):
        for key, val in (
            ("terminal.barrier.parked", 255),
            ("terminal.barrier.parked", [True]*8),
            ("terminal.barrier.drained", [0]*8),
            ("terminal.barrier.ready", [0]*7),
            ("terminal.barrier.request", True),
            ("terminal.admission.deferred", 0),
            ("terminal.worker.start", 1),
            ("pcs.gate_return", 0x8400E37C),
            ("observed_pc_entries.gate_return", 1),
            ("observed_adapter_accesses", [1]),
            ("window", "all execution"),
            ("code", r.CODE_PINS["parent"]),
        ):
            with self.subTest(key=key):
                altered = deepcopy(self.docs["s7"])
                mutate(altered, key.split("."), val)
                with self.assertRaisesRegex(r.CheckError, re.escape("s7." + key)):
                    r.natural_owner(altered)

    def test_context_refusals_on_modified_real_receipts(self):
        alter = deepcopy(self.docs["s6"])
        block = self.report["boot_context"]["comparison_key"]
        alter[block]["child"]["gate"][-1]["ra"] -= 2
        cold = self.report["images"]["parent"]["cold_wrapper_comparison"]["transfer_at_comparison_address"]
        with self.assertRaisesRegex(r.CheckError, r"\.gate\[2\]\.ra"):
            r.boot_context(alter, cold)
        calls = self.report["images"]["parent"]["later_service_calls"]
        for path, replacement in ((["device_irq"], True),
                                  (["runtime", "cases", "0:owned:pop-return", "pop_link"], 0x84009E76)):
            alter = deepcopy(self.docs["s8"])
            mutate(alter, path, replacement)
            with self.assertRaisesRegex(r.CheckError, re.escape(".".join(path))):
                r.runtime_context(alter, calls, self.codes["parent"].span)
        changed = deepcopy(self.docs["s10"])
        changed["production_selected"] = True
        with self.assertRaisesRegex(r.CheckError, r"s10\.production_selected"):
            r.pair_context(self.docs["s9"], changed, calls)

    def test_canonical_report(self):
        text = c.report_json(self.report)
        self.assertEqual(json.loads(text), self.report)
        self.assertEqual(self.report["schema"], "core2-admission-report/v1")
        self.assertEqual(self.report["receipt_sha256"], self.receipt_hashes)
        reversed_images = dict(reversed(list(self.raw.items())))
        rebuilt = c.build_report(reversed_images, self.docs, self.receipt_hashes)
        self.assertEqual(c.report_json(rebuilt), text)
        self.assertTrue(text.endswith("\n") and text.count("\n") == 1)


if __name__ == "__main__":
    unittest.main()
