"""Structural negatives and separate host-supplied actual-image checks."""

import json
import os
from pathlib import Path
import tempfile
import unittest

import service_evidence as e
import service_ledger as l


def jal(site, target, rd=1):
    d = target - site
    if d & 1 or not -(1 << 20) <= d < (1 << 20):
        raise ValueError("test immediate")
    n = d & 0x1FFFFF
    return (((n & 0x100000) << 11) | ((n & 0x7FE) << 20) | ((n & 0x800) << 9) |
            (n & 0xFF000) | (rd << 7) | 0x6F).to_bytes(4, "little")


def cjal(site, target):
    d = target - site
    if d & 1 or not -(1 << 11) <= d < (1 << 11):
        raise ValueError("test compressed immediate")
    n = d & 0xFFF
    return (0x2001 | ((n & 0x800) << 1) | ((n & 0x10) << 7) | ((n & 0x300) << 1) |
            ((n & 0x400) >> 2) | ((n & 0x40) << 1) | ((n & 0x80) >> 1) |
            ((n & 0xE) << 2) | ((n & 0x20) >> 3)).to_bytes(2, "little")


def overwrite(raw, pc, patch):
    at = pc - e.BASE
    return raw[:at] + patch + raw[at+len(patch):]


class StructureTests(unittest.TestCase):
    def test_exact_architectural_links_and_wrong_rd(self):
        pc = e.BASE + 8
        b = bytes(8) + jal(pc, pc - 6)
        self.assertEqual(l.direct(b, pc), (pc - 6, 4, 1))
        self.assertEqual(l.edge("test", pc, pc-6, 4, 1, "static", "unit")["link_pc"], hex(pc + 4))
        self.assertEqual(l.direct(bytes(8) + cjal(pc, pc - 6), pc), (pc - 6, 2, 1))
        self.assertEqual(l.edge("test", pc, pc-6, 2, 1, "static", "unit")["link_pc"], hex(pc + 2))
        with self.assertRaisesRegex(e.Refusal, "incorrect route"):
            l.expect_direct(bytes(8) + jal(pc, pc - 6, 0), pc, pc - 6, 4)
        with self.assertRaisesRegex(e.Refusal, "incorrect route"):
            l.expect_direct(b, pc, pc - 4, 4)
        with self.assertRaisesRegex(e.Refusal, "incorrect route"):
            l.expect_direct(b, pc, pc - 6, 2)

    def test_overlap_cross_kind_and_double_credit(self):
        z = e.BASE
        a = l.Span("native", z, z+24, l.RAW)
        tab = l.Span("table", z+8, z+12, l.DATA)
        detour = l.Span("call", z+8, z+12, l.DETOUR)
        tail = l.Span("new", z+24, z+32, l.LINKED)
        self.assertEqual(l.counts([a, tail])["executable_union"], 32)
        for duplicate in (a, tab, detour):
            with self.subTest(duplicate=duplicate), self.assertRaisesRegex(e.Refusal, "overlap"):
                l.ordered([a, duplicate])
        overlay = [(detour, "native", l.RAW)]
        self.assertEqual(l.counts(l.partition([a], overlay))["executable_union"], 24)
        with self.assertRaisesRegex(e.Refusal, "preimage owner"):
            l.partition([a], overlay * 2)

    def test_enclave_and_reserved_bytes(self):
        z = e.BASE
        a = l.Span("pre-existing data", z+20, z+26, l.DATA)
        with self.assertRaisesRegex(e.Refusal, "outside assigned island"):
            l.check_island([l.Span("last-halfword", z+30, z+34, l.LINKED)], (z+16, z+32), [a])
        with self.assertRaisesRegex(e.Refusal, "overlap"):
            l.check_island([l.Span("nested", z+22, z+24, l.LINKED)], (z+16, z+32), [a])
        l.check_island([l.Span("touching", z+26, z+30, l.LINKED)], (z+16, z+32), [a])
        with self.assertRaisesRegex(e.Refusal, "not empty"):
            l.check_blank(b"\x00\x01", (z, z+2), "fixture")
        with self.assertRaisesRegex(e.Refusal, "not read-only non-executable"):
            l.check_section_flags(".forward_constants", 6)
        with self.assertRaisesRegex(e.Refusal, "not read-only non-executable"):
            l.check_section_flags(".forward_constants", 3)

    def test_changed_bytes_not_changed_extent(self):
        z = e.BASE
        slot = l.Span("call", z+4, z+8, l.DETOUR)
        raw = bytes(16)
        variant = overwrite(raw, z+4, b"\0\1\0\2")
        report = l.verify_delta(raw, variant, [slot])[0]
        self.assertEqual((report["extent_bytes"], report["different_raw_bytes"]), (4, 2))
        for pc in (z+3, z+8, z+15):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(e.Refusal, "outside allowed"):
                l.verify_delta(raw, overwrite(variant, pc, b"\xff"), [slot])

    def test_partition_math_not_execution_counts(self):
        r = e.projection()
        e.validate_receipts(r)
        a, b = [l.receipt_spans(r[key]["build"], key) for key in ("s13", "s14")]
        w22, pub, full = [l.counts(l.local_spans(layers)) for layers in ([], [a], [a, b])]
        self.assertEqual([c["executable_union"] for c in (w22, pub, full)], [3044, 3092, 3606])
        self.assertEqual((w22[l.RAW], pub[l.RAW], full[l.RAW]), (3032, 2922, 2918))
        self.assertEqual((full[l.DATA], full[l.SYMBOLIC], full[l.DETOUR], full[l.LINKED]), (56, 102, 24, 562))
        proj = l.project_spans(r)
        p = proj["w22"] + a
        f = p + b
        self.assertEqual([l.counts(rows)["executable_union"] for rows in (*proj.values(), p, f)],
                         [734, 1508, 1652, 1810, 2328])
        self.assertEqual(l.counts(f)["address_union"], 2384)
        self.assertEqual(sum(s.size for s in a if s.kind == l.SYMBOLIC), 94+8)

    def test_receipt_refusals(self):
        for tier in ("w22", "publisher", "forward"):
            for label in ("rx_service", "source_writer", "original_publish", "gate_core2_idle", "gate_core2_outer"):
                with self.subTest(tier=tier, label=label), self.assertRaises(e.Refusal):
                    r = e.projection()
                    r["s15"]["cohorts"][tier]["observed_sites"][label] = 1
                    e.validate_receipts(r)
        for idx, path, value in (
            ("s15", ("physical",), True), ("s15", ("forced_ready",), True),
            ("s15", ("observer_writes",), True),
            ("s15", ("cohorts", "forward", "parked_samples", 0, "admission"), 1),
            ("s15", ("cohorts", "forward", "terminal_pcs", "2"), e.SERVICE),
            ("s15", ("cohorts", "publisher", "first_site_per_hart", 2, 0), 0),
            ("s12", ("pops", "child", "hardware_grant_observed"), True),
            ("s16", ("engine_retirement_observed",), True), ("s16", ("irq_synthesized",), True),
            ("s17", ("physical",), True), ("s14", ("production_selected",), True),
            ("s14", ("build", "parent_code"), e.CODE["w22"]),
            ("s13", ("build", "calls", 0, "link"), e.PUBLISH_CALLS[0]+2),
            ("s13", ("build", "calls", 1, "target"), e.FORWARD),
            ("s13", ("build", "sections", ".band_record", "stationary"), False),
            ("s14", ("build", "sections", ".forward_constants", "pc"), e.FORWARD),
            ("s9", ("runtime", "layout", "child", "runtime", 2), e.STARTUP[3]),
            ("s17", ("cases", "1:readback-pending", "record", "source_cursor_advanced"), True),
        ):
            with self.subTest(source=idx, path=path), self.assertRaises(e.Refusal):
                r = e.projection()
                node = r[idx]
                for k in path[:-1]:
                    node = node[k]
                node[path[-1]] = value
                e.validate_receipts(r)
        r = e.projection()
        r["s17"]["cases"]["1:readback-pending"]["record"]["delay"]["retired"]["readback"] = 1
        with self.assertRaisesRegex(e.Refusal, "pending read was promoted"):
            e.validate_receipts(r)
        r = e.projection()
        r["s13"]["build"]["sections"][".forward_text"] = e.FWD_SECTIONS[".forward_text"]
        with self.assertRaisesRegex(e.Refusal, "unexpected section"):
            e.validate_receipts(r)

    def test_file_receipt_adapter_no_downgrade(self):
        # A temporary structural fixture exercises the same filename loader, not a real receipt claim.
        r = e.projection()
        with tempfile.TemporaryDirectory() as d:
            for key, (component, fn) in e.RECEIPTS.items():
                dest = Path(d)/"research"/"checkpoints"/f"2026-12-05-npu-{component}"/fn
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(json.dumps(r[key]), encoding="utf-8")
            result, origin = e.read_receipts(repo=d, require_files=True)
            self.assertEqual(result, r)
            self.assertTrue(all(row["mode"] == "file/checked-fields" for row in origin.values()))
            fn = Path(d)/origin["s15"]["name"]
            fn.write_text('{"physical": false, "physical": true}', encoding="utf-8")
            with self.assertRaisesRegex(e.Refusal, "duplicate JSON key"):
                e.read_receipts(repo=d)
            fn.unlink()
            with self.assertRaisesRegex(e.Refusal, "missing receipt"):
                e.read_receipts(repo=d)


class ActualImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.receipts, cls.origin = e.read_receipts(require_files=os.environ.get("SERVICE_LEDGER_REQUIRE_RECEIPTS") == "1")
        cls.required = os.environ.get("SERVICE_LEDGER_REQUIRE_ACTUAL") == "1"

    def asset(self, key, optional=False):
        env = l.ENV[key]
        path = os.environ.get(env)
        if not path:
            if self.required and not optional:
                self.fail(f"required real input {env} is not set")
            self.skipTest(f"host did not supply {env}")
        return Path(path).read_bytes()

    def base(self):
        return {key: self.asset(key) for key in ("w22", "tx7", "retail")}

    def run_audit(self, tier):
        raw = self.base()
        elf = {}
        for key in ("publisher", "forward"):
            if tier == "w22" or (key == "forward" and tier == "publisher"):
                break
            raw[key] = self.asset(key)
            elf[key] = self.asset(key+"_elf")
        return l.audit(tier, raw, elf, self.receipts, self.origin), raw, elf

    def test_actual_w22_and_production_retail_baselines(self):
        report, raw, _ = self.run_audit("w22")
        self.assertEqual(set(report["baselines"]), {"tx7", "retail"})
        keys = report["verified_local_inputs"]["raw"]
        self.assertEqual(keys, {k: e.CODE[k] for k in ("w22", "tx7", "retail")})
        for wrong in ("tx7", "retail"):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(e.Refusal, "whole-file SHA-256"):
                l.audit("w22", {"w22": raw[wrong]}, {}, self.receipts)
        routes = {row["label"]: row for row in report["local_slice"]["routes_by_image"]["w22"]}
        for name, target, link in (
            ("hart2_to_worker", "0x8400ec48", "0x8400ee10"),
            ("band1_special", "0x8400e87a", "0x8400ed22"), ("band0_special", "0x8400e87a", "0x8400ed6a"),
            ("band1_ordinary", "0x84009da4", "0x8400ed92"), ("band0_ordinary", "0x84009da4", "0x8400eddc"),
            ("runtime_id_pop", "0x84004c16", "0x84009e78"), ("ordinary_writer", "0x8400f1ea", "0x84009eba"),
            ("batch_publish", "0x8400f1b4", "0x84009f5c"), ("partial_publish", "0x8400f1b4", "0x84009fa2"),
            ("return_old_id", "0x84004b96", "0x84009f70"), ("ordinary_diagnostic_or_delay", "0x8400bad6", "0x84009fbc"),
            ("native_writer_band0_diagnostic", "0x840048f4", "0x8400f47a"),
            ("native_writer_band1_diagnostic", "0x840048f4", "0x8400f48e"),
        ):
            self.assertEqual((routes[name]["target"], routes[name]["link_pc"]), (target, link))
        side = report["project_lineage_not_local_slice"]["w22_startup_pop_not_runtime_pop"]
        self.assertEqual((side["site"], side["target"], side["link_pc"]), ("0x84055c32", "0x84057000", "0x84055c34"))
        self.assertEqual(report["local_slice"]["totals_by_image"]["w22"]["executable_union"], 3044)
        self.assertEqual(report["w23_pinned_deltas"], {})
        self.assertTrue(all(row["credited_bytes"] == 0 for row in report["local_slice"]["zero_credit_candidates"]))

    def test_actual_publisher(self):
        report, raw, _ = self.run_audit("publisher")
        d = report["w23_pinned_deltas"]["publisher"]
        self.assertEqual(tuple(d[k] for k in ("rebound_call_instructions", "overlaid_call_bytes", "new_c_text_bytes",
                                              "existing_stationary_symbolic_bytes", "new_read_only_table_bytes")),
                         (2, 8, 48, 102, 0))
        self.assertEqual([s["different_raw_bytes"] for s in d["diff_by_nonstationary_section"] if s["class"] == l.DETOUR], [3, 3])
        self.assertEqual(d["different_raw_bytes"], sum(a != b for a, b in zip(raw["w22"], raw["publisher"])))
        # Old f1ea/f1b4 are still raw-identical, including the two stationary sections.
        self.assertEqual(l.blob_slice(raw["w22"], e.PUBLISH_NATIVE, 0x8400F528),
                         l.blob_slice(raw["publisher"], e.PUBLISH_NATIVE, 0x8400F528))
        r = {row["label"]: row for row in report["local_slice"]["routes_by_image"]["publisher"]}
        self.assertEqual((r["batch_publish"]["target"], r["partial_publish"]["target"], r["ordinary_writer"]["target"]),
                         ("0x84057200", "0x84057200", "0x8400f1ea"))

    def test_actual_full_ancestry_math_and_closed_boot(self):
        report, raw, elf = self.run_audit("forward")
        d = report["w23_pinned_deltas"]["forward"]
        self.assertEqual(tuple(d[k] for k in ("rebound_call_instructions", "overlaid_call_bytes", "new_c_text_bytes",
                                              "existing_stationary_symbolic_bytes", "new_read_only_table_bytes")),
                         (1, 4, 514, 0, 56))
        self.assertEqual(d["diff_by_nonstationary_section"][0]["different_raw_bytes"], 3)
        cumulative = report["w23_cumulative_delta_over_w22"]
        self.assertEqual(tuple(cumulative[k] for k in ("changed_span_envelope_including_data", "new_code_extent_not_including_stationary",
                                                       "additional_classified_code_in_project_receipt_union")), (630, 574, 676))
        self.assertEqual(cumulative["different_raw_bytes"], sum(a != b for a, b in zip(raw["w22"], raw["forward"])))
        self.assertEqual(l.blob_slice(raw["publisher"], 0x84057602, 0x84057604),
                         l.blob_slice(raw["forward"], 0x84057602, 0x84057604))
        routes = {row["label"]: row for row in report["local_slice"]["routes_by_image"]["forward"]}
        self.assertEqual((routes["ordinary_writer"]["target"], routes["ordinary_writer"]["link_pc"]), ("0x84057400", "0x84009eba"))
        self.assertEqual((routes["runtime_id_pop"]["target"], routes["runtime_id_pop"]["link_pc"]), ("0x84004c16", "0x84009e78"))
        for key in ("w22", "publisher", "forward"):
            boot = report["three_reset_receipt_s15"][key]
            self.assertEqual([site["pc"] for site in boot["hart2_first_sites"]], ["0x8400ee0a", "0x8400ec48", "0x8400ec7e", "0x84045744"])
            self.assertEqual(boot["hart2_terminal_pc"], "0x840400b2")
            self.assertFalse(boot["service_entered"])
            self.assertEqual(boot["observed_sites"]["source_writer"], 0)
            self.assertTrue(all(s == {"admission": 0, "parked": [1]*8} for s in boot["parked_samples"]))
        self.assertFalse(report["production_selected"])
        self.assertFalse(report["physical"])
        self.assertFalse(report["fully_reconstructed"])
        with self.assertRaisesRegex(e.Refusal, "missing ancestral"):
            l.audit("forward", {"w22": raw["w22"], "forward": raw["forward"]}, {"forward": elf["forward"]}, self.receipts)
        with self.assertRaisesRegex(e.Refusal, "ELF: whole-file"):
            l.audit("forward", raw, {"publisher": elf["forward"], "forward": elf["publisher"]}, self.receipts)
        promoted = e.projection()
        promoted["s15"]["cohorts"]["forward"]["observed_sites"]["rx_service"] = 1
        with self.assertRaisesRegex(e.Refusal, "observed_sites.rx_service"):
            l.audit("forward", raw, elf, promoted)

    def test_actual_redigested_style_bad_routes_and_overlap(self):
        _, raw, elf = self.run_audit("publisher")
        build = self.receipts["s13"]["build"]
        pub = raw["publisher"]
        # These are byte mutations for rejecting a static ledger, never inputs to an emulator.
        pc = e.PUBLISH_CALLS[0]
        bad = overwrite(pub, pc, jal(pc, e.FORWARD))
        # A diff confined to the right span is not sufficient. Independently reject misrouting.
        l.verify_delta(raw["w22"], bad, [row for row in l.receipt_spans(build, "s13") if row.kind != l.SYMBOLIC])
        with self.assertRaisesRegex(e.Refusal, "incorrect route"):
            l.route_table(bad, "publisher")
        with self.assertRaisesRegex(e.Refusal, "whole-file SHA-256"):
            l.audit("publisher", dict(raw, publisher=bad), elf, self.receipts)
        runtime = e.RUNTIME_POP
        wrong_pop = overwrite(pub, runtime, jal(runtime, e.STARTUP[3]))
        with self.assertRaisesRegex(e.Refusal, "incorrect route"):
            l.route_table(wrong_pop, "publisher")
        patch = l.Span("duplicate call credit", pc, pc+4, l.DETOUR)
        with self.assertRaisesRegex(e.Refusal, "overlap"):
            l.verify_delta(raw["w22"], pub, [patch, patch])

    def test_optional_actual_w20_parent(self):
        w20 = self.asset("w20", optional=True)
        raw = self.base()
        raw["w20"] = w20
        report = l.audit("w22", raw, {}, self.receipts, self.origin)
        result = report["project_lineage_not_local_slice"]["w20_raw_comparison_if_supplied"]
        self.assertEqual(result["pop_route"]["target"], "0x84004c16")
        self.assertEqual(result["pop_route"]["link_pc"], "0x84055c34")
        self.assertEqual(sum(d["different_raw_bytes"] for d in result["exact_raw_changes"]),
                         sum(a != b for a, b in zip(w20, raw["w22"])))


if __name__ == "__main__":
    unittest.main()
