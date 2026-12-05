"""Synthetic validator tests only. No captured events, firmware, or execution."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cold_compare as cp


class ColdCompareTests(unittest.TestCase):
    def setUp(self):
        # In-memory toy metadata; these are not observation receipts.
        init = {
            "loops": {name: {"halfwords": n, "all_registers_matched": True, "ordered": "toy-order",
                             "contents": "toy-contents", "rejoin": 2, "ra": 4, "sp": 8, "store_pcs": [6]}
                      for name, n in cp.LOOPS.items()},
            "pointer_publications_match": True, "wait_entries": 1, "reinit_public_entries": 0,
            "rejoin_order": list(cp.LOOPS), "sequence": [], "sources": ["toy"],
        }
        cohort = {
            "pre": {"code": dict(cp.W26_CODE), "runtime_data": {"sha256": "0" * 64}},
            "allocated_id_count": 2048, "descriptor_count": 8192, "descriptor_events": "toy-effects",
            "first_site_per_hart": [[2, "toy", 4]], "site_counts_per_hart": {"2": {"toy": 1}},
            "observed_sites": {"toy": 1}, "gate": [{"pc": 4}], "initializers": [],
            "l2": "toy-l2", "pop_port_trace": "toy-pop", "terminal_pcs": dict.fromkeys(map(str, range(8)), 4),
            "parked_samples": [{"admission": 0, "parked": [1] * 8} for _ in range(5)],
        }
        self.boot = {"pair": cp.PAIR, "schema": "w26-pool-cold/v1", **cp.SCOPE, "sites": {"toy": 4},
                     "cohorts": {"child": cohort},
                     "initializer": {"child": init, "parent": {"reinit_public_entries": 0}}}
        self.cap = {"pair": cp.PAIR, "physical": False, "boot": cp.BOOT_SHA, "cell": cp.CAP_CELL,
                    "cohorts": {s: deepcopy(cp.CAP) for s in ("child", "parent")}}
        self.checks = {"pair": cp.PAIR, "physical": False, "checks": {
            "05-init-oracle": {"measured": {"fill_stores": 73728, "fixed_stores": 0,
                                            "observed_builder_writes": 73728, "wait_entries": 1}},
            "09-boot-observer": {"measured": {"cold_reinit": {"w25": 0, "w26": 0}}},
        }}
        self.files = {"boot_sha256": cp.BOOT_SHA, "capacity_sha256": "c" * 64, "checks_sha256": "e" * 64}
        self.ref = cp.w26_reference(self.boot, self.cap, self.checks, self.files)
        self.anchors = {"schema": "w27-cold-anchors/v1", "w26_pair": cp.PAIR, "w27_code_sha256": "a" * 64,
                        "secondary_hooks": {"source_sha256": "b" * 64, "redirects": [
                            {"pc": cp.BASE + 16, "bytes_hex": "0100"}, {"pc": cp.BASE + 24, "bytes_hex": "0200"},
                        ]}}
        self.anchor_hash = cp.digest(json.dumps(self.anchors).encode())
        self.receipt = {"schema": "w27-cold-parity/v1", **cp.SCOPE, "sites": deepcopy(self.ref["sites"]),
                        "pins": cp.receipt_pins(self.files, self.anchor_hash), "resets": {}}
        for i, side in enumerate(cp.RUNS):
            self.receipt["resets"][side] = {
                **{k: deepcopy(self.ref[k]) for k in ("cohort", "initializer", "capacity")},
                "capture": {"id": f"unit-{i}", "stream_sha256": str(i) * 64, "complete": True},
                "visits": {cp.addr(pc): [0] * 8 for pc in cp.PCS},
            }
        self.w27 = self.receipt["resets"]["w27"]
        self.w27["cohort"]["pre"]["code"]["sha256"] = self.anchors["w27_code_sha256"]

    def compare(self, receipt=None):
        return cp.compare_receipt(self.ref, self.files, self.receipt if receipt is None else receipt,
                                  self.anchors, self.anchor_hash)

    def test_pair_boot_and_code_pins(self):
        for data, key, path in ((self.cap, "boot", "s3.boot"), (self.checks, "pair", "s4.pair"),
                                (self.files, "boot_sha256", "s2 raw SHA-256")):
            with self.subTest(path=path), patch.dict(data, {key: "f" * 64}):
                with self.assertRaisesRegex(cp.Invalid, path):
                    cp.w26_reference(self.boot, self.cap, self.checks, self.files)
        with patch.dict(self.receipt["pins"], {"anchors_sha256": "0" * 64}):
            with self.assertRaisesRegex(cp.Invalid, "receipt.pins.anchors_sha256"):
                self.compare()
        self.w27["cohort"]["pre"]["code"]["sha256"] = cp.W26_CODE["sha256"]
        with self.assertRaisesRegex(cp.Invalid, "pre.code pin"):
            self.compare()

    def test_baseline_only_and_raw_boot_hash(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            p = Path(tmp)
            raw = json.dumps(self.boot).encode()
            bh = cp.digest(raw)
            self.cap["boot"] = bh
            (p / "BOOT.json").write_bytes(raw)
            (p / "CAPACITY.json").write_text(json.dumps(self.cap), encoding="utf-8")
            (p / "CHECKS.json").write_text(json.dumps(self.checks), encoding="utf-8")
            with patch.object(cp, "BOOT_SHA", bh), redirect_stdout(StringIO()) as out:
                self.assertEqual(cp.main([tmp]), 2)
                report = json.loads(out.getvalue())
                self.assertEqual(report["status"], "baseline_only")
                self.assertEqual(report["visits"]["w26"], dict.fromkeys(map(cp.addr, cp.PCS)))
            (p / "BOOT.json").write_bytes(raw + b"\n")
            with patch.object(cp, "BOOT_SHA", bh), redirect_stdout(StringIO()) as out:
                self.assertEqual(cp.main([tmp]), 1)
                self.assertIn("s2 raw SHA-256", json.loads(out.getvalue())["error"])
            p.joinpath("BOOT.json").write_text('{"pair": 0, "pair": 1}', encoding="utf-8")
            with self.assertRaisesRegex(cp.Invalid, "duplicate JSON key"):
                cp.load_json(p / "BOOT.json")

    def test_all_loops_and_full_cohort_are_compared_to_w26(self):
        self.assertEqual(self.compare()[1], [])
        for name in cp.LOOPS:
            for field, val in (("halfwords", 0), ("ordered", "changed"), ("store_pcs", [10])):
                with self.subTest(loop=name, field=field), patch.dict(self.w27["initializer"]["loops"][name], {field: val}):
                    self.assertIn(f"loops.{name}.{field}", self.compare()[1][0])
        for key, val in (("allocated_id_count", 2047), ("descriptor_count", 8191), ("descriptor_events", "changed"),
                         ("terminal_pcs", {}), ("first_site_per_hart", []), ("gate", []), ("l2", "changed"),
                         ("pop_port_trace", "changed"), ("initializers", ["toy-extra"]), ("site_counts_per_hart", {})):
            # Even when the two fresh receipts agree, the pinned W26 reference must match.
            r = deepcopy(self.receipt)
            for side in cp.RUNS:
                r["resets"][side]["cohort"][key] = val
            with self.subTest(key=key):
                self.assertEqual(len(self.compare(r)[1]), 2)
                self.assertIn(f"cohort.{key}", self.compare(r)[1][0])
        self.w27["cohort"]["parked_samples"][4]["parked"][7] = True  # not the integer 1
        self.w27["capacity"]["samples"]["parked"] -= 1
        errors = self.compare()[1]
        self.assertIn("parked_samples[4].parked[7]", errors[0])
        self.assertIn("capacity.samples.parked", errors[1])

    def test_visits_are_explicit_and_not_inferred(self):
        site = cp.addr(cp.POP)
        for side in cp.RUNS:
            self.receipt["resets"][side]["visits"][site][7] = 2
        visits, errors = self.compare()
        self.assertEqual(errors, [])
        self.assertEqual(visits["w27"]["counts"][site], {"per_hart": [0] * 7 + [2], "total": 2})
        self.w27["visits"][site] = [2] + [0] * 7
        self.assertIn(f"visits.w27.{site}", self.compare()[1][0])  # same total, different hart
        with patch.dict(self.w27["visits"], {site: [0] * 7}):
            with self.assertRaisesRegex(cp.Invalid, "need eight"):
                self.compare()
        with patch.dict(self.w27["capture"], {"complete": False}):
            with self.assertRaisesRegex(cp.Invalid, "capture.complete"):
                self.compare()
        del self.w27["visits"][cp.addr(cp.PUT)]
        with self.assertRaisesRegex(cp.Invalid, "resets.w27.visits"):
            self.compare()

    def test_checked_bytes_and_static_drift(self):
        # Sparse toy bytes, not firmware. Bytes at a listed site can disagree with historical text.
        image = bytearray(0xc000)
        pc = cp.CALLS[0][1]
        at = pc - cp.BASE
        image[at:at + 4] = bytes.fromhex("eff0dfff")  # jal x1, -4
        spans = cp.verify_anchors(self.anchors, len(image))
        for hook_pc, raw in spans:
            i = hook_pc - cp.BASE
            image[i:i + len(raw)] = raw
        child = bytearray(image)
        child[0] = 1  # difference outside the sampled PCs
        images = {"w26": image, "w27": child}

        def pins():
            return {s: {"bytes": len(data), "sha256": cp.digest(data)} for s, data in images.items()}

        loaded, errors = cp.compare_loaded(images, pins(), spans)
        self.assertEqual(errors, [])
        word = loaded["sites"][cp.addr(pc)]["w26"]
        self.assertEqual((word["target"], word["class"]), (cp.addr(pc - 4), "direct_call_other"))
        stale = pins()
        child[at:at + 4] = bytes.fromhex("6f008000")  # jal x0, +8
        with self.assertRaisesRegex(cp.Invalid, "w27 CODE SHA-256"):
            cp.compare_loaded(images, stale, spans)
        child[16] ^= 1
        errors = cp.compare_loaded(images, pins(), spans)[1]
        self.assertEqual(len(errors), 2)
        self.assertIn("pinned W26 bytes changed", errors[1])
        with self.assertRaisesRegex(cp.Invalid, "W26 redirect pin"):
            cp.compare_loaded(images, pins(), [(cp.BASE + 16, b"\x03\x00"), spans[1]])

    def test_rv32_compressed_direct_target(self):
        for hex_bytes, insn, relative in (("fdbf", "c.j", -2), ("0920", "c.jal", 2)):
            row = cp.instruction(bytes.fromhex(hex_bytes), cp.BASE)
            self.assertEqual((row["kind"], row["target"]), (insn, cp.addr(cp.BASE + relative)))


if __name__ == "__main__":
    unittest.main()
