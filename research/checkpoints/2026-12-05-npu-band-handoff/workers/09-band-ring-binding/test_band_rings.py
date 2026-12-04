"""Unit and receipt-backed checks for the read-only resolver."""
from copy import deepcopy
from dataclasses import replace
import os
from pathlib import Path
import unittest

from band_native import (EvidenceError, PUBLISHER, WORKER, WRITER, logical_band,
                         next_cursor_on_success, next_probe_index, resolve_native)
from resolve_band_rings import FILES, check_receipts, load_project, replay_trials, verify_bytes


class StaticTest(unittest.TestCase):
    def test_select_and_resolve(self):
        # Bits 26..29 are nonzero in both cases; they are not the band.
        self.assertEqual(logical_band(0x3c000000), 0)
        self.assertEqual(logical_band(0x3e000000), 1)
        data = resolve_native()
        self.assertEqual(data["publisher_arguments"], [0, 1])
        self.assertEqual(data["other_publisher_arguments"], "no store")
        for b, (desc, txwi, cursor, block, mask, publish_pc) in zip(data["bands"], (
            (0x3e9021ec, 0x3e901f38, 0x3e903978, 0x3e904700, 0x1ff, 0x8400f1c8),
            (0x3e90459c, 0x3e902abc, 0x3e9021f4, 0x3e9046fc, 0x3ff, 0x8400f1e6),
        )):
            d, t, c, r = (b[k] for k in ("descriptor", "txwi", "cursor", "register_block"))
            self.assertEqual((d["base_cell"], t["base_cell"], c["cell"], r["base_cell"]),
                             (desc, txwi, cursor, block))
            self.assertEqual((d["stride"], t["stride"], d["next_mask"], d["indexed_slots"], c["bytes"]),
                             (16, 128, mask, mask + 1, 2))
            ctl, peer = r["control"], r["peer"]
            self.assertEqual((ctl["pc"], ctl["offset"], ctl["access"], ctl["bytes"], ctl["source_cursor_cell"]),
                             (publish_pc, 8, "sw", 4, cursor))
            self.assertEqual((peer["offset"], peer["access"], peer["bytes"], peer["worker_uses_low_bytes"]),
                             (12, "lw", 4, 2))
            for value in (d["base_value"], t["base_value"], c["value"], r["base_value"], ctl["address"], peer["address"]):
                self.assertIsNone(value)
            for old, new in ((0, 1), (mask - 1, mask), (mask, 0)):
                self.assertEqual(next_probe_index(old, mask), new)
                self.assertEqual(next_cursor_on_success(old, mask), new)

    def test_reject_swapped_native_roles(self):
        with self.assertRaisesRegex(EvidenceError, "branch sense"):
            resolve_native(writer={0: WRITER[1], 1: WRITER[0]})
        with self.assertRaisesRegex(EvidenceError, "descriptor paths"):
            resolve_native(writer={**WRITER, 0: replace(WRITER[0], next_descriptor=WRITER[1].descriptor)})
        with self.assertRaisesRegex(EvidenceError, "cursor identity"):
            resolve_native(publisher={**PUBLISHER, 0: replace(PUBLISHER[0], cursor_lhu=PUBLISHER[1].cursor_lhu)})
        with self.assertRaisesRegex(EvidenceError, "register cell identity"):
            resolve_native(worker={**WORKER, 0: replace(WORKER[0], block=WORKER[1].block)})
        with self.assertRaisesRegex(EvidenceError, "wrap evidence"):
            resolve_native(writer={**WRITER, 0: replace(WRITER[0], next_mask=0x3ff, cursor_limit=0x3ff)})
        with self.assertRaisesRegex(EvidenceError, r"\+8 store / \+12 peer"):
            ctl = replace(PUBLISHER[0].store, displacement=12)
            resolve_native(publisher={**PUBLISHER, 0: replace(PUBLISHER[0], store=ctl)})

    def test_geometry_controls_have_distinct_baselines(self):
        r7 = [0x83040000, 0x83a80000, 0x83038000, 0x8303c000, 1024, 512]
        retail = dict(tx=dict(dma_bases=[0x83080000, 0x830b4000], count_each=1024),
                      rx=dict(dma_bases=[0x83040000, 0x83043000], count_each=512))
        trials = replay_trials(r7, retail)
        raw, reason, valid = trials["observed-retail-slices"]
        correct, ok, accepted = trials["retail-only-tx1-count-changed"]
        self.assertEqual((reason, valid, ok, accepted), ("tx-count", 0, "ok", 1))
        self.assertEqual(raw[:5], correct[:5])
        self.assertEqual((raw[5], correct[5]), (1024, 512))
        self.assertEqual(trials["last-rx-overflows"],
                         ([0x83080000, 0x830b4000, 0x83040000, 0x83ffe000, 1024, 512], "pool-end", 0))


class ReceiptTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        configured = os.environ.get("W23_PROJECT_ROOT")
        cls.root = Path(configured) if configured is not None else Path.cwd()
        if configured is None and not any((cls.root / f).is_file() for f in FILES.values()):
            raise unittest.SkipTest("set W23_PROJECT_ROOT to run tests on the project receipts")
        cls.originals = load_project(cls.root)

    def test_positive_bindings_and_limits(self):
        report = check_receipts(self.originals)
        host = {b["offset"]: b for b in report["host_r7"]["blocks"]}
        for offset, address, dma, n, stride in (
            (0xa0, 0x1ec0d0a0, 0x83040000, 1024, 208), (0xb0, 0x1ec0d0b0, 0x83a80000, 512, 208),
            (0x180, 0x1ec0d180, 0x83038000, 512, 24), (0x190, 0x1ec0d190, 0x8303c000, 512, 24),
        ):
            row = host[offset]
            self.assertEqual(tuple(row[k] for k in ("modeled_rv_address", "dma_base", "count", "stride")),
                             (address, dma, n, stride))
        self.assertIsNone(host[0xb0]["plus12_read"])
        self.assertEqual(host[0x180]["plus12_read"], 0)
        self.assertFalse(report["host_r7"]["hardware_started"])
        self.assertFalse(report["w22"]["active_gate_executed"])
        self.assertEqual(report["w22"]["trials"]["observed-r7-host-writes"]["native_valid"], 1)
        self.assertEqual(report["w22"]["trials"]["observed-retail-slices"]["native_valid"], 0)
        self.assertEqual(report["stop_bus"]["arithmetic_pair_starts"], [0x1fb50900, 0x1fb50910])
        self.assertIsNone(report["stop_bus"]["native_band_for_publication_monitor"])
        self.assertIsNone(report["stop_bus"]["independent_engine_retirement"])

    def test_length_label_and_numeric_alias_do_not_bind(self):
        data = deepcopy(self.originals)
        # Semantic checks, intentionally bypassing the byte pins for this control.
        # Pretend each queue is labeled for the native ring with its observed length.
        data["s5"]["host_rows"].reverse()
        for row in data["s5"]["host_rows"]:
            row["name"] = "band0" if row["n"] == 512 else "band1"
        report = check_receipts(data)
        host = {b["offset"]: b for b in report["host_r7"]["blocks"]}
        self.assertEqual(host[0xa0]["count"], report["native"]["bands"][1]["descriptor"]["indexed_slots"])
        self.assertEqual(host[0xb0]["row"]["name"], "band0")
        self.assertEqual(host[0xa0]["dma_base"], report["retail"]["rx"]["dma_bases"][0])
        self.assertEqual(report["reconciliation"]["native_to_host_or_retail"]["status"], "unbound")
        for band in report["native"]["bands"]:
            self.assertIsNone(band["descriptor"]["base_value"])
            self.assertIsNone(band["register_block"]["control"]["address"])

    def test_shadow_only_write_or_ambiguous_row_rejected(self):
        data = deepcopy(self.originals)
        data["s5"]["events"][2]["to_device"] = False
        with self.assertRaisesRegex(EvidenceError, "forwarding/operation"):
            check_receipts(data)
        data = deepcopy(self.originals)
        data["s5"]["host_rows"][1]["dma"] = data["s5"]["host_rows"][0]["dma"]
        with self.assertRaisesRegex(EvidenceError, "unique same-owner DMA row"):
            check_receipts(data)

    def test_replay_requires_offsets_and_validity(self):
        data = deepcopy(self.originals)
        reads = data["s7"]["trials"]["observed-r7-host-writes"]["register_reads"]
        reads[0], reads[1] = reads[1], reads[0]  # identical words, wrong address provenance
        with self.assertRaisesRegex(EvidenceError, "sampled addresses/order"):
            check_receipts(data)
        data = deepcopy(self.originals)
        data["s7"]["trials"]["observed-retail-slices"]["native_valid"] = 1
        with self.assertRaisesRegex(EvidenceError, "observed-retail-slices validity"):
            check_receipts(data)

    def test_stop_monitor_is_not_a_publication(self):
        data = deepcopy(self.originals)
        data["s9"]["callbacks"]["9"]["engine_register_intersections"]["rx_ring_publication"] = [0x1fb50908]
        with self.assertRaisesRegex(EvidenceError, "intersections"):
            check_receipts(data)

    def test_byte_pin_not_only_parsed_equality(self):
        blob = (self.root / FILES["s5"]).read_bytes()
        with self.assertRaisesRegex(EvidenceError, "SHA-256 mismatch"):
            verify_bytes("s5", blob + b"\n")


if __name__ == "__main__":
    unittest.main()
