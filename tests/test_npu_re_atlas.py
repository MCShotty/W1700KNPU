"""Portable verification tests for the full offline RV32 RE atlas (2026-12-07)."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ATLAS = ROOT / "research/checkpoints/2026-12-07-npu-full-re-atlas"
W31 = ROOT / "research/checkpoints/2026-12-05-npu-resource-wait"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class FullNpuReAtlasTests(unittest.TestCase):
    def test_functions_atlas_covers_all_424_stock_functions_and_gaps(self):
        doc = load(ATLAS / "FUNCTIONS.json")
        self.assertEqual(doc["schema"], "w1700k-rv32-functions-atlas/v1")
        self.assertFalse(doc["physical"])
        self.assertEqual(doc["stock_code"]["bytes"], 122336)
        self.assertEqual(
            doc["stock_code"]["sha256"],
            "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643",
        )
        self.assertEqual(doc["stock_code"]["gp_value"], "0x3e9013a8")
        self.assertEqual(doc["stock_data"]["bytes"], 3084)
        self.assertEqual(
            doc["stock_data"]["sha256"],
            "61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1",
        )
        s = doc["summary"]
        self.assertEqual(s["total_functions"], 424)
        self.assertEqual(len(doc["functions"]), 424)
        self.assertEqual(s["unlisted_code_gap_count"], 53)
        self.assertEqual(s["unlisted_code_gap_bytes"], 8644)
        self.assertEqual(s["tx7_hooked_functions"], 54)
        self.assertEqual(s["w31_touched_functions"], 70)
        self.assertEqual(s["w31_touched_functions"] + s["untouched_native_functions_in_w31"], 424)
        # Verify strictly increasing function entries and non-overlapping spans
        entries = [f["entry"] for f in doc["functions"]]
        self.assertEqual(entries, sorted(entries))
        self.assertEqual(len(set(entries)), 424)
        self.assertEqual(entries[0], 0x84000000)

    def test_resource_users_reconcile_w31_inventory_and_unlisted_pkt_readers(self):
        doc = load(ATLAS / "RESOURCE_USERS.json")
        w31_inv = load(W31 / "INVENTORY.json")
        self.assertEqual(doc["schema"], "w1700k-rv32-resource-users/v1")
        self.assertFalse(doc["physical"])
        xc = doc["w31_inventory_cross_check"]
        for cell in ("txcheck", "txpkt", "ba"):
            self.assertTrue(xc[cell]["exact_entry_match"])
            self.assertEqual(xc[cell]["w31_inventory_count"], w31_inv["reference_counts"][cell])
        # pkt matches all 13 W31 Ghidra-named entries plus 1 enclosing gap span (2 unlisted readers)
        self.assertEqual(xc["pkt"]["w31_inventory_count"], 13)
        self.assertEqual(xc["pkt"]["atlas_count"], 14)
        self.assertEqual(xc["pkt"]["extra_in_atlas"], ["0x8400a718"])
        self.assertEqual(xc["pkt"]["missing_from_atlas"], [])
        discovered = doc["newly_discovered_unlisted_pkt_readers"]
        self.assertEqual(len(discovered), 2)
        self.assertEqual([d["load_pc"] for d in discovered], ["0x8400a7c4", "0x8400a8b6"])

    def test_mmio_atlas_and_irq_drain_boundary(self):
        mmio = load(ATLAS / "MMIO_ATLAS.json")
        irq = load(ATLAS / "IRQ_AND_DRAIN_ANALYSIS.json")
        self.assertEqual(mmio["schema"], "w1700k-rv32-mmio-atlas/v1")
        self.assertFalse(mmio["physical"])
        self.assertEqual(mmio["hart_architecture"]["hart_count"], 8)
        self.assertEqual(mmio["host_to_rv32_npu_base_mapping"]["rv32_gp_register"], "0x3e9013a8")
        total_regs = sum(b["distinct_register_count"] for b in mmio["blocks"].values())
        self.assertEqual(total_regs, 237)

        self.assertEqual(irq["schema"], "w1700k-rv32-irq-and-drain-analysis/v1")
        self.assertFalse(irq["physical"])
        rx_irq = irq["rx_producer_to_host_gic_irq"]
        self.assertEqual(rx_irq["rv32_direct_writes_to_reg_irq_status_or_rxdone"], 0)
        proof = rx_irq["rv32_rx_producer_hardware_doorbell_proof"]
        self.assertEqual(proof["producer_function"], "0x8400f8be")
        self.assertEqual(proof["ring0_cpu_idx_reg"], "0x1ec0d188")
        self.assertEqual(proof["ring1_cpu_idx_reg"], "0x1ec0d198")
        self.assertGreaterEqual(len(rx_irq["unestablished_physical_silicon_gates"]), 3)
        drain = irq["five_engine_dma_and_txfree_drain"]
        self.assertEqual(len(drain["engines_mapped_in_rv32_firmware"]), 5)
        self.assertGreaterEqual(len(drain["unestablished_physical_silicon_gates"]), 3)

    def test_report_exists_and_mentions_key_findings(self):
        txt = (ATLAS / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("424", txt)
        self.assertIn("0x3e9013a8", txt)
        self.assertIn("physical: false", txt)


if __name__ == "__main__":
    unittest.main()
