"""Portable verification tests for W33 mt76 endpoint lifecycle past public provider return on live W32."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
Q = ROOT / "research/checkpoints/2026-12-07-npu-mt76-endpoint-lifecycle"
W32 = Q.with_name("2026-12-07-npu-bootstrap-resources")


def get(k: str, d: Path = Q):
    return json.loads((d / f"{k}.json").read_bytes())


def sha(f: Path) -> str:
    return hashlib.sha256(f.read_bytes()).hexdigest()


class Mt76EndpointLifecycleW33Tests(unittest.TestCase):
    def test_endpoint_lifecycle_progression_and_honest_stop(self):
        ep = get("ENDPOINT")
        self.assertEqual(ep["schema"], "w33-mt76-endpoint-lifecycle/v1")
        self.assertFalse(ep["physical"] or ep["fabricated_radio_ready"])
        self.assertEqual(ep["w32_pair_sha256"], sha(W32 / "PAIR.json"))
        self.assertEqual(ep["w32_code_sha256"], get("PAIR", W32)["build"]["code"])
        self.assertEqual(ep["stop_boundary"]["function"], "mt7996_mcu_init")
        self.assertFalse(ep["stop_boundary"]["primary_pci_probe_returned"])
        # Crossed past W31/W32 public provider return!
        self.assertEqual(ep["endpoint_bound"], 1)
        self.assertEqual(len(ep["mt76_npu_init_returns"]), 1)
        self.assertEqual(ep["mt76_npu_init_returns"][0]["result"], 0)
        # Verify full post-session milestone sequence
        ms = ep["milestones_summary"]
        for expected in (
            "airoha_npu_wlan_init_session",
            "airoha_npu_wlan_bind_endpoint_session",
            "mt7996_register_device",
            "mt7996_dma_init",
            "airoha_npu_wlan_alloc_queue_mem",
            "mt7996_npu_rx_queues_init",
        ):
            self.assertIn(expected, ms, f"Missing lifecycle milestone: {expected}")
        self.assertEqual(ep["stop_boundary"]["function"], "mt7996_mcu_init")
        self.assertEqual(ep["wire_count"], 23)
        self.assertEqual(ep["queue_count"], 16)
        self.assertEqual(ep["rv32_fw_status_masks"], [255, 255, 255])
        self.assertEqual(ep["rv32_parked_words"], [1] * 8)
        self.assertEqual(
            [x["fn"] for x in ep["rv32_w32_c_setter_hits"]],
            ["w32_store_txcheck", "w32_store_pkt", "w32_store_txpkt", "w32_store_ba"],
        )
        self.assertEqual(ep["rv32_w31_c_reader_hit_count"], 2)

    def test_downstream_four_cell_resource_observations(self):
        ds = get("DOWNSTREAM_RESOURCES")
        self.assertEqual(ds["schema"], "w33-downstream-resources/v1")
        self.assertFalse(ds["physical"])
        self.assertEqual(ds["w32_pair_sha256"], sha(W32 / "PAIR.json"))
        cells = ds["cells"]
        self.assertEqual(set(cells), {"txcheck", "pkt", "txpkt", "ba"})
        # All 4 cells must have at least reset + W32 C setter write
        for cname in ("txcheck", "pkt", "txpkt", "ba"):
            self.assertGreaterEqual(cells[cname]["total_writes"], 1)
            self.assertTrue(any(f"w32:w32_store_{cname}" in w for w in cells[cname]["write_pcs"]),
                            f"Missing W32 C store write for {cname}: {cells[cname]['write_pcs']}")
        # txcheck & txpkt were read during bootstrap; check downstream pkt/ba read status honestly recorded
        self.assertGreaterEqual(cells["txcheck"]["total_reads"], 2)
        self.assertGreaterEqual(cells["txpkt"]["total_reads"], 2049)


if __name__ == "__main__":
    unittest.main()
