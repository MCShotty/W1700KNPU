"""Run against the real catalogue in QDMA_REPO (or the current directory)."""
from itertools import product
import json
import os
from pathlib import Path
import re
import unittest

from qdma_owner_check import (CheckError, HostReadback, PATCH_PIN, host_poll_branch,
                              read_artifacts, sha, verify_artifacts)
from qdma_patch import check_postimage, parse_diff


class RepoAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blobs = read_artifacts(Path(os.environ.get("QDMA_REPO", ".")))
        cls.patch = cls.blobs["s3"].decode("utf-8")
        cls.report = verify_artifacts(cls.blobs)

    def test_real_publication_registers_and_line_provenance(self):
        self.assertEqual(self.report["artifacts"]["s3"]["sha256"], PATCH_PIN)
        self.assertEqual(self.report["publication_registers"], [
            "REG_RX_RING_BASE", "REG_TX_RING_BASE", "REG_TX_IRQ_BASE",
            "REG_FWD_BUF_BASE", "REG_FWD_DSCP_BASE",
        ])
        routes = {row["transition"]: row for row in self.report["transitions"]}
        for route, check, line in [
            ("probe-publish-host-rx", "rx-base", 196),
            ("probe-publish-host-tx", "tx-base", 274),
            ("probe-publish-tx-completion-ring", "tx-irq-base", 293),
            ("probe-publish-forwarding-storage", "fwd-payload", 316),
            ("probe-publish-forwarding-descriptors", "fwd-desc", 324),
            ("cpu-and-irq-join", "park-join", 429),
            ("timeout-quarantine", "last-user-poll", 542),
            ("retain-exposed", "release-owner", 71),
        ]:
            with self.subTest(route=route):
                row = routes[route]
                span = re.fullmatch(r"s3:L(\d+)-L(\d+)", row["visible_patch"][check])
                self.assertIsNotNone(span)
                lo, hi = map(int, span.groups())
                self.assertLessEqual(lo, line)
                self.assertLessEqual(line, hi)
                self.assertTrue(row["report_or_receipt"])
        self.assertIn("s2:L9-L14", routes["probe-publish-host-rx"]["report_or_receipt"])

    def test_real_receipts_cannot_end_ingress_or_reclaim(self):
        nov = self.report["november_receipt"]
        self.assertEqual(nov["native_cases"], 11)
        self.assertEqual(len(nov["negative_controls"]), 7)
        self.assertEqual(len(nov["source_contracts"]), 12)
        self.assertIs(nov["board_run"], False)
        self.assertIs(nov["full_module_built"], False)
        self.assertIs(nov["fit_built"], False)
        npu = self.report["npu_receipt_boundary"]
        self.assertEqual(npu["stop"], "idempotent-stop-already-closed")
        self.assertEqual(npu["snapshot_parked_mask"], 255)
        self.assertEqual(npu["snapshot_drain_mask"], 0)
        self.assertEqual(set(npu["platform_edges"].values()), {"unproven"})
        self.assertEqual(self.report["npu_ingress_end"], "unproven")
        self.assertEqual(self.report["pending_tx_owner"], "retain")
        for flag in ("physical_retirement_proven", "reclaimable_proven", "clear_pending_backing"):
            self.assertIs(self.report[flag], False)

    def changed_line(self, number, old, new):
        lines = self.patch.splitlines()
        self.assertIn(old, lines[number - 1])
        lines[number - 1] = lines[number - 1].replace(old, new, 1)
        return "\n".join(lines) + "\n"

    def test_semantic_mutants_of_real_hunks(self):
        # Same counts/line markers; check the source assertions, not just the hash.
        for line, old, new, failed_check in [
            (93, "device_iommu_mapped(dev) || get_dma_ops(dev)", "false", "owner-guard"),
            (311, "airoha_qdma_alloc_table(qdma, size, &dma_addr)",
             "dmam_alloc_coherent(eth->dev, size, &dma_addr, GFP_KERNEL)", "fwd-payload"),
            (324, "airoha_qdma_publish_base", "airoha_qdma_wr", "fwd-desc"),
            (62, "eth->qdma[i].dma_exposed", "!eth->qdma[i].dma_exposed", "release-owner"),
            (367, "qdma->dma_exposed", "!qdma->dma_exposed", "cleanup-rx"),
            (377, "qdma->dma_exposed", "!qdma->dma_exposed", "cleanup-tx"),
            (514, "status & GLOBAL_CFG_TX_WB_DONE_MASK", "true", "host-idle"),
            (542, "return;", "/* fall through */", "last-user-poll"),
            (429, "synchronize_irq(bank->irq)", "synchronize_rcu()", "park-join"),
            (492, "e->tx_dev = NULL", "e->tx_dev = netdev", "metadata-only"),
            (642, "synchronize_rcu()", "barrier()", "migration-join"),
            (688, " || airoha_qdma_admit(qdma)", "", "xmit-admit"),
        ]:
            with self.subTest(line=line, check=failed_check):
                mutant = self.changed_line(line, old, new)
                parse_diff(mutant)
                with self.assertRaisesRegex(CheckError, f"s3 {failed_check}:"):
                    check_postimage(mutant)

    def test_publish_before_mark_is_not_equivalent(self):
        lines = self.patch.splitlines()
        gate, mark, write = lines[165:168]
        self.assertIn("owns_qdma", gate)
        self.assertIn("dma_exposed = true", mark)
        self.assertIn("airoha_qdma_wr", write)
        lines[165:168] = [write, gate, mark]
        with self.assertRaisesRegex(CheckError, "mark-before-write"):
            check_postimage("\n".join(lines) + "\n")

    def test_deleted_write_not_counted_as_postimage(self):
        mutant = self.changed_line(323, "REG_FWD_DSCP_BASE", "REG_RX_RING_BASE(0)")
        self.assertEqual(check_postimage(mutant), check_postimage(self.patch))

    def test_wrong_hunk_count(self):
        mutant = self.changed_line(456, "-2096,31", "-2096,32")
        with self.assertRaisesRegex(CheckError, "hunk"):
            parse_diff(mutant)

    def test_receipt_cannot_repin_changed_patch(self):
        blobs = dict(self.blobs)
        blobs["s3"] += b"\n"
        nov = json.loads(blobs["s4"])
        nov["patch_sha256"] = sha(blobs["s3"])
        blobs["s4"] = json.dumps(nov).encode()
        with self.assertRaisesRegex(CheckError, "s3: SHA-256"):
            verify_artifacts(blobs)

    def test_lost_probe_before_open_citation(self):
        blobs = dict(self.blobs)
        self.assertIn(b"during probe.", blobs["s2"])
        blobs["s2"] = blobs["s2"].replace(b"during probe.", b"on first open.", 1)
        with self.assertRaisesRegex(CheckError, "s2:L9-L11"):
            verify_artifacts(blobs)

    def test_receipt_mutations_fail_closed(self):
        for sid, keys, value in [
            ("s4", ("physical_retirement_proven",), True),
            ("s4", ("board_run",), 0),  # not a JSON boolean
            ("s4", ("native", "controls"), []),
            ("s4", ("patch_sha256",), "0" * 64),
            ("s5", ("ownership_graph", "edge_platform_retirement", "qdma_retire"), "proven"),
            ("s5", ("ownership_graph", "pending_tx_owner"), "clear"),
            ("s5", ("mailbox", "authorizes_reclaim_or_restart"), True),
            ("s6", ("full_owner",), "0" * 64),
            ("s6", ("wire",), "0" * 64),
        ]:
            with self.subTest(source=sid, field=keys):
                blobs = dict(self.blobs)
                doc = json.loads(blobs[sid])
                parent = doc
                for key in keys[:-1]:
                    parent = parent[key]
                parent[keys[-1]] = value
                blobs[sid] = json.dumps(doc).encode()
                with self.assertRaisesRegex(CheckError, f"{sid}:/"):
                    verify_artifacts(blobs)

    def test_duplicate_receipt_keys_rejected(self):
        blobs = dict(self.blobs)
        raw = blobs["s4"].lstrip()
        self.assertTrue(raw.startswith(b"{"))
        blobs["s4"] = b'{"schema":"duplicate",' + raw[1:]
        with self.assertRaisesRegex(CheckError, "s4: duplicate JSON key 'schema'"):
            verify_artifacts(blobs)


class OrdinaryHostPollTests(unittest.TestCase):
    def test_symbolic_enable_busy_writeback_matrix(self):
        for bits in product((False, True), repeat=5):
            with self.subTest(bits=bits):
                sample = HostReadback(*bits)
                passing = bits == (False, False, False, False, True)
                scoped = "scoped-host-tx-cleanup-only"
                self.assertEqual(host_poll_branch(sample, bound_reached=False),
                                 scoped if passing else "poll-not-satisfied")
                self.assertEqual(host_poll_branch(sample, bound_reached=True),
                                 scoped if passing else "park-and-retain-this-qdma")

    def test_missing_sample_is_not_zero_or_a_timeout_receipt(self):
        for at_bound in (False, True):
            self.assertEqual(host_poll_branch(None, bound_reached=at_bound), "no-readback-evidence")
        with self.assertRaises(CheckError):
            HostReadback(0, False, False, False, True)


if __name__ == "__main__":
    unittest.main()
