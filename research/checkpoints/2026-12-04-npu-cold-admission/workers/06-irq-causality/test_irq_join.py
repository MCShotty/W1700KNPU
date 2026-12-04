"""Run with `python3 test_irq_join.py -v` (stdlib only, no device or guest).

The unit records below are hand-specified test-only data. Archived receipt
checks use the original JSON files, discovered from the working directory or
this file's ancestors. Set IRQ_RECEIPTS_ROOT to require a particular checkout.
If no checkout is found, only the archived-receipt test class is skipped.
"""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from irq_join import check_join, disabled_mask, main as join_cli, w1c_after
from irq_receipts import audit_receipts, main as receipts_cli


# No sample is built via the validator, its constants, or a receipt adapter.
def chain_fixture(lane="RX0"):
    if lane == "RX0":
        bit, other_bit, mask_offset = 0x10000, 0x20000, 0x30D034
    elif lane == "RX1":
        bit, other_bit, mask_offset = 0x20000, 0x10000, 0x30D038
    else:
        raise AssertionError("fixture lane")
    before = other_bit | 4
    pending = before | bit
    identity = dict(capture="fixture:c1", device="fixture:d0", owner="fixture:o1",
                    reset_epoch=17, generation=6, source=lane,
                    descriptor_id="fixture:ring3/slot9", descriptor_sha256="ab" * 32,
                    origin="test-only")
    return {
        "schema": "irq-chain-v1",
        "writer": dict(identity, seq=10, committed=True, width_bytes=4,
                       address_space="fixture word register byte addresses", address=0x1008, value=9),
        "latch": dict(identity, seq=20, width_bytes=4, offset=0x30D030, before=before, after=pending,
                      mask={"offset": mask_offset, "value": bit | 8, "width_bytes": 4}, cpu_enabled=True),
        "edge": dict(identity, writer_seq=10, latch_seq=20, witness="fixture:commit-to-latch",
                     trigger="producer-commit"),
        "handler": dict(identity, seq=30, latch_seq=20, dispatch="device-line",
                        width_bytes=4, offset=0x30D030, status=pending),
        "ack": dict(identity, seq=40, handler_seq=30, actor="handler", operation="w1c",
                    width_bytes=4, offset=0x30D030, before=pending, value=bit, after=before),
    }


def latch_fixture():
    identity = dict(capture="fixture:legacy", owner="fixture:o2", generation=5,
                    source="RX0", origin="test-only")
    return {
        "writer": dict(identity, seq=2, committed=True, address_space="fixture bytes", address=0x80, value=3),
        "latch": dict(identity, seq=4, offset=0x30D030, before=0, after=0x10000),
        "edge": dict(identity, writer_seq=2, latch_seq=4, witness="fixture:latch-edge"),
    }


def field_owner(sample, path):
    keys = path.split(".")
    for key in keys[:-1]:
        sample = sample[key]
    return sample, keys[-1]


class CausalJoinTests(unittest.TestCase):
    def report(self, sample, expected, through=None):
        report = check_join(sample)
        self.assertEqual(report["result"], expected, report)
        self.assertEqual(report["joined_through"], through)
        self.assertEqual(report["match_scope"], "test-only" if through else None)
        self.assertEqual(report["physical_delivery"], "not-established")
        return report

    def test_explicit_test_chain_matches_through_handler_ack(self):
        for lane in ("RX0", "RX1"):
            with self.subTest(lane=lane):
                sample = chain_fixture(lane)
                original = deepcopy(sample)
                report = self.report(sample, "matched", "handler-ack")
                self.assertEqual(report["missing"], [])
                self.assertEqual(report["conflicts"], [])
                self.assertEqual(report["blockers"], [])
                self.assertIs(report["device_unmasked"], True)
                self.assertIs(report["cpu_enabled"], True)
                self.assertEqual(sample, original)

    def test_legacy_profile_matches_only_latch_even_when_masked(self):
        sample = latch_fixture()
        report = self.report(sample, "matched", "latch")
        self.assertIsNone(report["device_unmasked"])
        self.assertIsNone(report["cpu_enabled"])
        sample["latch"].update(mask={"offset": 0x30D034, "value": 0}, cpu_enabled=False)
        report = self.report(sample, "matched", "latch")
        self.assertIs(report["device_unmasked"], False)
        self.assertIs(report["cpu_enabled"], False)

    def test_legacy_profile_cannot_accept_handler_or_ack_claims(self):
        for name in ("handler", "ack"):
            with self.subTest(part=name):
                sample = latch_fixture()
                sample[name] = chain_fixture()[name]
                with self.assertRaisesRegex(ValueError, f"unknown field.*{name}"):
                    check_join(sample)
        sample = chain_fixture()
        sample["schema"] = "unregistered-chain"
        with self.assertRaisesRegex(ValueError, "unsupported IRQ sample schema"):
            check_join(sample)

    def test_cross_capture_reset_owner_stale_generation_and_descriptor_mixes(self):
        for stage, key, value in (
            ("latch", "capture", "fixture:sibling"),
            ("writer", "device", "fixture:d1"),
            ("latch", "owner", "fixture:reset-o2"),
            ("ack", "reset_epoch", 16),  # same owner string, same generation after reset
            ("handler", "generation", 5),  # stale in the same epoch
            ("edge", "descriptor_id", "fixture:ring3/slot8"),  # same digest, wrong slot
            ("latch", "descriptor_sha256", "cd" * 32),  # same slot, different content
            ("edge", "source", "RX1"),
        ):
            with self.subTest(stage=stage, key=key):
                sample = chain_fixture()
                sample[stage][key] = value
                report = self.report(sample, "mismatch")
                self.assertTrue(any(c.startswith(f"{key} differs:") for c in report["conflicts"]))

    def test_capture_order_is_strict_even_with_consistent_references(self):
        for earlier, later, seq, holder in (
            ("writer", "latch", 20, "edge"),
            ("handler", "ack", 41, "ack"),
        ):
            with self.subTest(earlier=earlier):
                sample = chain_fixture()
                sample[earlier]["seq"] = seq
                sample[holder][earlier + "_seq"] = seq
                report = self.report(sample, "mismatch")
                self.assertIn(f"{earlier} does not strictly precede {later} in capture order", report["conflicts"])
        sample = chain_fixture()
        sample["latch"]["seq"] = 31
        sample["edge"]["latch_seq"] = sample["handler"]["latch_seq"] = 31
        self.assertIn("latch does not strictly precede handler in capture order",
                      self.report(sample, "mismatch")["conflicts"])

    def test_order_does_not_substitute_for_explicit_link_references(self):
        for holder, target, seq in (("edge", "writer", 9), ("edge", "latch", 21),
                                    ("handler", "latch", 21), ("ack", "handler", 31)):
            with self.subTest(holder=holder, target=target):
                sample = chain_fixture()
                sample[holder][target + "_seq"] = seq
                self.assertIn(f"{holder}.{target}_seq does not reference {target}.seq",
                              self.report(sample, "mismatch")["conflicts"])

    def test_wrong_bit_wrong_offset_and_nonselective_ack(self):
        for path, value, detail in (
            ("latch.after", 0x60004, "latch must assert exactly the source bit"),
            ("latch.mask.offset", 0x30D038, "latch.mask.offset"),
            ("handler.offset", 0x30D034, "handler.offset"),
            ("handler.status", 0x10004, "handler.status does not equal latch.after"),
            ("ack.value", 0x20000, "ack.value"),
            ("ack.value", 0x30000, "ack.value"),
            ("ack.after", 0, "ack.after must clear only the source bit"),
        ):
            with self.subTest(path=path, value=value):
                sample = chain_fixture()
                record, name = field_owner(sample, path)
                record[name] = value
                self.assertTrue(any(detail in c for c in self.report(sample, "mismatch")["conflicts"]))

    def test_wrong_access_width_is_not_silently_accepted(self):
        for access in ("writer", "latch", "latch.mask", "handler", "ack"):
            with self.subTest(access=access):
                sample = chain_fixture()
                path = access + ".width_bytes"
                record, name = field_owner(sample, path)
                record[name] = 2
                self.assertIn(path + " must be 4", self.report(sample, "mismatch")["conflicts"])
        legacy = latch_fixture()
        legacy["writer"]["width_bytes"] = 1
        self.assertIn("writer.width_bytes must be 4", self.report(legacy, "mismatch")["conflicts"])

    def test_scheduled_static_modeled_or_service_only_provenance_is_not_a_chain(self):
        for scope in ("scheduled", "static", "modeled", "service-only", "device-trace"):
            with self.subTest(scope=scope):
                sample = chain_fixture()
                for stage in ("writer", "latch", "edge", "handler", "ack"):
                    sample[stage]["origin"] = scope
                self.assertIn(f"non-qualifying origin(s): {scope}", self.report(sample, "not-joined")["blockers"])
        for scope in ("scheduled", "service-only"):
            with self.subTest(legacy_scope=scope):
                legacy = latch_fixture()
                legacy["edge"]["origin"] = scope
                self.assertIn(f"non-qualifying origin(s): {scope}", self.report(legacy, "not-joined")["blockers"])

    def test_legacy_device_trace_label_is_not_authenticated_delivery(self):
        # Hand-built fixture: the claimed provenance is not inferred or verified.
        sample = latch_fixture()
        for record in sample.values():
            record["origin"] = "device-trace"
        report = check_join(sample)
        self.assertEqual((report["result"], report["match_scope"], report["joined_through"]),
                         ("matched", "device-trace", "latch"))
        self.assertEqual(report["physical_delivery"], "not-established")

    def test_correct_bits_and_identity_cannot_turn_a_service_or_stop_into_a_chain(self):
        for path, value in (("edge.trigger", "service-only"), ("handler.dispatch", "scheduled"),
                            ("ack.actor", "stop-path"), ("ack.operation", "store")):
            with self.subTest(path=path):
                sample = chain_fixture()
                record, name = field_owner(sample, path)
                record[name] = value
                self.assertTrue(any(path in b for b in self.report(sample, "not-joined")["blockers"]))

    def test_no_chain_from_pending_masked_or_uncommitted_state(self):
        for path, value in (("writer.committed", False), ("latch.before", 0x30004),
                            ("latch.mask.value", 0x20000), ("latch.cpu_enabled", False)):
            with self.subTest(path=path):
                sample = chain_fixture()
                record, name = field_owner(sample, path)
                record[name] = value
                self.report(sample, "not-joined")

    def test_partial_samples_have_no_join_and_report_missing_observations(self):
        for path in ("writer", "latch", "edge", "handler", "ack", "edge.witness", "ack.after",
                     "writer.descriptor_id", "latch.mask.value", "latch.mask.width_bytes", "latch.cpu_enabled"):
            with self.subTest(path=path):
                sample = chain_fixture()
                record, name = field_owner(sample, path)
                record[name] = None
                report = self.report(sample, "incomplete")
                self.assertIn(path, report["missing"])
                if path == "latch.mask.value":
                    self.assertIsNone(report["device_unmasked"])
        legacy = latch_fixture()
        del legacy["edge"]
        self.assertEqual(self.report(legacy, "incomplete")["missing"], ["edge"])

    def test_retention_comparison_cannot_substitute_for_the_edge(self):
        snapshot = dict(capture="fixture:legacy", owner="fixture:o2", generation=5, source="RX0",
                        token=123, descriptor_sha256="ab" * 32, payload_sha256="cd" * 32,
                        journal_sha256="ef" * 32, producer=3, consumer=2)
        sample = latch_fixture()
        del sample["edge"]
        sample["retention"] = {"before": snapshot.copy(), "after": snapshot.copy()}
        self.assertEqual(self.report(sample, "incomplete")["retention"]["result"], "preserved")
        sample["retention"]["after"]["journal_sha256"] = None
        retention = self.report(sample, "incomplete")["retention"]
        self.assertEqual(retention["result"], "incomplete")
        self.assertIn("retention.after.journal_sha256", retention["missing"])
        sample["retention"]["after"]["generation"] = 4
        retention = self.report(sample, "incomplete")["retention"]
        self.assertEqual(retention["result"], "changed")
        self.assertEqual(retention["changed"], ["generation"])

    def test_mask_update_and_w1c_preserve_other_bits(self):
        self.assertEqual(disabled_mask(0x30108, "RX0"), 0x20108)
        self.assertEqual(w1c_after(0x30108, "RX1"), 0x10108)

    def test_join_cli_distinguishes_match_incomplete_and_mismatch(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "test-only.json"
            for code, result in ((0, "matched"), (3, "incomplete"), (1, "mismatch")):
                with self.subTest(result=result):
                    sample = chain_fixture()
                    if code == 3:
                        del sample["ack"]
                    if code == 1:
                        sample["ack"]["width_bytes"] = 2
                    raw = json.dumps(sample).encode("utf-8")
                    path.write_bytes(raw)
                    stdout, stderr = StringIO(), StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        status = join_cli([str(path)])
                    self.assertEqual(status, code, stderr.getvalue())
                    report = json.loads(stdout.getvalue())
                    self.assertEqual(report["result"], result)
                    self.assertEqual(report["physical_delivery"], "not-established")
                    self.assertEqual(report["input_sha256"], sha256(raw).hexdigest())

    def test_unsupplied_receipts_are_explicit(self):
        report = audit_receipts()
        self.assertEqual(report["unsupplied_receipts"], ["s4", "s5", "s6"])
        self.assertEqual(report["receipt_checks"], {})
        self.assertIs(report["device_edge_established"], False)


ARCHIVES = {
    "route": ("s4", "research/checkpoints/2026-12-04-tx7-joint-irq/IRQ_ROUTE.json"),
    "joint": ("s5", "research/checkpoints/2026-12-04-tx7-joint-irq/JOINT.json"),
    "primary": ("s6", "research/checkpoints/2026-12-04-primary-rx-workers/PRIMARY_ORDER.json"),
}


class ArchivedReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        checkout = os.environ.get("IRQ_RECEIPTS_ROOT")
        if checkout:
            root = Path(checkout)
        else:
            cwd = Path.cwd()
            candidates = (cwd, *cwd.parents, *Path(__file__).resolve().parents)
            root = next((r for r in candidates if all((r / p).is_file() for _, p in ARCHIVES.values())), None)
            if root is None:
                raise unittest.SkipTest("s4/s5/s6 not found; set IRQ_RECEIPTS_ROOT to run archive checks")
        cls.paths = {name: root / p for name, (_, p) in ARCHIVES.items()}
        cls.docs = {name: json.loads(path.read_bytes()) for name, path in cls.paths.items()}

    def assert_unjoined_candidate(self, candidate, result="incomplete"):
        self.assertEqual(candidate["result"], result)
        self.assertIsNone(candidate["match_scope"])
        self.assertIsNone(candidate["joined_through"])
        self.assertEqual(candidate["physical_delivery"], "not-established")

    def test_original_receipts_validate_but_have_distinct_scopes(self):
        before = deepcopy(self.docs)
        report = audit_receipts(**self.docs)
        self.assertEqual(self.docs, before)
        self.assertEqual(report["unsupplied_receipts"], [])
        self.assertIs(report["device_edge_established"], False)
        self.assertEqual(report["physical_delivery"], "not-established")
        checks = report["receipt_checks"]
        self.assertEqual(set(checks), {"s4", "s5", "s6"})

        route = checks["s4"]
        self.assertEqual(route["scope"], "scheduled-native-route")
        self.assertEqual(route["delivery"], "not-established")
        self.assertIn("unavailable", route["latch_observation"])
        self.assertEqual([(r["spi"], r["gic_intid"], r["alternate_virq"]) for r in route["evidence"]["rx"]],
                         [(118, 150, 701), (119, 151, 449)])

        joint = checks["s5"]
        self.assertEqual(joint["scope"], "scheduled-guest-and-modeled-registers")
        held0, held1, irq = (joint["modes"][name] for name in ("held0", "held1", "irq"))
        self.assertEqual((held0["handler_dispatch"], held0["ack_actor"]), ("scheduled", "stop-path"))
        self.assertEqual((held1["handler_dispatch"], held1["ack_actor"]), ("scheduled", "scheduled-handler"))
        self.assertIs(irq["handler_executed"], False)
        self.assertEqual(irq["evidence"]["hold"]["late_status"], 0x10000)
        for path in (held0, held1, irq, joint["first_doorbell"]):
            for candidate in path["candidates"].values():
                self.assert_unjoined_candidate(candidate)
        self.assert_unjoined_candidate(joint["cross_child_check"], "mismatch")
        self.assertTrue(any(c.startswith("capture differs:") for c in joint["cross_child_check"]["conflicts"]))

        primary = checks["s6"]
        self.assertEqual(primary["scope"], "static-inspection")
        self.assertGreater(primary["producer_sites_checked"], 0)
        self.assert_unjoined_candidate(primary["candidate"])

    def test_original_receipt_cli_binds_s4_s5_s6_to_input_bytes(self):
        args, expected = [], {}
        for name, path in self.paths.items():
            args.extend([f"--{name}", str(path)])
            expected[ARCHIVES[name][0]] = sha256(path.read_bytes()).hexdigest()
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = receipts_cli(args)
        self.assertEqual(code, 0, stderr.getvalue())
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["input_sha256"], expected)
        self.assertIs(report["device_edge_established"], False)
        self.assertEqual(report["physical_delivery"], "not-established")

    def test_receipt_audit_detects_contradictions_in_copies(self):
        route = deepcopy(self.docs["route"])
        route["rx"][0]["regmap_bit"] = 17
        with self.assertRaisesRegex(ValueError, "s4.rx.RX0"):
            audit_receipts(route=route)
        joint = deepcopy(self.docs["joint"])
        window = joint["modes"]["held1"]["joint"]["window"]
        window[2], window[3] = window[3], window[2]  # move ack before the mask read
        with self.assertRaisesRegex(ValueError, "s5.modes.held1.joint.window"):
            audit_receipts(joint=joint)
        primary = deepcopy(self.docs["primary"])
        primary["evidence"]["views"][0]["producer_routes"][0]["store"]["width_bytes"] = 2
        with self.assertRaisesRegex(ValueError, r"s6.*store\.width_bytes"):
            audit_receipts(primary=primary)


if __name__ == "__main__":
    unittest.main()
