import copy
from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

import wire_identity as wi


# Synthetic opaque prefixes and payloads. These are not encoded messages to send.
FIXTURE = (
    (18, "e1122334", "e1"),
    (32, "1032559a", "1032559a"),
    (8, "1032559a", "1032559a"),  # Same payload read, different full request.
    (23, "0a203070", "0a203070"),
    (7, "aaff01d3", "aaff01d3"),
    (12, "80506070", "80"),
)


def encode(obj):
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def fixture():
    manifest = {"schema": "w29-wire-accepted-v1", "accepted": [], "images": []}
    receipts = {"schema": "w29-wire-receipts-v1", "delivery": "offline-replay", "images": []}
    for role in ("parent", "child", "shipping"):
        pin = {"role": role, "image_sha256": hashlib.sha256(role.encode("ascii")).hexdigest()}
        manifest["images"].append(pin)
        receipts["images"].append({**pin, "receipts": []})
    for seq, (op, tail, observed) in enumerate(FIXTURE, 1):
        data = bytes([seq]) * 8 + bytes.fromhex(tail)
        digest = hashlib.sha256(data).hexdigest()
        slot = {"seq": seq, "operation_id": op, "length": 12}
        manifest["accepted"].append({**slot, "host_staging_sha256": digest})
        for batch in receipts["images"]:
            batch["receipts"].append({
                **slot, "request_sha256": digest, "image_sha256": batch["image_sha256"],
                "checked": True,
                "guest_snapshot": {"length": 12, "sha256": digest, "bytes_hex": data.hex()},
                "cpu_read": {"snapshot_sha256": digest, "offset": 8,
                             "width": len(observed) // 2, "value_hex": observed},
            })
    return manifest, receipts


class WireIdentityTests(unittest.TestCase):
    def setUp(self):
        self.manifest, self.receipts = fixture()

    def reject_edits(self, side, cases):
        for path, new_value, error in cases:
            with self.subTest(side=side, path=path, error=error):
                docs = copy.deepcopy({"manifest": self.manifest, "receipts": self.receipts})
                dest = docs[side]
                for step in path[:-1]:
                    dest = dest[step]
                dest[path[-1]] = new_value
                with self.assertRaisesRegex(wi.EvidenceError, error):
                    wi.verify(encode(docs["manifest"]), encode(docs["receipts"]))

    def test_full_join_and_report_allowlist(self):
        report = wi.verify(encode(self.manifest), encode(self.receipts))
        self.assertEqual(report["result"], "content-consistent")
        self.assertEqual(report["delivery"], "offline-replay")
        self.assertEqual(report["physical_binding"], "not-established")
        self.assertEqual(report["simultaneity"], "not-established")
        self.assertEqual(report["accepted"], self.manifest["accepted"])
        self.assertEqual(len(report["images"]), 3)
        for pin, image in zip(self.manifest["images"], report["images"]):
            self.assertEqual(set(image), {"role", "image_sha256", "matches"})
            self.assertEqual((image["role"], image["image_sha256"]),
                             (pin["role"], pin["image_sha256"]))
            expected = [
                {"seq": slot["seq"], "operation_id": op, "length": 12,
                 "guest_snapshot_sha256": slot["host_staging_sha256"],
                 "cpu_read": {"offset": 8, "width": len(observed) // 2, "matches_snapshot": True}}
                for slot, (op, _, observed) in zip(self.manifest["accepted"], FIXTURE)
            ]
            self.assertEqual(image["matches"], expected)
        self.assertNotIn(b'"bytes_hex"', encode(report))
        self.assertNotIn(b'"value_hex"', encode(report))

    def test_exactly_six_distinct_ordered_acceptances(self):
        rows = self.manifest["accepted"]
        self.reject_edits("manifest", [
            (("accepted",), rows[:-1], "exactly 6"),
            (("accepted",), rows + rows[:1], "exactly 6"),
            (("accepted",), [rows[0], rows[0], *rows[2:]], "seq"),
            (("accepted",), [rows[1], rows[0], *rows[2:]], "seq"),
            (("accepted", 0, "seq"), True, "expected integer 1"),
            (("accepted", 1, "operation_id"), 18, "operation_id"),
            (("accepted", 4, "length"), 11, "expected integer 12"),
            (("accepted", 2, "host_staging_sha256"), "A" * 64, "lowercase hex"),
            (("accepted", 3, "host_staging_sha256"), "0" * 63, "lowercase hex"),
            (("accepted", 1, "host_staging_sha256"), rows[0]["host_staging_sha256"], "duplicate"),
        ])

    def test_image_set_order_and_pins(self):
        pins = self.manifest["images"]
        batches = self.receipts["images"]
        self.reject_edits("manifest", [
            (("images",), [], "nonempty"),
            (("images", 1, "role"), "other", "unknown image role"),
            (("images", 1, "role"), "parent", "duplicate image"),
            (("images", 1, "image_sha256"), pins[0]["image_sha256"], "duplicate image"),
        ])
        self.reject_edits("receipts", [
            (("delivery",), "continuous", "offline replay required"),
            (("images",), batches[:-1], "exactly 3"),
            (("images",), [*batches, batches[0]], "exactly 3"),
            (("images",), [batches[0], batches[0], batches[2]], "ordered image pin"),
            (("images",), [batches[0], batches[2], batches[1]], "ordered image pin"),
            (("images", 2, "image_sha256"), pins[1]["image_sha256"], "does not match image pin"),
        ])

    def test_coverage_is_explicit_and_manifest_ordered(self):
        self.manifest["images"] = self.manifest["images"][:2][::-1]
        self.receipts["images"] = self.receipts["images"][:2][::-1]
        report = wi.verify(encode(self.manifest), encode(self.receipts))
        self.assertEqual([image["role"] for image in report["images"]], ["child", "parent"])

    def test_every_image_requires_six_ordered_checked_rows(self):
        base = ("images", 2, "receipts")
        rows = self.receipts["images"][2]["receipts"]
        parent_rows = self.receipts["images"][0]["receipts"]
        self.reject_edits("receipts", [
            (base, rows[:-1], "exactly 6"),
            (base, rows + rows[:1], "exactly 6"),
            (base, [rows[0], rows[0], *rows[2:]], "seq"),
            (base, [rows[1], rows[0], *rows[2:]], "seq"),
            (base + (0,), parent_rows[0], "wrong image"),
            (base + (5, "checked"), False, "checked receipt required"),
            (base + (5, "checked"), 1, "checked receipt required"),
            (base + (5, "length"), 13, "expected integer 12"),
        ])

    def test_request_snapshot_and_cpu_are_separate_checks(self):
        base = ("images", 1, "receipts", 1)
        rows = self.receipts["images"][1]["receipts"]
        original_hex = rows[1]["guest_snapshot"]["bytes_hex"]
        different_digest = rows[2]["request_sha256"]
        # Even an equal four-byte read from the next slot must identify its snapshot.
        self.reject_edits("receipts", [
            (base + ("request_sha256",), different_digest, "accepted staging digest"),
            (base + ("guest_snapshot", "length"), 11, "expected integer 12"),
            (base + ("guest_snapshot", "bytes_hex"), original_hex[:-2], "12 bytes of lowercase hex"),
            (base + ("guest_snapshot", "bytes_hex"), "00" + original_hex[2:], "recorded digest"),
            (base + ("guest_snapshot", "sha256"), different_digest, "recorded digest"),
            (base + ("cpu_read",), rows[2]["cpu_read"], "wrong snapshot digest"),
            (base + ("cpu_read", "offset"), 9, "expected integer 8"),
            (base + ("cpu_read", "width"), 1, "expected integer 4"),
            (base + ("cpu_read", "value_hex"), "10", "4 bytes of lowercase hex"),
            (base + ("cpu_read", "value_hex"), "1032559b", "payload read disagrees"),
            (base + ("cpu_read", "value_hex"), "9a553210", "payload read disagrees"),
            (("images", 1, "receipts", 0, "cpu_read", "value_hex"), "11", "payload read disagrees"),
        ])

    def test_even_self_consistent_snapshot_and_read_must_match_host_digest(self):
        row = self.receipts["images"][1]["receipts"][0]
        raw = bytes.fromhex("0101010101010101a0112233")
        new_sha = hashlib.sha256(raw).hexdigest()
        row["guest_snapshot"].update(bytes_hex=raw.hex(), sha256=new_sha)
        row["cpu_read"].update(snapshot_sha256=new_sha, value_hex="a0")
        with self.assertRaisesRegex(wi.EvidenceError, r"guest_snapshot\.sha256: .*accepted staging digest"):
            wi.verify(encode(self.manifest), encode(self.receipts))

    def test_strict_json(self):
        data = encode(self.manifest)
        receipts = encode(self.receipts)
        for invalid, error in [
            (data.replace(b'"seq":1', b'"seq":1,"seq":1', 1), "duplicate object member"),
            (data.replace(b'"seq":1', b'"seq":1.0', 1), "non-integer number"),
            (data.replace(b'"seq":1', b'"seq":NaN', 1), "non-integer number"),
            (data + b" {}", "invalid UTF-8 JSON"),
            (b"\xff", "invalid UTF-8 JSON"),
            (b" " * (wi.MAX_JSON_BYTES + 1), "bounded UTF-8 JSON"),
        ]:
            with self.subTest(error=error), self.assertRaisesRegex(wi.EvidenceError, error):
                wi.verify(invalid, receipts)
        duplicate_checked = receipts.replace(b'"checked":true', b'"checked":true,"checked":true', 1)
        with self.assertRaisesRegex(wi.EvidenceError, "duplicate object member"):
            wi.verify(data, duplicate_checked)

    def test_cli_fails_without_partial_output_or_echoing_raw_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            a = Path(directory) / "accepted.json"
            r = Path(directory) / "receipts.json"
            a.write_bytes(encode(self.manifest))
            r.write_bytes(encode(self.receipts))
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(wi.main([str(a), str(r)]), 0)
            self.assertEqual(json.loads(out.getvalue())["result"], "content-consistent")
            self.assertEqual(err.getvalue(), "")

            last = self.receipts["images"][-1]["receipts"][-1]
            last["raw_address"] = "PRIVATE_INPUT_SENTINEL"
            r.write_bytes(encode(self.receipts))
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(wi.main([str(a), str(r)]), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("unexpected field set", err.getvalue())
            for private in ("raw_address", "PRIVATE_INPUT_SENTINEL", directory):
                self.assertNotIn(private, err.getvalue())


if __name__ == "__main__":
    unittest.main()
