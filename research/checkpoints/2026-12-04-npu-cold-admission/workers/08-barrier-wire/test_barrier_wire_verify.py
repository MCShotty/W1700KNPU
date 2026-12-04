"""Hosted checks. Generated rows use synthetic identities and are not wire evidence.

Run from the checkout root with unittest. For the optional actual-file test,
set WIRE339_TRANSCRIPT to the local selected export and, if needed,
WIRE339_TRANSCRIPT_SHA256 to its independent exact-file pin. No replay is run.
"""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import barrier_wire_verify as audit


# Deliberately all distinct, neither pair copied from a receipt.
BOOT = (0xABC10031, 0xACD20042)
NONCE = (0xBCD30053, 0xCDE40064)


def wire(w):
    return struct.pack(f"<{len(w)}I", *w)


def change(w, slot, value):
    out = list(w)
    out[slot] = value
    return out


def pair(op, seq=1, version=2, nonce=NONCE, req_epoch=1, reply_epoch=1):
    length = 80 if version == 2 else 64
    q = [0x3F, 0, 0x3243514E if version == 2 else 0x3143514E,
         version, length, op, req_epoch, *nonce, 0, 0, 0, 0, 0, 0, 0]
    r = list(q)
    r[2] = 0x3252514E if version == 2 else 0x3152514E
    r[6], r[10] = reply_epoch, 0x27 if version == 2 else 0x07
    if version == 2:
        q.extend((seq, *((0, 0) if op == 0 else BOOT), 0))
        r.extend((seq, *BOOT, 0))
    return q, r


def observe(session, pair_words, serial=1, function=0):
    q, r = pair_words
    return session.observe(serial, function, audit.decode_request(wire(q)), wire(r))


def cold(seq, command=(0x11, 5, 0), reply_value=None):
    q = [0x3F, 1, 0x3253434E, 2, 80, 1, seq, *NONCE, *BOOT, *command, *([0] * 6)]
    r = change(q, 2, 0x3252434E)
    if reply_value is not None:
        r[13] = reply_value
    return q, r


def rro(seq, op, args=()):
    q = [0x3F, 2, 0x3151524E, 1, 256, seq, op, 0, 0x48, 3, 0x68, 4,
         *BOOT, *NONCE, 1, 0, *args]
    q += [0] * (64 - len(q))
    return q, change(q, 2, 0x3152524E)


def raw_row(serial, packet_pair):
    q, r = packet_pair
    return [serial, wire(q).hex(), 7, wire(r).hex()]


def synthetic_rows():
    bootstrap = {1: [0x10, 2, 0x10], 2: [0x10, 3, 0x20], 3: [0x11, 4, 0],
                 4: [0x10, 8, 0x8A000000], 5: [0x11, 13, 0], 6: [0x10, 7, 0x90C0E000]}
    controls = {7: pair(0, seq=1, req_epoch=0), 8: pair(1, seq=2), 9: pair(2, seq=3),
                10: pair(3, seq=4, req_epoch=0), 334: pair(0, seq=328, req_epoch=0),
                335: pair(1, seq=329), 338: pair(2, seq=332, reply_epoch=2),
                339: pair(3, seq=333, req_epoch=0, reply_epoch=2)}
    anchor_commands = {304: (0x10, 1, 1536), 305: (0x12, 1, 1024), 312: (0x18, 0, 0x2000A040),
                       313: (0x18, 1, 1536), 314: (0x13, 19, 0x2000A050)}
    construction = [rro(26, 1)]
    extents = ([(0, i) for i in range(2)] + [(1, i) for i in range(128)]
               + [(2, i) for i in range(8)] + [(5, 0)])
    for ordinal, (role, index) in enumerate(extents):
        n = 8192 if role == 5 else 65536
        construction.append(rro(26 + len(construction), 2, (ordinal, role, index, n, 1, 0, 2, 0)))
        if role in (1, 5):
            i = 128 if role == 5 else index
            construction.append(rro(26 + len(construction), 3, (i, i + 1, 1, 1, 2, 3, 4)))
    construction.append(rro(295, 4))
    rows = []
    for serial in range(1, 340):
        if serial in bootstrap:
            q = bootstrap[serial]
            packet = q, change(q, 2, 0x4040) if serial == 3 else q
        elif serial in controls:
            packet = controls[serial]
        elif 32 <= serial <= 301:
            packet = construction[serial - 32]
        else:
            command = anchor_commands.get(serial, (0x11, 5, 0))
            packet = cold(serial - 6, command, reply_value=0x5050 if serial == 11 else None)
        rows.append(raw_row(serial, packet))
    return rows


def normalize(rows):
    return [dict(serial=n, function=0, flags=flags, request=q, reply=r) for n, q, flags, r in rows]


def write_word(rows, serial, column, slot, value):
    row = rows[serial - 1]
    data = bytearray.fromhex(row[column])
    struct.pack_into("<I", data, 4 * slot, value)
    row[column] = data.hex()


def receipt_shape(rows):
    changes = [{"where": "wire", "serial": n, "flags": flags, "request": q}
               for n, q, flags, _ in rows if n in (4, 6, 300, 304, 305, 312, 313, 314)]
    changes.insert(2, {"where": "between", "before_serial": 10})
    owner = {"changes": changes, "wire339": audit.WIRE339, "matched_replies": 339,
             "pin": {"lock": audit.SOURCE_LOCK}}
    setup = []
    for n in (304, 305, 312, 313, 314):
        _, q, flags, _ = rows[n - 1]
        data = bytes.fromhex(q)
        setup.append({"reply": n, "flags": flags, "phase": "wire", "request": {"length_bytes": 80,
                      "tag_at_0x08": "NCS2", "u32le_by_offset": {
                          hex(o): hex(struct.unpack_from("<I", data, o)[0]) for o in audit.REPORT_OFFSETS}}})
    primary = {"evidence": {
        "inputs": {"s4": {"sha256": audit.OWNER_SHA256}},
        "owner": {"wire_sha256": audit.WIRE339, "source_lock": audit.SOURCE_LOCK, "matched_replies": 339},
        "boundary": {"constructor_replies": [1, 301], "setup_continuation": [302, 339]},
        "setup_effects": setup,
    }}
    return owner, primary


def cli(argv):
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = audit.main(argv)
    return rc, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()


class DecodeTests(unittest.TestCase):
    def test_namespaces_and_field_orders(self):
        for header in (0x10, 0x11):
            frame = audit.decode_request(wire([header, 7, 0x3143514E]))
            self.assertEqual(frame.kind, audit.LEGACY)  # A tag-like argument is just a value.
        q, r = rro(294, 3, (128, 129))
        self.assertEqual((wire(q)[8:12], wire(r)[8:12]), (b"NRQ1", b"NRR1"))
        frame = audit.decode_request(wire(q))
        self.assertEqual((frame.kind, frame.op, frame.setup_identity), (audit.API2, 3, (BOOT, NONCE)))
        q, r = cold(298, (0x10, 1, 1536))
        self.assertEqual((wire(q)[8:12], wire(r)[8:12]), (b"NCS2", b"NCR2"))
        frame = audit.decode_request(wire(q))
        self.assertEqual((frame.kind, frame.op, frame.setup_epoch, frame.setup_identity),
                         (audit.COLD, None, 1, (BOOT, NONCE)))
        q, r = pair(0, version=1)
        self.assertEqual(wire(r)[8:12], b"NQR1")
        self.assertEqual(audit.decode_request(wire(q)).kind, audit.V1)
        self.assertEqual(audit.control_frame(audit.words(wire(r)), "reply").kind, audit.V1)

    def test_bad_envelopes_do_not_fall_through(self):
        v1, _ = pair(0, version=1)
        v2, v2reply = pair(0)
        c, cr = cold(298)
        rr, rp = rro(26, 1)
        bad = [v1[:-1], [*v1, 0], v2[:-1], v2reply, change(v2, 0, 0x5F), change(v2, 1, 1),
               change(v2, 3, 1), change(v2, 4, 64), change(v2, 16, 0), change(v2, 19, 1),
               change(v2, 5, 4), change(v1, 5, 4), change(c, 1, 0), cr, change(c, 3, 1),
               change(c, 4, 64), c[:-1], change(c, 14, 1), change(c, 19, 1), rp, change(rr, 1, 0),
               change(rr, 2, 0x3152514E), change(rr, 4, 80), rr[:-1], change(rr, 6, 0),
               change(rr, 63, 1), [0x11, 7]]
        for n, packet in enumerate(bad):
            with self.subTest(case=n), self.assertRaises(audit.AuditError):
                audit.decode_request(wire(packet))
        with self.assertRaises(audit.AuditError):
            audit.decode_request(wire(v2) + b"\0")

    def test_strict_input(self):
        for bad in (None, True, "", "0", "00\n", "00 01", "0x01", "000g", "00" * (audit.MAX_FRAME + 1)):
            with self.assertRaises(audit.AuditError):
                audit.payload(bad, "request")
        with TemporaryDirectory() as temp:
            path = Path(temp) / "trace.json"
            for bad in ('{"serial": 1, "serial": 2}', '[NaN]', '[] []'):
                path.write_text(bad, encoding="utf-8")
                with self.subTest(case=bad), self.assertRaises(ValueError):
                    audit.read_json(path)
            with patch.object(audit, "MAX_JSON", 1), self.assertRaisesRegex(audit.AuditError, "limit"):
                audit.read_json(path)


class SessionTests(unittest.TestCase):
    def test_discovery_does_not_bind_or_consume_sequence(self):
        s = audit.ControlSession()
        observe(s, pair(0, seq=100, req_epoch=0))
        self.assertIsNone(s.bound)
        self.assertEqual(s.last_sequence, 0)
        with self.assertRaisesRegex(audit.AuditError, "without matching"):
            observe(s, pair(3, seq=2))
        observe(s, pair(1, seq=2))
        observe(s, pair(3, seq=5, req_epoch=0))
        observe(s, pair(0, seq=7))
        with self.assertRaisesRegex(audit.AuditError, "replay"):
            observe(s, pair(1, seq=5))
        observe(s, pair(2, seq=6, reply_epoch=2))
        self.assertEqual((s.last_sequence, s.epoch), (6, 2))

    def test_v1_diagnostic_without_binding_but_stop_requires_it(self):
        s = audit.ControlSession()
        observe(s, pair(3, version=1, nonce=(0, 0), req_epoch=0))
        with self.assertRaisesRegex(audit.AuditError, "STOP without"):
            observe(s, pair(2, version=1))
        with self.assertRaisesRegex(audit.AuditError, "BIND epoch"):
            observe(s, pair(1, version=1, reply_epoch=2))
        observe(s, pair(1, version=1))
        observe(s, pair(2, version=1, reply_epoch=2))

    def test_foreign_session_and_reply_negative_controls(self):
        s = audit.ControlSession()
        with self.assertRaisesRegex(audit.AuditError, "discovery"):
            observe(s, pair(1, seq=2))
        q, r = pair(0)
        for bad in [(change(q, 17, 1), r), (q, change(r, 10, 0x27 | 8)),
                    (q, change(r, 10, 0x27 | 16)), (q, change(r, 19, 1)),
                    (q, change(r, 16, 2)), (q, change(r, 7, 0)), (q, change(r, 5, 3)),
                    (q, change(r, 9, 6)), (q, r[:-1])]:
            with self.assertRaises(audit.AuditError):
                observe(s, bad)
        with self.assertRaisesRegex(audit.AuditError, "function"):
            observe(s, (q, r), function=1)
        observe(s, (q, r))
        q, r = pair(1, seq=2)
        with self.assertRaisesRegex(audit.AuditError, "boot mismatch"):
            observe(s, (change(q, 18, 1), change(r, 18, 1)))
        observe(s, (q, r))
        with self.assertRaisesRegex(audit.AuditError, "without matching"):
            observe(s, pair(2, seq=3, nonce=(1, 2)))
        with self.assertRaisesRegex(audit.AuditError, "version mismatch"):
            observe(s, pair(3, version=1))


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.rows = synthetic_rows()
        owner, primary = receipt_shape(self.rows)
        self.anchors = audit.receipt_anchors(owner, primary, audit.OWNER_SHA256)

    def test_full_raw_and_normalized_projection(self):
        raw = audit.scan_full(self.rows, self.anchors)
        norm = audit.scan_full(normalize(self.rows), self.anchors)
        self.assertEqual(raw.pop("scope"), "raw_full_scan")
        self.assertEqual(norm.pop("scope"), "normalized_full_scan")
        self.assertEqual(raw, norm)
        self.assertEqual((raw["raw_request_rows"], raw["raw_reply_rows"]), (339, 339))
        self.assertEqual(raw["class_counts"], {audit.RRO: 270, audit.COLD: 55, audit.V2: 8, audit.LEGACY: 6})
        self.assertEqual(raw["bootstrap_header_counts"], {"0x10": 4, "0x11": 2})
        self.assertEqual([raw["opcode_counts"][f"{audit.RRO}:{i:#x}"] for i in range(1, 5)], [1, 139, 129, 1])
        self.assertEqual(len(raw["control_pairs"]), 8)
        self.assertEqual(raw["control_pairs"][-2]["reply_epoch"], 2)  # STOP need not echo its epoch.
        self.assertTrue(raw["ncs2_identity_correlated_to_observed_v2_bind"])
        self.assertTrue(raw["rro_identity_correlated_to_observed_v2_bind"])
        self.assertEqual(raw["mailbox"]["incoming_flags_counts"], {1: 339})
        self.assertEqual(raw["mailbox"]["outgoing_reply_flags_counts"], {7: 339})
        self.assertEqual(raw["mailbox"]["function_counts"], {0: 339})
        self.assertFalse(raw["mailbox"]["device_completion_proven_by_flags"])
        doc = json.dumps(raw).lower()
        for w in (*BOOT, *NONCE):
            for text in (str(w), f"{w:08x}", wire([w]).hex()):
                self.assertNotIn(text, doc)

    def test_checked_envelopes_with_unmodeled_commands_and_changed_values(self):
        # Unknown command ID within a known envelope, not an unknown protocol.
        for col in (1, 3):
            write_word(self.rows, 11, col, 11, 0x7A)
            write_word(self.rows, 11, col, 12, 0x55)
        result = audit.scan_full(self.rows, self.anchors)
        self.assertEqual(result["unresolved_rows"], [])
        self.assertEqual(result["changed_command_value_counts"], {audit.LEGACY: 1, audit.COLD: 1})
        opaque = {row["serial"]: row for row in result["unmodeled_non_control_rows"]}
        self.assertEqual(len(opaque), 54)
        self.assertEqual(opaque[3]["command_header"], 0x11)
        self.assertEqual((opaque[11]["command_header"], opaque[11]["command_api"]), (0x7A, 0x55))
        self.assertIsNone(opaque[11]["opcode"])
        self.assertNotIn("operation", opaque[11])
        self.assertNotIn("value", opaque[11])
        write_word(self.rows, 11, 1, 2, 0xFFFFFFFF)
        with self.assertRaisesRegex(audit.AuditError, "unrecognized request envelope"):
            audit.scan_full(self.rows, self.anchors)

    def test_count_order_flags_rows_and_anchors(self):
        with self.assertRaisesRegex(audit.AuditError, "exactly 339"):
            audit.scan_full(self.rows[:-1], self.anchors)
        swapped = [self.rows[1], self.rows[0], *self.rows[2:]]
        with self.assertRaisesRegex(audit.AuditError, "reordered row"):
            audit.scan_full(swapped, self.anchors)
        for col, value in ((0, 3), (2, 1), (2, 7 | (1 << 11)), (2, True), (2, 7.0), (3, None),
                           (1, self.rows[5][1])):
            rows = deepcopy(self.rows)
            rows[3][col] = value
            with self.subTest(column=col), self.assertRaises(audit.AuditError):
                audit.scan_full(rows, self.anchors)
        for row in ([*self.rows[1], 0], normalize(self.rows)[1], self.rows[1][:-1]):
            rows = [self.rows[0], row, *self.rows[2:]]
            with self.assertRaisesRegex(audit.AuditError, "raw transcript row fields"):
                audit.scan_full(rows, self.anchors)
        for update in ({"function": 1}, {"function": False}, {"flags": 1}, {"extra": 7}):
            rows = normalize(self.rows)
            rows[3].update(update)
            with self.assertRaises(audit.AuditError):
                audit.scan_full(rows, self.anchors)
        rows = deepcopy(self.rows)
        rows[2] = raw_row(3, cold(1))
        with self.assertRaises(audit.AuditError):
            audit.scan_full(rows, self.anchors)

    def test_reply_role_size_and_constructor_schedule(self):
        for serial, column, slot, value in ((3, 3, 0, 0x10), (11, 3, 2, 0x3253434E),
                                            (11, 3, 4, 64), (11, 3, 11, 0xFF),
                                            (11, 3, 12, 0xFF), (32, 3, 2, 0x3152514E),
                                            (32, 3, 18, 1), (32, 3, 63, 1), (32, 3, 7, 1)):
            rows = deepcopy(self.rows)
            write_word(rows, serial, column, slot, value)
            with self.subTest(serial=serial, slot=slot), self.assertRaises(audit.AuditError):
                audit.scan_full(rows, self.anchors)
        rows = deepcopy(self.rows)
        rows[32] = raw_row(33, rro(27, 4))  # Good RRO shape, wrong selected op.
        with self.assertRaisesRegex(audit.AuditError, "RRO sequence/opcode"):
            audit.scan_full(rows, self.anchors)
        rows = deepcopy(self.rows)
        for col in (1, 3):
            write_word(rows, 33, col, 21, 8192)
        with self.assertRaisesRegex(audit.AuditError, "enrollment role/index/size"):
            audit.scan_full(rows, self.anchors)

    def test_mixed_epoch_identity_and_cross_family_sequence(self):
        for serial, word in ((11, 5), (32, 16)):
            rows = deepcopy(self.rows)
            for col in (1, 3):
                write_word(rows, serial, col, word, 2)
            with self.assertRaisesRegex(audit.AuditError, "setup epoch"):
                audit.scan_full(rows, self.anchors)
        for serial, offset, identity in ((11, 7, (*BOOT, *NONCE)), (32, 12, (*NONCE, *BOOT))):
            rows = deepcopy(self.rows)
            for col in (1, 3):
                for word, value in enumerate(identity, offset):
                    write_word(rows, serial, col, word, value)
            with self.assertRaisesRegex(audit.AuditError, "identity"):
                audit.scan_full(rows, self.anchors)
        rows = deepcopy(self.rows)
        rows[7] = raw_row(8, pair(1, seq=2, nonce=(1, 2)))
        for serial in (9, 10):
            rows[serial - 1] = raw_row(serial, pair(serial - 7, seq=serial - 6, nonce=(1, 2)))
        with self.assertRaisesRegex(audit.AuditError, "identity differs from V2 BIND"):
            audit.scan_full(rows, self.anchors)
        rows = deepcopy(self.rows)
        write_word(rows, 10, 3, 6, 2)
        with self.assertRaisesRegex(audit.AuditError, "epoch differs from control"):
            audit.scan_full(rows, self.anchors)
        rows = deepcopy(self.rows)
        write_word(rows, 338, 1, 6, 9)  # Correct boot/nonce, but not a STOP for this epoch.
        with self.assertRaisesRegex(audit.AuditError, "epoch differs from preceding snapshot"):
            audit.scan_full(rows, self.anchors)
        rows = deepcopy(self.rows)
        for col in (1, 3):
            write_word(rows, 12, col, 6, 5)  # #11 already used this sequence.
        with self.assertRaisesRegex(audit.AuditError, "NCS2 sequence repeated"):
            audit.scan_full(rows, self.anchors)
        rows = deepcopy(self.rows)
        for col in (1, 3):
            write_word(rows, 335, col, 16, 327)  # #333 cold advanced the shared sequence.
        with self.assertRaisesRegex(audit.AuditError, "V2 replay"):
            audit.scan_full(rows, self.anchors)

    def test_receipt_pins_and_cross_check(self):
        self.assertEqual(list(self.anchors), [4, 6, 300, 304, 305, 312, 313, 314])
        owner, primary = receipt_shape(self.rows)
        with self.assertRaisesRegex(audit.AuditError, "file hash"):
            audit.receipt_anchors(owner, primary, "0" * 64)
        primary["evidence"]["setup_effects"][0]["request"]["u32le_by_offset"]["0x34"] = "0x400"
        with self.assertRaisesRegex(audit.AuditError, "setup fields disagree"):
            audit.receipt_anchors(owner, primary, audit.OWNER_SHA256)

    def test_cli_receipt_boundary_and_pinned_local_export(self):
        with TemporaryDirectory() as temp:
            base = Path(temp)
            owner, primary = receipt_shape(self.rows)
            owner_raw = json.dumps(owner).encode()
            owner_sha = sha256(owner_raw).hexdigest()
            primary["evidence"]["inputs"]["s4"]["sha256"] = owner_sha
            export = json.dumps(self.rows).encode()
            (base / "owner.json").write_bytes(owner_raw)
            (base / "primary.json").write_text(json.dumps(primary), encoding="utf-8")
            (base / "trace.json").write_bytes(export)
            argv = ["--owner", str(base / "owner.json"), "--primary-owner", str(base / "primary.json")]
            full = [*argv, "--transcript", str(base / "trace.json")]
            with patch.object(audit, "OWNER_SHA256", owner_sha):
                rc, report, err = cli(argv)
                self.assertEqual((rc, err), (0, ""))
                self.assertEqual((report["raw_request_rows"], report["raw_reply_rows"]), (8, 0))
                self.assertEqual(report["scope"], "receipt_requests_only")
                self.assertEqual(cli(full)[0], 1)
                self.assertEqual(cli([*full, "--transcript-sha256", "0" * 64])[0], 1)
                digest = sha256(export).hexdigest()
                self.assertEqual(audit.export_pin(self.rows, audit.WIRE339, None), "receipt_wire339_exact_file_match")
                rc, report, err = cli([*full, "--transcript-sha256", digest])
                self.assertEqual((rc, err), (0, ""))
                self.assertEqual(report["scope"], "raw_full_scan")
                self.assertEqual(report["export_pin_source"], "independent_exact_file_pin")
                self.assertFalse(report["wire339_digest_recomputed"])
                self.assertEqual((base / "trace.json").read_bytes(), export)


@unittest.skipUnless(audit.OWNER_PATH.is_file() and audit.PRIMARY_PATH.is_file(),
                     "requires both catalogue receipts in the checkout")
class CheckoutReceiptTest(unittest.TestCase):
    def test_original_receipts(self):
        owner, digest = audit.read_json(audit.OWNER_PATH)
        primary, _ = audit.read_json(audit.PRIMARY_PATH)
        anchors = audit.receipt_anchors(owner, primary, digest)
        self.assertEqual(len(anchors), 8)
        self.assertEqual(anchors[300].frame.kind, audit.RRO)
        self.assertEqual(anchors[300].frame.op, audit.PUBLISH)

    @unittest.skipUnless(os.environ.get("WIRE339_TRANSCRIPT"), "requires a local selected export")
    def test_local_selected_full_transcript(self):
        argv = ["--transcript", os.environ["WIRE339_TRANSCRIPT"]]
        if os.environ.get("WIRE339_TRANSCRIPT_SHA256"):
            argv += ["--transcript-sha256", os.environ["WIRE339_TRANSCRIPT_SHA256"]]
        rc, report, err = cli(argv)
        self.assertEqual(rc, 0, err)
        self.assertEqual(report["scope"], "raw_full_scan")
        self.assertEqual((report["raw_request_rows"], report["raw_reply_rows"]), (339, 339))
        self.assertEqual(report["class_counts"], {audit.RRO: 270, audit.COLD: 55, audit.V2: 8, audit.LEGACY: 6})
        self.assertEqual(report["mailbox"]["incoming_flags_counts"], {"1": 339})
        self.assertEqual(report["mailbox"]["outgoing_reply_flags_counts"], {"7": 339})
        self.assertFalse(report["mailbox"]["device_completion_proven_by_flags"])


if __name__ == "__main__":
    unittest.main()
