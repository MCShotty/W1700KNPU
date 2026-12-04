#!/usr/bin/env python3
"""Offline audit of the selected 339-exchange setup (Python 3.10+).

--transcript accepts a local JSON export of [serial, request_hex, reply_flags,
reply_hex] rows, or the earlier normalized object array. For the raw export,
provide an independently pinned exact-file SHA-256 unless the file itself
matches the receipt's wire339 SHA-256. Without a transcript this checks only
receipt anchors. No replay, image loading, or device state access is performed.
"""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

TOTAL, CONSTRUCTOR_END = 339, 301
RRO_FIRST = 32  # s11:186-219: 31 preceding exchanges, then the 270-row constructor.
OWNER_PATH = Path("research/checkpoints/2026-12-04-rx-staging-ingress/OWNER.json")
PRIMARY_PATH = Path("research/checkpoints/2026-12-04-primary-rx-workers/PRIMARY_OWNER.json")
OWNER_SHA256 = "e9f052440a62fdb030be2520a83463abaa47b2a73ec529bcdd6cfb5c16ef9889"
WIRE339 = "fef062c77a8b40dfd78c51b2546fe6103c6c7feaadf7caf65c9a5634948558f5"
SOURCE_LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
MAX_JSON, MAX_FRAME = 4 << 20, 4096  # Local resource bounds, not transport limits.

# Incoming flags are an input at the selected Peer.wire call (s12:34-36).
# The fourth column is bytes; the third is the distinct, outgoing flags word.
REQUEST_FLAGS, REPLY_FLAGS = 1, 7
FUNCTION = (REQUEST_FLAGS >> 11) & 15
NORMALIZED_FIELDS = {"serial", "function", "flags", "request", "reply"}
HEADER, SETUP_EPOCH = 0x3F, 1
V1, V2 = "control-v1", "control-v2"
LEGACY, RRO, COLD, UNKNOWN = "legacy-12", "api2-NRQ1", "api1-NCS2", "unclassified"
API2 = RRO
NQC1, NQR1 = 0x3143514E, 0x3152514E
NQC2, NQR2 = 0x3243514E, 0x3252514E
NRQ1, NRR1 = 0x3151524E, 0x3152524E
NCS2, NCR2 = 0x3253434E, 0x3252434E
REQUEST_TAGS = {NQC1: V1, NQC2: V2}
REPLY_TAGS = {NQR1: V1, NQR2: V2}
SIZES, VERSIONS, CAPS = {V1: 64, V2: 80}, {V1: 1, V2: 2}, {V1: 0x07, V2: 0x27}
DISCOVER, BIND, STOP, STATUS = range(4)
OPS = {DISCOVER: "DISCOVER", BIND: "BIND", STOP: "STOP", STATUS: "STATUS"}
ZERO = (0, 0)
BOOTSTRAP_HEADERS = {0x10, 0x11}
SELECTED_COUNTS = {LEGACY: 6, RRO: 270, COLD: 55, V2: 8}

# s7:149-160, s8:15-24 and s11:24-30. Only the selected constructor ops.
OPEN, ENROLL, PUBLISH, HARDWARE = range(1, 5)
RRO_USED_BODY = {OPEN: 54, ENROLL: 18, PUBLISH: 17, HARDWARE: 10}
ROLES = ([(0, i, 65536) for i in range(2)] + [(1, i, 65536) for i in range(128)]
         + [(2, i, 65536) for i in range(8)] + [(5, 0, 8192)])
RRO_STEPS = [(OPEN, None)]
for slot, (role, index, _) in enumerate(ROLES):
    RRO_STEPS.append((ENROLL, slot))
    if role in (1, 5):
        RRO_STEPS.append((PUBLISH, index if role == 1 else 128))
RRO_STEPS.append((HARDWARE, None))

# s9 request bytes and s10 setup_effects. The cold tuples are sequence,
# embedded command header, embedded command API, and command value.
LEGACY_ANCHORS = {4: (8, 0x8A000000), 6: (7, 0x90C0E000)}
COLD_ANCHORS = {
    304: (0x12A, 0x10, 0x01, 0x600),
    305: (0x12B, 0x12, 0x01, 0x400),
    312: (0x132, 0x18, 0x00, 0x2000A040),
    313: (0x133, 0x18, 0x01, 0x600),
    314: (0x134, 0x13, 0x13, 0x2000A050),
}
ANCHOR_SERIALS = set(LEGACY_ANCHORS) | {300} | set(COLD_ANCHORS)
REPORT_OFFSETS = (0x00, 0x04, 0x0C, 0x10, 0x14, 0x18, 0x2C, 0x30, 0x34)


class AuditError(ValueError):
    pass


def check(condition, message):
    if not condition:
        raise AuditError(message)


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        check(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def no_constant(_):
    raise AuditError("invalid JSON constant")


def read_json(path):
    with path.open("rb") as handle:
        raw = handle.read(MAX_JSON + 1)
    check(len(raw) <= MAX_JSON, "JSON file exceeds verifier limit")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                       parse_constant=no_constant)
    return value, hashlib.sha256(raw).hexdigest()


def u32(value, name):
    check(type(value) is int and 0 <= value <= 0xFFFFFFFF, f"{name}: expected uint32")
    return value


def payload(value, name):
    check(isinstance(value, str) and 2 <= len(value) <= 2 * MAX_FRAME
          and re.fullmatch(r"(?:[0-9a-fA-F]{2})+", value), f"{name}: expected exact byte hex")
    return bytes.fromhex(value)


def words(data):
    check(8 <= len(data) <= MAX_FRAME and len(data) % 4 == 0,
          "not a bounded word-aligned WLAN payload")
    return struct.unpack(f"<{len(data) // 4}I", data)


@dataclass(frozen=True)
class Frame:
    kind: str
    w: tuple[int, ...] = field(repr=False)

    @property
    def op(self):
        if self.kind in (V1, V2):
            return self.w[5]
        if self.kind == RRO:
            return self.w[6]
        return None  # Bootstrap has a command API; cold word 5 is an epoch.

    @property
    def setup_identity(self):
        # Canonical comparison order is (boot, nonce), never emitted. On the
        # wire RRO and cold use opposite orders (s7:63-92, s6:260-279, s9).
        if self.kind == RRO:
            return self.w[12:14], self.w[14:16]
        return self.w[9:11], self.w[7:9]  # COLD

    @property
    def setup_epoch(self):
        return self.w[16] if self.kind == RRO else self.w[5]


def control_frame(w, direction):
    tags = REQUEST_TAGS if direction == "request" else REPLY_TAGS
    kind = tags.get(w[2]) if len(w) >= 3 else None
    check(kind is not None and w[:2] == (HEADER, 0), f"bad control {direction} namespace")
    check(len(w) * 4 == SIZES[kind] and w[3:5] == (VERSIONS[kind], SIZES[kind]),
          f"bad {kind} {direction} length/version (outer and inner)")
    check(w[5] in OPS, f"unsupported {kind} operation")
    if kind == V2:
        check(w[16] and w[7:9] != ZERO and not w[19],
              f"bad V2 {direction} sequence/nonce/reserved")
    return Frame(kind, w)


def rro_frame(w, reply=False):
    check(len(w) == 64 and w[:5] == (HEADER, 2, NRR1 if reply else NRQ1, 1, 256),
          "bad NRQ1/NRR1 namespace/role/length/version")
    used = RRO_USED_BODY.get(w[6])
    check(used is not None, "RRO opcode outside selected constructor")
    check(w[5] and not w[7] and not any(w[8 + used:]), "bad RRO sequence/status/reserved")
    check(w[8:10] != ZERO and w[10:12] != ZERO and w[8:10] != w[10:12]
          and w[12:14] != ZERO and w[14:16] != ZERO, "bad RRO identity shape")
    check(w[16] == SETUP_EPOCH, "bad RRO setup epoch")
    return Frame(RRO, w)


def cold_frame(w, reply=False):
    check(len(w) == 20 and w[:5] == (HEADER, 1, NCR2 if reply else NCS2, 2, 80),
          "bad NCS2/NCR2 namespace/role/length/version")
    check(w[5] == SETUP_EPOCH, "bad cold setup epoch")
    check(w[6] and w[7:9] != ZERO and w[9:11] != ZERO and not any(w[14:]),
          "bad cold sequence/identity/status/reserved")
    return Frame(COLD, w)


def decode_request(data):
    w = words(data)
    if w[0] in BOOTSTRAP_HEADERS:
        check(len(w) == 3, "bad length for legacy-12 layout")
        return Frame(LEGACY, w)  # Word 2 is a value, even if it resembles a tag.
    tag = w[2] if len(w) >= 3 else None
    if tag in (NRQ1, NRR1):
        return rro_frame(w)
    if tag in (NCS2, NCR2):
        return cold_frame(w)
    if tag in REQUEST_TAGS or tag in REPLY_TAGS:
        return control_frame(w, "request")  # A wrong API or role must not fall through.
    return Frame(UNKNOWN, w)


def verify_rro_step(serial, frame):
    i = serial - RRO_FIRST
    check(0 <= i < len(RRO_STEPS), "RRO exchange outside constructor window")
    op, ordinal = RRO_STEPS[i]
    w = frame.w
    check(w[5] == 26 + i and frame.op == op, "wrong constructor RRO sequence/opcode")
    if ordinal is not None:
        check(w[18] == ordinal, "wrong constructor RRO ordinal")
    if op == ENROLL:
        check(w[19:22] == ROLES[ordinal], "wrong constructor RRO enrollment role/index/size")


def verify_setup_reply(frame, reply_bytes, anchored):
    """Check an envelope pair; return whether a bootstrap/cold value changed."""
    q, r = frame.w, words(reply_bytes)
    if frame.kind == LEGACY:
        check(len(r) == 3 and r[:2] == q[:2], "bad bootstrap reply length/header/API")
        changed = r[2] != q[2]
    elif frame.kind == RRO:
        # s7:357-383 permits tag/status to vary; this selected constructor
        # requires a successful tag-only echo (s11:101-105).
        rro_frame(r, reply=True)
        check(q[5:] == r[5:], "RRO reply does not echo successful constructor request")
        return False
    else:
        cold_frame(r, reply=True)
        check(r[5:13] == q[5:13], "cold reply epoch/sequence/identity/command header or API mismatch")
        changed = r[13] != q[13]
    # The anchored setters echo their value. No general legacy/cold body echo:
    # s6:420-450 distinguishes returned command values from request values.
    check(not anchored or not changed, "anchored setup setter reply value mismatch")
    return changed


@dataclass
class ControlSession:
    """Successful, matched control pairs, not a device-state machine (s4, s5)."""

    kind: str | None = None
    boot: tuple[int, int] | None = field(default=None, repr=False)
    bound: tuple[int, int] | None = field(default=None, repr=False)
    last_sequence: int = 0
    first_bind: int | None = None
    epoch: int | None = None

    def observe(self, serial, function, request, reply_bytes):
        check(function == 0, "control is on mailbox function 0")
        reply = control_frame(words(reply_bytes), "reply")
        kind, op, q, r = request.kind, request.op, request.w, reply.w
        check(reply.kind == kind and self.kind in (None, kind), "control version mismatch/mix")
        check(r[5] == op and r[7:9] == q[7:9], "reply does not echo operation and nonce")
        check(r[10] == CAPS[kind], "incorrect control reply capabilities")
        check(r[9] == 0, "nonzero control reply status in successful trace")
        if kind == V2:
            check(q[16] == r[16], "V2 sequence echo mismatch")
            check(r[17:19] != ZERO, "zero V2 reply boot identity")
            if op == DISCOVER:
                check(q[17:19] == ZERO and self.boot in (None, r[17:19]),
                      "V2 discovery boot identity mismatch")
            else:
                check(self.boot is not None and q[17:19] == r[17:19] == self.boot,
                      "V2 boot mismatch or no earlier discovery")
                check(q[16] > self.last_sequence, "V2 replay/reordered sequence")
                if op != BIND:
                    check(q[7:9] == self.bound, "V2 STOP/STATUS without matching successful BIND")
        if op == BIND:
            check(q[6] != 0 and q[6] == r[6], "BIND epoch mismatch")
            check(q[7:9] != ZERO and self.bound in (None, q[7:9]), "BIND nonce mismatch")
        if op == STOP:
            # STOP may advance the epoch. Its response is a snapshot, not a drain.
            check(q[6] != 0 and r[6] != 0 and self.bound == q[7:9],
                  "STOP without epoch and matching successful BIND")
        self.kind, self.epoch = kind, r[6]
        if kind == V2:
            if op == DISCOVER:
                self.boot = r[17:19]  # Never binds or advances last_sequence.
            else:
                self.last_sequence = q[16]
        if op == BIND:
            self.bound = q[7:9]
            if self.first_bind is None:
                self.first_bind = serial
        return reply

    def observe_setup(self, serial, frame):
        check(self.kind == V2 and self.first_bind is not None and self.first_bind < serial,
              "setup without earlier successful V2 BIND")
        check(frame.setup_identity == (self.boot, self.bound), "setup identity differs from V2 BIND")
        check(frame.setup_epoch == self.epoch, "setup epoch differs from control reply epoch")
        if frame.kind == COLD:  # Shares the V2 reservation (s6:267-279).
            check(frame.w[6] > self.last_sequence, "NCS2 sequence repeated/reordered")
            self.last_sequence = frame.w[6]
        # RRO has an independently checked constructor sequence, not an
        # inference about which firmware replay table processed an exchange.


def describe(serial, frame):
    out = {"serial": serial, "phase": "constructor" if serial <= CONSTRUCTOR_END else "continuation",
           "class": frame.kind, "bytes": len(frame.w) * 4, "opcode": frame.op}
    if frame.kind == RRO:
        out.update(sequence=frame.w[5], epoch=frame.setup_epoch)
    elif frame.kind == COLD:
        out.update(epoch=frame.setup_epoch, sequence=frame.w[6],
                   command_header=frame.w[11], command_api=frame.w[12])
    elif frame.kind == LEGACY:
        out.update(command_header=frame.w[0], command_api=frame.w[1])
    return out


@dataclass(frozen=True)
class Anchor:
    request: bytes = field(repr=False)
    reply_flags: int
    frame: Frame

    @property
    def flags(self):  # Compatibility with the original normalized projection.
        return self.reply_flags


def receipt_anchors(owner, primary, owner_sha256):
    p = primary["evidence"]
    check(owner_sha256 == OWNER_SHA256 == p["inputs"]["s4"]["sha256"], "s9 file hash/pin mismatch")
    evidence = p["owner"]
    check(owner["wire339"] == evidence["wire_sha256"] == WIRE339, "wire339 receipt pin mismatch")
    check(owner["pin"]["lock"] == evidence["source_lock"] == SOURCE_LOCK, "source lock mismatch")
    check(u32(owner["matched_replies"], "matched_replies") == TOTAL
          == u32(evidence["matched_replies"], "matched_replies"), "receipt count mismatch")
    b = p["boundary"]
    check(b["constructor_replies"] == [1, CONSTRUCTOR_END]
          and b["setup_continuation"] == [CONSTRUCTOR_END + 1, TOTAL], "receipt boundary mismatch")
    anchors, last_serial, between = {}, 0, False
    for row in owner["changes"]:
        if row["where"] == "between":
            check(not between and row["before_serial"] == 10
                  and not {"serial", "request", "flags"} & row.keys(), "bad between-exchange receipt entry")
            between = True
            continue
        check(row["where"] == "wire", "unknown receipt entry kind")
        serial, flags = u32(row["serial"], "serial"), u32(row["flags"], "reply_flags")
        check(last_serial < serial and serial in ANCHOR_SERIALS and flags == REPLY_FLAGS,
              "receipt anchor order/serial/flags mismatch")
        request = payload(row["request"], "request")
        frame = decode_request(request)
        w = frame.w
        if serial in LEGACY_ANCHORS:
            check(frame.kind == LEGACY and w == (0x10, *LEGACY_ANCHORS[serial]), "legacy anchor mismatch")
        elif serial == 300:
            check(frame.kind == RRO, "row 300 must be NRQ1 (not control NQR1)")
            verify_rro_step(serial, frame)
        else:
            check(frame.kind == COLD and (w[6], *w[11:14]) == COLD_ANCHORS[serial], "NCS2 anchor mismatch")
            check(frame.setup_identity == anchors[300].frame.setup_identity,
                  "RRO and cold receipt anchor identities differ")
        anchors[serial] = Anchor(request, flags, frame)
        last_serial = serial
    check(set(anchors) == ANCHOR_SERIALS, "missing receipt anchor")
    effects = p["setup_effects"]
    check([u32(row["reply"], "reply serial") for row in effects] == list(COLD_ANCHORS),
          "primary setup effects out of order or incomplete")
    for row in effects:
        anchor = anchors[row["reply"]]
        req = row["request"]
        offsets = {hex(o): hex(anchor.frame.w[o // 4]) for o in REPORT_OFFSETS}
        check(row["phase"] == "wire" and u32(row["flags"], "reply_flags") == anchor.reply_flags
              and u32(req["length_bytes"], "length_bytes") == len(anchor.request)
              and req["tag_at_0x08"] == "NCS2" and req["u32le_by_offset"] == offsets,
              "s10 decoded setup fields disagree with s9")
    return anchors


@dataclass(frozen=True)
class Exchange:
    request: bytes = field(repr=False)
    reply_flags: int
    reply: bytes = field(repr=False)


def project_row(row, serial, raw):
    if raw:
        check(isinstance(row, list) and len(row) == 4, "wrong raw transcript row fields")
        n, request, flags, reply = row
    else:
        check(isinstance(row, dict) and set(row) == NORMALIZED_FIELDS,
              "wrong normalized transcript row fields")
        n, request, flags, reply = row["serial"], row["request"], row["flags"], row["reply"]
        check(u32(row["function"], "function") == FUNCTION, "function disagrees with incoming Peer.wire flags")
    check(u32(n, "serial") == serial, "missing, duplicate or reordered row")
    check(u32(flags, "reply_flags") == REPLY_FLAGS, "wrong outgoing reply flags")
    return Exchange(payload(request, "request"), flags, payload(reply, "reply"))


def scan_full(rows, anchors):
    check(isinstance(rows, list) and len(rows) == TOTAL, "full transcript needs exactly 339 pairs")
    check(set(anchors) == ANCHOR_SERIALS, "full transcript needs the receipt anchors")
    raw = isinstance(rows[0], list)
    session, classes, opcodes = ControlSession(), Counter(), Counter()
    controls, opaque, legacy_headers, changed_values = [], [], Counter(), Counter()
    outgoing, rro_identity = Counter(), anchors[300].frame.w[8:18]
    for serial, row in enumerate(rows, 1):
        try:
            x = project_row(row, serial, raw)
            outgoing[x.reply_flags] += 1
            anchor = anchors.get(serial)
            if anchor is not None:
                check((x.request, x.reply_flags) == (anchor.request, anchor.reply_flags),
                      "request/reply flags differ from receipt anchor")
            frame = decode_request(x.request)
            check(frame.kind != UNKNOWN, "unrecognized request envelope in selected trace")
            check((frame.kind == RRO) == (RRO_FIRST <= serial <= CONSTRUCTOR_END),
                  "wrong envelope for measured constructor window")
            classes[frame.kind] += 1
            if frame.op is not None:
                opcodes[f"{frame.kind}:{frame.op:#x}"] += 1
            if frame.kind in (V1, V2):
                if frame.op in (BIND, STOP) and session.epoch not in (None, 0):
                    # Selected trace consistency, not a requirement that a
                    # STOP reply repeat the request epoch or that a diagnostic
                    # DISCOVER/STATUS request carry the current epoch.
                    check(frame.w[6] == session.epoch, "control request epoch differs from preceding snapshot")
                reply = session.observe(serial, FUNCTION, frame, x.reply)
                item = describe(serial, frame)
                item.update(operation=OPS[frame.op], request_epoch=frame.w[6], reply_epoch=reply.w[6])
                if frame.kind == V2:
                    item["sequence"] = frame.w[16]
                controls.append(item)
                continue
            if verify_setup_reply(frame, x.reply, anchor is not None):
                changed_values[frame.kind] += 1
            if frame.kind == RRO:
                verify_rro_step(serial, frame)
                check(frame.w[8:18] == rro_identity, "constructor RRO plan identity/profile mismatch")
            if frame.kind in (RRO, COLD):
                session.observe_setup(serial, frame)
            if frame.kind == LEGACY:
                legacy_headers[hex(frame.w[0])] += 1
            if frame.kind in (LEGACY, COLD) and anchor is None:
                # Envelope checked. No assignment of a lifecycle effect to
                # an unanchored command, even when a value echoes or changes.
                opaque.append(describe(serial, frame))
        except AuditError as exc:
            raise AuditError(f"row {serial}: {exc}") from exc
    check(classes == SELECTED_COUNTS, "selected envelope counts mismatch")
    check(set(legacy_headers) == {hex(h) for h in BOOTSTRAP_HEADERS}, "missing bootstrap header family")
    check({p["operation"] for p in controls} == set(OPS.values()), "missing selected V2 operation family")
    return {
        "scope": "raw_full_scan" if raw else "normalized_full_scan",
        "raw_request_rows": TOTAL, "raw_reply_rows": TOTAL,
        "class_counts": dict(classes), "opcode_counts": dict(opcodes),
        "control_pairs": controls, "bootstrap_header_counts": dict(legacy_headers),
        "changed_command_value_counts": dict(changed_values),
        "unresolved_rows": [], "unmodeled_non_control_rows": opaque,
        "ncs2_identity_correlated_to_observed_v2_bind": True,
        "rro_identity_correlated_to_observed_v2_bind": True,
        "evidence_status": "verified_selected_envelopes_not_command_effects",
        "mailbox": {
            "incoming_flags_counts": {REQUEST_FLAGS: TOTAL},
            "incoming_flags_source": "Peer.wire passes flags=1 (s12:34-36); not a raw transcript column",
            "function_counts": {FUNCTION: TOTAL}, "function_decode": "(incoming_flags >> 11) & 15",
            "outgoing_reply_flags_counts": dict(outgoing),
            "outgoing_reply_flags_source": "captured callback return (raw column 3 / normalized flags)",
            "device_completion_proven_by_flags": False,
        },
    }


def export_pin(rows, digest, expected):
    if expected is not None:
        check(re.fullmatch(r"[0-9a-fA-F]{64}", expected) and digest == expected.lower(),
              "transcript exact-file SHA-256 pin mismatch")
        return "independent_exact_file_pin"
    if digest == WIRE339:
        return "receipt_wire339_exact_file_match"
    check(not (isinstance(rows, list) and rows and isinstance(rows[0], list)),
          "raw transcript needs a matching receipt hash or --transcript-sha256 of the exact file")
    return None  # Preserve the unpinned normalized diagnostic input path.


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", type=Path, default=OWNER_PATH)
    parser.add_argument("--primary-owner", type=Path, default=PRIMARY_PATH)
    parser.add_argument("--transcript", type=Path, help="local raw or normalized JSON array (read only)")
    parser.add_argument("--transcript-sha256", help="independent SHA-256 pin of the exact JSON file")
    args = parser.parse_args(argv)
    if args.transcript_sha256 is not None and not args.transcript:
        parser.error("--transcript-sha256 needs --transcript")
    try:
        owner, owner_digest = read_json(args.owner)
        primary, _ = read_json(args.primary_owner)
        anchors = receipt_anchors(owner, primary, owner_digest)
        result = {"scope": "receipt_requests_only", "raw_request_rows": len(anchors), "raw_reply_rows": 0,
                  "receipt_matched_replies": TOTAL, "constructor": [1, CONSTRUCTOR_END],
                  "continuation": [CONSTRUCTOR_END + 1, TOTAL], "source_lock_reported": SOURCE_LOCK,
                  "wire339_reported_sha256": WIRE339, "wire339_digest_recomputed": False,
                  "receipt_anchors": [describe(n, a.frame) for n, a in anchors.items()],
                  "v1_v2_dispatch": {"operations": OPS, "reply_capabilities": CAPS,
                                     "prepare_release_arm_operations": [], "safe_reclaim_advertised": False},
                  "limits": "Replay envelopes and control snapshots only; not evidence of physical drain, "
                            "IRQ retirement, READY, DMA ownership, safe reclaim, or device completion."}
        if args.transcript:
            rows, digest = read_json(args.transcript)
            pin = export_pin(rows, digest, args.transcript_sha256)
            result.update(scan_full(rows, anchors), transcript_sha256=digest, export_pin_source=pin,
                          wire339_digest_recomputed=digest == WIRE339)
            if result["scope"] == "normalized_full_scan":
                result.update(normalized_transcript_sha256=digest, normalized_export_pin_checked=pin is not None)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except AuditError as exc:
        print(f"verification failed: {exc}", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print("verification failed: could not read the local input or invalid JSON/receipt structure", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
