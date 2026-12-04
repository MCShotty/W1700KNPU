"""Read-only checker for the selected 339-row capture; no replay or device API."""

import argparse
from collections import Counter, namedtuple
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

N = 339
U32_MAX = (1 << 32) - 1
WIRE_SHA = "fef062c77a8b40dfd78c51b2546fe6103c6c7feaadf7caf65c9a5634948558f5"
OWNER_ID = {
    "schema": "selected-cold-gate-owner/v1",
    "code": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "gate_elf": "4f5e632c9cb981f7efd8024c36103f044034e6ae3830282b5370331f34b9d65e",
    "source_lock": "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105",
    "stage_capture": "5381f190960fb1a7def322c89804e8c14253c232c962465091d0095c02117853",
    "fields": {"admission": 1049649408, "barrier": 1049649152,
               "bootstrap": 1049649664, "session": 1049650048, "setup": 2214881420},
    "matched": N,
    "physical": False,
    "observer_guest_writes": False,
    "observer_mmio_reads": False,
    "observed_adapter_accesses": [],
}
DOMAINS = ("INGRESS", "COPY", "PPE_TUNNEL", "WIFI_DMA", "IRQ_PUBLICATION")
DISCOVER, BIND, STOP, STATUS = range(4)
OPS = ("DISCOVER", "BIND", "STOP", "STATUS")
# serial: (opcode, sequence, request epoch, reply epoch); s7, not inferred from s8.
CASES = {1: (DISCOVER, 1, 0, 1), 8: (BIND, 2, 1, 1), 9: (STOP, 3, 1, 1),
         10: (STATUS, 4, 1, 1), 13: (STATUS, 7, 1, 1), 23: (STATUS, 17, 1, 1),
         24: (STATUS, 18, 1, 1), 31: (STATUS, 25, 1, 1)}
COVERAGE = {"native-bootstrap": 6, "control-v2": 8, "cold-setup": 55, "rro": 270}
NQC2, NQR2 = 0x3243514E, 0x3252514E
V2 = struct.Struct("<20I")


class EvidenceError(ValueError):
    """Input does not support the requested selected-capture conclusion."""


def _need(ok, why):
    if not ok:
        raise EvidenceError(why)


def _json(raw, label):
    def obj(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result, f"duplicate key {key!r}")
            result[key] = value
        return result

    def bad_number(_):
        raise EvidenceError("non-integer JSON number")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=obj,
                          parse_float=bad_number, parse_constant=bad_number)
    except (ValueError, RecursionError) as exc:
        raise EvidenceError(f"{label}: {exc}") from exc


class Packet(namedtuple("PacketWords", "header api magic version size operation epoch "
                        "nonce_lo nonce_hi status capabilities parked_mask ready_mask "
                        "drain_mask released armed sequence boot_lo boot_hi reserved")):
    __slots__ = ()

    @property
    def nonce(self):
        return self.nonce_lo, self.nonce_hi

    @property
    def boot(self):
        return self.boot_lo, self.boot_hi


Pair = namedtuple("Pair", "serial request reply outgoing_flags")
Point = namedtuple("Point", "state basis anchor_checked")


def _control(n, qb, rb, flags):
    _need(type(flags) is int and flags == 7, f"#{n}: different outgoing flags")
    packets = []
    for blob, magic, side in ((qb, NQC2, "request"), (rb, NQR2, "reply")):
        _need(len(blob) == V2.size, f"#{n}: wrong {side} length")
        p = Packet(*V2.unpack(blob))
        _need(p[:5] == (63, 0, magic, 2, V2.size), f"#{n}: wrong {side} envelope")
        _need(p.reserved == 0 and p.sequence != 0 and any(p.nonce),
              f"#{n}: invalid {side} reserved/sequence/nonce")
        packets.append(p)
    q, r = packets
    _need(q.operation in range(4) and (q.operation, q.sequence, q.nonce) ==
          (r.operation, r.sequence, r.nonce), f"#{n}: op/sequence/nonce echo mismatch")
    _need(r.status == 0 and r.capabilities == 0x27 and any(r.boot),
          f"#{n}: not an observed successful V2 reply (status/caps/boot)")
    _need(r.parked_mask < (1 << 8) and r.ready_mask < (1 << 8) and
          r.drain_mask < (1 << len(DOMAINS)), f"#{n}: mask has out-of-range bits")
    # Request words 9..15 are decoded, not trusted as status or required by s2/s3 to be zero.
    return Pair(n, q, r, flags)


def _hex(text, n):
    _need(type(text) is str and len(text) in (24, 160, 512) and
          re.fullmatch(r"[0-9a-fA-F]+", text) is not None, f"#{n}: invalid wire hex/size")
    return bytes.fromhex(text)


def _wire(rows):
    _need(type(rows) is list and len(rows) == N, "expected all 339 raw wire rows")
    counts, controls = Counter(), {}
    for n, row in enumerate(rows, 1):
        _need(type(row) is list and len(row) == 4 and type(row[0]) is int and row[0] == n,
              f"#{n}: wrong raw row shape or serial")
        _, req, flags, rep = row
        _need(type(flags) is int and flags == 7, f"#{n}: different outgoing flags")
        qb, rb = _hex(req, n), _hex(rep, n)
        head, api, tag = struct.unpack_from("<3I", qb)
        if len(qb) == 12 and head in (16, 17) and qb == rb:
            kind = "native-bootstrap"
        elif (len(qb), head, api, tag) == (80, 63, 0, NQC2):
            controls[n] = _control(n, qb, rb, flags)
            kind = "control-v2"
        elif (len(qb), head, api, tag) == (80, 63, 1, 0x3253434E):
            _need(len(rb) == 80 and struct.unpack_from("<3I", rb) == (63, 1, 0x3252434E),
                  f"#{n}: different cold setup reply envelope")
            kind = "cold-setup"
        elif (len(qb), head, api, tag) == (256, 63, 2, 0x3151524E):
            _need(len(rb) == 256 and struct.unpack_from("<I", rb, 8)[0] == 0x3152524E,
                  f"#{n}: different RRO reply envelope")
            kind = "rro"
        else:
            raise EvidenceError(f"#{n}: unsupported wire envelope")
        counts[kind] += 1
    _need(dict(counts) == COVERAGE and controls.keys() == CASES.keys(),
          "different envelope counts or control serials")
    for n, (_, q, r, _) in controls.items():
        _need((q.operation, q.sequence, q.epoch, r.epoch) == CASES[n],
              f"#{n}: wrong selected op/sequence/request or reply epoch")
    return controls, dict(counts)


def _lineage(pairs):
    boot = bound_nonce = discover_nonce = None
    last = 0
    for n, q, r, _ in pairs:
        if q.operation == DISCOVER:
            _need(boot is None and q.boot == (0, 0), f"#{n}: invalid discovery lineage")
            boot, discover_nonce = r.boot, q.nonce
            continue  # s2: DISCOVER does not reserve a nonce or consume a sequence.
        _need(boot is not None and q.boot == r.boot == boot, f"#{n}: boot lineage mismatch")
        _need(q.sequence > last, f"#{n}: stale sequence/replay")
        if q.operation == BIND:
            _need(bound_nonce is None, f"#{n}: unexpected additional bind")
            bound_nonce = q.nonce
        else:
            _need(bound_nonce is not None and q.nonce == bound_nonce,
                  f"#{n}: bound nonce lineage mismatch")
        last = q.sequence
    _need(boot is not None and bound_nonce is not None, "missing discovery/bind lineage")
    return {"boot_linked_to_discovery": True, "nonce_linked_to_bind": True,
            "discover_nonce_equals_bind_nonce": discover_nonce == bound_nonce,
            "checked_v2_sequences_strictly_increasing_after_discovery": True}


def _keys(obj, keys, where):
    _need(type(obj) is dict and obj.keys() == set(keys.split()), f"{where}: wrong object fields")


def _u32(w):
    return type(w) is int and 0 <= w <= U32_MAX


def _words(obj, keys, where):
    _keys(obj, keys, where)
    _need(all(_u32(w) for w in obj.values()), f"{where}: invalid word")


def _sample(s, where):
    _keys(s, "admission barrier bootstrap cache session setup worker", where)
    for group, fields in (
        ("bootstrap", "failed inflight magic retained_mask step"),
        ("cache", "count0 count1 rx0 rx1 tx0 tx1"),
        ("setup", "completed endpoint_base endpoint_bytes failed inflight"),
        ("worker", "feature mode service start"),
    ):
        _words(s[group], fields, f"{where}.{group}")
    session = s["session"]
    _keys(session, "admission_nonce_match boot_nonzero nonce_nonzero setup_boot_match setup_nonce_match",
          f"{where}.session")
    _need(all(type(x) is bool for x in session.values()), f"{where}: non-boolean session observation")
    for group, scalars, vectors in (
        ("admission", "active closed fault", {"deferred": 6}),
        ("barrier", "armed fault prepared released request", {"parked": 8, "ready": 8, "drained": 5}),
    ):
        obj = s[group]
        _keys(obj, scalars + " " + " ".join(vectors), f"{where}.{group}")
        _need(all(_u32(obj[k]) for k in scalars.split()), f"{where}.{group}: invalid scalar word")
        for key, width in vectors.items():
            v = obj[key]
            _need(type(v) is list and len(v) == width and all(_u32(w) for w in v),
                  f"{where}.{group}.{key}: invalid vector")


def _timeline(g, wire_sha):
    _need(type(g) is dict and g.get("wire") == wire_sha, "owner/wire digest mismatch")
    for key, expected in OWNER_ID.items():
        got = g.get(key)
        _need(type(got) is type(expected) and got == expected, f"owner identity/observer mismatch: {key}")
    anchors, changes = g.get("anchors"), g.get("changes")
    labels = [f"{n}.{phase}" for n in range(1, N + 1) for phase in ("before", "after")]
    slots = {tag: i for i, tag in enumerate(labels)}
    _need(type(anchors) is dict and "1" in anchors and "10" in anchors and type(changes) is list,
          "missing selected sparse owner evidence (requires at least anchors 1 and 10)")
    for serial, row in anchors.items():
        _need(serial + ".before" in slots, f"unsupported anchor serial {serial!r}")
        _keys(row, "before after seq_before seq_after", f"anchor {serial}")
        for phase in ("before", "after"):
            _sample(row[phase], f"anchor {serial}.{phase}")
            _words(row["seq_" + phase], "control setup", f"anchor {serial}.seq_{phase}")
    _sample(g.get("terminal"), "terminal")
    _words(g.get("terminal_sequences"), "control setup", "terminal_sequences")
    _need(g["terminal_sequences"] == {"control": 333, "setup": 333}, "wrong selected terminal sequences")
    updates, last = {}, -1
    for change in changes:
        _keys(change, "at observed", "owner change")
        tag = change["at"]
        _need(type(tag) is str and tag in slots and slots[tag] > last,
              f"invalid, duplicate or out-of-order owner change: {tag!r}")
        last = slots[tag]
        _sample(change["observed"], tag)
        updates[tag] = change["observed"]
    state, basis = anchors["1"]["before"], "1.before (seed anchor)"
    points = {}
    for tag in labels:
        serial, phase = tag.split(".")
        if tag in updates:
            state, basis = updates[tag], tag + " (change)"
        anchored = serial in anchors
        if anchored:
            _need(state == anchors[serial][phase], f"{tag}: sparse state disagrees with anchor")
        points[tag] = Point(state, basis, anchored)
    _need(state == g["terminal"], "last reconstructed sample disagrees with terminal")
    return points


def _mask(words, epoch):
    return sum(1 << i for i, w in enumerate(words) if epoch and w == epoch)


def _reply_snapshot(n, r, b):
    epoch = b["request"]
    expected = {"epoch": epoch, "parked_mask": _mask(b["parked"], epoch),
                "ready_mask": _mask(b["ready"], epoch), "drain_mask": _mask(b["drained"], epoch),
                "released": b["released"], "armed": b["armed"]}
    for key, value in expected.items():
        _need(getattr(r, key) == value, f"#{n}: reply {key} disagrees with after owner words")


def _callback(pair, pre, post, *, allow_park_progress=False):
    """Check successful effects after envelope/session validation; no state mutation."""
    n, q, r, _ = pair
    b, B = pre["barrier"], post["barrier"]
    a, A = pre["admission"], post["admission"]
    e, closed = b["request"], a["closed"]
    _need(e != 0 and b["fault"] == a["fault"] == 0, f"#{n}: not a healthy live generation")
    if q.operation in (BIND, STOP):
        _need(q.epoch == e, f"#{n}: stale request epoch")
    if q.operation == BIND:
        _need(a["active"] == 0, f"#{n}: successful bind with active admission")
    want_epoch, want_closed, effect = e, closed, "snapshot-only"
    if q.operation == BIND:
        effect = "bind-session"
    elif q.operation == STOP:
        want_closed = 1
        # The branch is on released vs request, not on active count or closed alone.
        if b["released"] != e and closed == 1:
            effect = "idempotent-stop-already-closed"
        elif (closed == 0 and b["released"] == b["prepared"] == b["armed"] == b["ready"][0] == e):
            _need(e < U32_MAX, f"#{n}: successful STOP cannot wrap the generation")
            want_epoch, effect = e + 1, "first-close-running-epoch"
        else:
            raise EvidenceError(f"#{n}: STOP pre-state outside the two supported cases")
    _need(A["closed"] == want_closed and B["request"] == want_epoch,
          f"#{n}: incorrect closed/request transition ({effect})")
    for key in ("active", "deferred", "fault"):
        _need(A[key] == a[key], f"#{n}: unsupported admission {key} change")
    for key in ("released", "armed", "prepared", "fault", "ready", "drained"):
        _need(B[key] == b[key], f"#{n}: unsupported barrier {key} change")
    progress = []
    for hart, (old, new) in enumerate(zip(b["parked"], B["parked"])):
        if old != new:
            _need(allow_park_progress and B["released"] != want_epoch and old < new == want_epoch,
                  f"#{n}: unsupported parked[{hart}] change")
            progress.append(hart)
    _reply_snapshot(n, r, B)
    return {"effect": effect, "compatible_worker_park_progress_not_attributed_to_control": progress,
            "closed_active_zero_at_both_samples": closed == A["closed"] == 1 and a["active"] == 0}


def _predicate(b, epoch):
    # s4 on one static copy, NOT a trace of native predicate loads or a hardware witness.
    stopped = epoch != 0 and b["fault"] == 0 and b["request"] == epoch != b["released"]
    parked = stopped and all(w == epoch for w in b["parked"])
    tested = []
    reclaimable = parked
    if parked:
        for domain, word in zip(DOMAINS, b["drained"]):
            tested.append(domain)
            if word != epoch:
                reclaimable = False
                break
    return {"epoch_argument": epoch, "workers_parked_by_words": parked,
            "drain_fields_reached_by_model": tested, "reclaimable_by_words": reclaimable}


def _selected_state(s, label, bound):
    b, a, x = s["barrier"], s["admission"], s["session"]
    _need(b["request"] == 1 and all(b[k] == 0 for k in ("released", "armed", "prepared", "fault"))
          and b["ready"] == [0] * 8 and all(w in (0, 1) for w in b["parked"]),
          f"{label}: not the selected cold epoch1 barrier")
    _need(b["drained"] == [0] * len(DOMAINS), f"{label}: unexpected selected drain word")
    _need(a == {"closed": 1, "active": 0, "fault": 0, "deferred": [0] * 6},
          f"{label}: not the selected closed admission state")
    _need(x["boot_nonzero"] and x["admission_nonce_match"] and x["nonce_nonzero"] == bound,
          f"{label}: owner session flags disagree with binding lineage")


def _wire_view(packet):
    # Keep field observations separate from findings; no need to publish identity values.
    fields = packet._asdict()
    return {k: v for k, v in fields.items() if k not in ("boot_lo", "boot_hi", "nonce_lo", "nonce_hi")}


def _analyze(rows, owner, wire_sha):
    """Structural and semantic core. Only check_selected establishes the raw allowlist."""
    pairs, counts = _wire(rows)
    points = _timeline(owner, wire_sha)
    lineage = _lineage(pairs.values())
    anchors = owner["anchors"]
    observations, findings = [], {}
    prev = None
    for n, pair in pairs.items():
        _, q, r, flags = pair
        window = {}
        for phase in ("before", "after"):
            label = f"{n}.{phase}"
            p = points[label]
            bound = q.operation in (STOP, STATUS) or (q.operation == BIND and phase == "after")
            _selected_state(p.state, label, bound)
            window[phase] = {k: p.state[k] for k in ("admission", "barrier", "session")}
            window[phase].update(basis=p.basis, anchor_checked=p.anchor_checked)
        if q.operation == DISCOVER:
            _need(all(window[k]["barrier"]["parked"] == [0] * 8 for k in window),
                  "#1: differing initial discovery park words")
        effect = _callback(pair, window["before"], window["after"], allow_park_progress=True)
        if q.operation == STOP:
            _need(effect["effect"] == "idempotent-stop-already-closed", "not the selected STOP case")
        anchor = anchors.get(str(n))
        seq = None
        if anchor is not None:
            seq = {k: anchor[k] for k in ("seq_before", "seq_after")}
            sb, sa = (seq[k]["control"] for k in ("seq_before", "seq_after"))
            if q.operation == DISCOVER:
                _need(sb == sa == 0, "#1: DISCOVER consumed a control sequence")
            else:
                _need(sb < q.sequence == sa, f"#{n}: control sequence anchor disagrees with reply")
                if prev is not None and prev.serial == n - 1:
                    _need(sb == prev.request.sequence, f"#{n}: adjacent control sequence anchor mismatch")
        prev = pair
        observations.append({"serial": n, "operation": OPS[q.operation],
                             "request": _wire_view(q), "reply": _wire_view(r), "outgoing_flags": flags,
                             "owner": window, "direct_owner_sequences": seq})
        findings[str(n)] = {**effect, **_predicate(window["after"]["barrier"], r.epoch)}
    # Preserve the distinct input cases in s6 without claiming its native execution evidence.
    predicates = {}
    for name, label, arg, expect_parked in (
        ("first-discovery", "1.after", 1, False), ("first-status", "10.after", 1, True),
        ("terminal", "339.after", 1, True), ("terminal-stale-argument", "339.after", 2, False),
    ):
        p = _predicate(points[label].state["barrier"], arg)
        _need(p["workers_parked_by_words"] == expect_parked and not p["reclaimable_by_words"] and
              p["drain_fields_reached_by_model"] == (["INGRESS"] if expect_parked else []),
              f"{name}: unexpected static barrier predicate case")
        if expect_parked:
            _need(points[label].state["barrier"]["drained"][0] == 0, f"{name}: nonzero ingress word")
        predicates[name] = {"sample": label, **p}
    return {"coverage": {"envelope_counts": counts, "semantic_v2_serials": list(pairs),
                         "envelope_only_rows": N - len(pairs)},
            "observations": observations, "control_checks": findings, "lineage_checks": lineage,
            "static_predicate_cases": predicates, "drain_word_order": list(DOMAINS),
            "physical_drain_verified": False, "reclaim_or_restart_authorized": False}


def check_selected(wire_raw, owner_raw):
    """Validate the original raw transcript and one matching selected owner JSON document."""
    wire_sha = sha256(wire_raw).hexdigest()
    _need(wire_sha == WIRE_SHA, "raw transcript SHA-256 not on the selected allowlist")
    owner = _json(owner_raw, "owner")
    report = _analyze(_json(wire_raw, "wire"), owner, wire_sha)
    report["provenance"] = {"wire_sha256": wire_sha, "owner_report_sha256": sha256(owner_raw).hexdigest(),
                            "owner_code_label": owner["code"], "owner_gate_elf_label": owner["gate_elf"],
                            "incoming_mailbox_function_from_s5_s7": 0,
                            "incoming_flags_from_s5_s7": 1}
    report["limits"] = [
        "One recorded offline owner stream. Metadata and sparse consistency are checked; the owner file is not attested.",
        "Callback endpoints only, not individual writes, continuous exclusion, or native predicate execution. "
        "The source window excludes pre-wire execution and hooks in isolated accelerated RRO slices.",
        "Successful mailbox return, closed admission, zero active, and parked workers do not witness external drain. "
        "No physical completion, reclaim, release, restart, or actuation is checked or authorized.",
        "First close on a running epoch is modeled only, not an observed selected event.",
    ]
    return report


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--wire", required=True, type=Path, help="original trial-01 wire.json")
    p.add_argument("--owner", required=True, type=Path, help="selected GATE_OWNER.json")
    args = p.parse_args(argv)
    try:
        _need(args.wire.is_file() and args.owner.is_file(), "inputs must be existing regular files")
        report = check_selected(args.wire.read_bytes(), args.owner.read_bytes())
    except (EvidenceError, OSError) as exc:
        print(f"STOP evidence rejected: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
