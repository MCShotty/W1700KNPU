#!/usr/bin/env python3
"""Offline packet and callback-trace discrimination. No device or image loader."""
import argparse
from collections import Counter
from dataclasses import dataclass
import json
import struct
import sys
from typing import Optional

UNKNOWN, OBSERVED = "unknown", "observed"
OPS = {0: "DISCOVER", 1: "BIND", 2: "STOP", 3: "STATUS"}
NQC2 = int.from_bytes(b"NQC2", "little")
V2_BYTES = 80  # s7/s8; field indexes below come from an explicit layout, not s7


@dataclass(frozen=True)
class Access:
    pc: int
    address: int
    size: int
    value: Optional[int] = None


# s2: selector 4, in execution order, NOT the SET entry or the indirect jump.
SET4 = (Access(0x8400E232, 0x3E9046F5, 1, 1),
        Access(0x8400E23A, 0x3E9046EC, 4, 0),
        Access(0x8400E242, 0x3E9046F0, 4, 0),
        Access(0x8400E24A, 0x3E9046F9, 1, 0),
        Access(0x8400E256, 0x3E9046F8, 1, 0),
        Access(0x8400E25E, 0x3E9046FA, 1, 0))
# s3: order is f7, e8, f6; the branch does not read the stop byte.
GET3 = (Access(0x8400D81A, 0x3E9046F7, 1),
        Access(0x8400D81E, 0x3E9046E8, 4),
        Access(0x8400D824, 0x3E9046F6, 1))
OTHER_SET = {"SET0-fill": {0x8400E11C}, "SET1-publish": {0x8400E14C},
             "SET2-init": {0x8400E178, 0x8400E180}, "SET3-reset-slots": {0x8400E20C},
             "SET6-reset-ids": {0x8400E0AE, 0x8400E0B2, 0x8400E0BC},
             "SET7-restart": {0x8400E0C4, 0x8400E0CE}}
# s4, not the different 0x8400cb0e worker in s5.
WORKER_CHECK = Access(0x8400C9FA, 0x3E9046EC, 4)
WORKER_PASS = 0x8400C9FE
WORKER_LOOP = {0x8400CA72, 0x8400CA88, 0x8400CAB8, 0x8400CAE8, 0x8400CB0C}
WORKER_STORES = (Access(0x8400CA9E, 0x3E904580, 4),
                 Access(0x8400CACE, 0x3E902AC8, 4),
                 Access(0x8400CAFE, 0x3E904598, 4))


def word(x):
    try:
        if isinstance(x, str):
            x = int(x, 0)
    except ValueError:
        raise ValueError("expected an unsigned integer") from None
    if type(x) is not int or not 0 <= x <= 0xFFFFFFFF:
        raise ValueError("expected a uint32")
    return x


def optional_word(x):
    return None if x is None else word(x)


def packet(x):
    if not isinstance(x, str):
        raise ValueError("expected hex packet text")
    try:
        return bytes.fromhex(x)
    except ValueError:
        raise ValueError("invalid packet hex") from None


V2_FIELDS = frozenset(("header", "api", "magic", "version", "bytes", "operation",
                       "nonce_lo", "nonce_hi", "boot_lo", "boot_hi", "sequence",
                       "reserved", "status"))


class Layout:
    """Word indexes and constants from a qualified external schema (not an image)."""
    def __init__(self, spec):
        self.words = {k: word(v) for k, v in spec["words"].items()}
        if (self.words.keys() != V2_FIELDS or len(set(self.words.values())) != len(V2_FIELDS)
                or max(self.words.values()) >= V2_BYTES // 4):
            raise ValueError("invalid or incomplete control-v2 word layout")
        self.header, self.api, self.version = (word(spec[k]) for k in ("header", "api", "version"))
        self.reply_magic, self.ok = (word(spec[k]) for k in ("reply_magic", "ok_status"))
        if self.reply_magic == NQC2:
            raise ValueError("V2 reply magic must differ from NQC2 request magic")
        # No build-specific bridge PC is known from this catalogue.
        self.bridge = optional_word(spec.get("bridge_pc"))

    def read(self, data):
        v = struct.unpack("<20I", data)
        return {k: v[i] for k, i in self.words.items()}


def decode(data, byte_count, flags, layout=None):
    """Recognize supported envelope shapes, never infer a reached path here."""
    head = struct.unpack_from("<I", data)[0] if len(data) >= 4 else None
    fam = {1: "0x1x", 3: "0x3x"}.get(head >> 4) if head is not None else None
    wire = {"class": UNKNOWN, "header": head, "family_hint": fam,
            "low_nibble": head & 15 if fam else None}
    if byte_count != len(data) or flags not in (0, 1):
        wire["class"] = "unsupported-transport-envelope"
        return wire, None
    if layout and len(data) == V2_BYTES:
        p = layout.read(data)
        if (p["header"], p["api"], p["magic"]) == (layout.header, layout.api, NQC2):
            op = p["operation"]
            wire.update({"class": "control-v2", "opcode": op,
                         "operation": OPS.get(op, "UNSUPPORTED")})
            return wire, p
    word1 = struct.unpack_from("<I", data, 4)[0] if len(data) >= 8 else None
    if len(data) == 24 and word1 == 24 and head in (0x12, 0x14):
        wire["class"] = "retail-set4" if head == 0x14 else "retail-set2"
    elif len(data) == 12 and (head, word1) == (0x33, 0):
        wire["class"] = "retail-get3"
    elif len(data) == 64 and struct.unpack_from("<5I", data) == (0x3F, 0, 0x3143514E, 1, 64):
        wire["class"] = "retail-get15-probe"  # s6, NQC1 prefix, NOT NQC2
    elif len(data) == V2_BYTES and struct.unpack_from("<I", data, 8)[0] == NQC2:
        wire["class"] = "nqc2-prefix-only"  # candidate; no field-layout or gate claim
    return wire, None


def pair(p, key):
    return p[key + "_lo"], p[key + "_hi"]


def state_pair(state, key):
    lo, hi = state[key]
    return word(lo), word(hi)


def predict_gate(p, layout, pre):
    """s8 dispatch_gate model. Predicts the bridge operation, never its execution.

    Does not predict the downstream admission/barrier return or update live state.
    """
    if p is None:
        return None
    op, seq, nonce, boot = p["operation"], p["sequence"], pair(p, "nonce"), pair(p, "boot")
    last, reserved = None, False
    if pre is not None:
        last = word(pre["last_sequence"])
        local_boot = state_pair(pre, "boot")
        session = state_pair(pre, "session_nonce")
        bound = state_pair(pre, "admission_nonce")
    status = "OK"
    if p["version"] != layout.version or p["bytes"] != V2_BYTES or p["reserved"] or not seq or not any(nonce):
        status = "BAD_MESSAGE"
    elif pre is None:
        status = UNKNOWN
    elif not any(local_boot):
        status = "FAULT"
    elif op == 0:
        if any(boot):
            status = "BAD_BOOT"
    elif op not in OPS:
        status = "UNSUPPORTED"
    elif boot != local_boot:
        status = "BAD_BOOT"
    elif any(session) and session != nonce:
        status = "BAD_SESSION"
    elif not any(session):
        if op != 1:
            status = "BAD_SESSION"
        else:
            session, reserved = nonce, True
    if status == "OK" and op != 0:
        if seq <= last:
            status = "REPLAY"
        else:
            last = seq  # consumed before the admission-nonce check
            if op != 1 and session != bound:
                status = "BAD_SESSION"
    if status == "OK" and op == 1:
        bind_status = optional_word(pre.get("bind_status"))
        if bind_status is None:
            status = UNKNOWN
        elif bind_status != layout.ok:
            status = "BIND_GATE_REJECT"
    effective = None if status == UNKNOWN else (op if status == "OK" and op != 0 else 3)
    return {"status": status, "effective_operation": effective,
            "last_sequence_after_model": last, "session_reserved_by_model": reserved}


def decode_reply(kind, data, p, layout):
    if data is None:
        return None
    if kind == "retail-get3" and len(data) == 12:
        h, api, value = struct.unpack("<3I", data)
        if (h, api) == (0x33, 0):
            return {"class": kind, "word2": value}
    if p is not None and len(data) == V2_BYTES:
        q = layout.read(data)
        if ((q["header"], q["api"], q["magic"], q["version"], q["bytes"], q["reserved"])
                == (layout.header, layout.api, layout.reply_magic, layout.version, V2_BYTES, 0)
                and all(q[k] == p[k] for k in ("operation", "sequence", "nonce_lo", "nonce_hi"))):
            ok = q["status"] == layout.ok
            # Rejected calls can report the actual local boot instead of the request boot.
            if not ok or (any(pair(q, "boot")) and (q["operation"] == 0 or pair(q, "boot") == pair(p, "boot"))):
                return {"class": kind, "opcode": q["operation"], "status": q["status"], "reported_ok": ok}
    return {"class": UNKNOWN}


@dataclass(frozen=True)
class Event:
    t: int
    kind: str
    pc: Optional[int]
    address: Optional[int] = None
    size: Optional[int] = None
    value: Optional[int] = None
    operation: Optional[int] = None


@dataclass(frozen=True)
class Trace:
    hart: Optional[int] = None
    begin: Optional[int] = None
    end: Optional[int] = None
    events: tuple = ()


def read_trace(block, serial=None):
    if block is None:
        return Trace()
    hart = word(block["hart"])
    begin, end = optional_word(block.get("begin")), optional_word(block.get("end"))
    if (begin is None) != (end is None) or (begin is not None and begin >= end):
        raise ValueError("invalid callback trace bounds")
    out = []
    for row in block["events"]:
        t, kind, pc = word(row["t"]), row["kind"], optional_word(row.get("pc"))
        if ((out and t <= out[-1].t) or (begin is not None and not begin < t < end)
                or ("hart" in row and word(row["hart"]) != hart)
                or ("serial" in row and word(row["serial"]) != serial)):
            raise ValueError("unsorted event or event outside its declared callback/context")
        if kind in ("read", "write"):
            a, n, v = word(row["address"]), word(row["size"]), optional_word(row.get("value"))
            if n not in (1, 2, 4) or a + n > 1 << 32 or (v is not None and v >= 1 << (8 * n)):
                raise ValueError("invalid RV32 access observation")
            out.append(Event(t, kind, pc, a, n, v))
        elif kind in ("pc", "control-call"):
            op = optional_word(row.get("operation")) if kind == "control-call" else None
            out.append(Event(t, kind, pc, operation=op))
        else:
            raise ValueError("unsupported trace event kind")
    return Trace(hart, begin, end, tuple(out))


def fits(e, site):
    return ((e.address, e.size) == (site.address, site.size)
            and (site.value is None or e.value == site.value))


def hex_pcs(pcs):
    return [hex(p) for p in pcs]


def accesses(events, sites, kind):
    """Exactly ordered accesses in ONE attributed callback; never stitch calls."""
    by_pc = {s.pc: s for s in sites}
    hits, bad = [], []
    pc_less, value_less = 0, 0
    for e in events:
        if e.kind != kind:
            continue
        if e.pc is None:
            pc_less += any(fits(e, s) for s in sites)
        elif e.pc in by_pc:
            s = by_pc[e.pc]
            if fits(e, s):
                hits.append(e)
            elif (e.address, e.size) == (s.address, s.size) and e.value is None:
                value_less += 1
            else:
                bad.append(e.pc)
    pcs = [e.pc for e in hits]
    order = [list(by_pc).index(pc) for pc in pcs]
    state = UNKNOWN
    if bad or any(a >= b for a, b in zip(order, order[1:])):
        state = "inconsistent"
    elif pcs == list(by_pc) and value_less == 0:
        state = OBSERVED
    return ({"ordered": state, "matched_pcs": hex_pcs(pcs),
             "matching_tuples_without_pc": pc_less, "missing_store_values": value_less,
             "conflicting_pcs": hex_pcs(bad)}, hits)


def trace_report(trace, layout):
    events = trace.events
    pcs = {e.pc for e in events if e.pc is not None}
    core, _ = accesses(events, SET4[:3], "write")
    stores, _ = accesses(events, SET4, "write")
    reads, samples = accesses(events, GET3, "read")
    snapshot = None
    if reads["ordered"] == OBSERVED and all(e.value is not None for e in samples):
        f7, e8, f6 = (e.value for e in samples)
        snapshot = e8 | int(f7 == 0 or f6 == 0)
    set_pcs = pcs & ({s.pc for s in SET4} | {0x8400E220, 0x8400E228, 0x8400E264})
    get_pcs = pcs & ({s.pc for s in GET3} | {0x8400D80E, 0x8400D834})
    bridge = layout.bridge if layout else None
    ops = [e.operation for e in events if e.kind == "control-call" and bridge is not None
           and e.pc == bridge and e.operation is not None]
    return {"pc_samples": sum(e.pc is not None for e in events),
            "events_without_pc": sum(e.pc is None for e in events),
            "shared_entries": hex_pcs(sorted(pcs & {0x8400E084, 0x8400D7CA})),
            "other_set_landmarks": {k: hex_pcs(sorted(pcs & v)) for k, v in OTHER_SET.items() if pcs & v},
            "set4_arm_pcs": hex_pcs(sorted(set_pcs)), "set4_arm": OBSERVED if set_pcs else UNKNOWN,
            "stop_enable_stores": core, "set4_all_stores": stores,
            "get3_arm_pcs": hex_pcs(sorted(get_pcs)), "get3_arm": OBSERVED if get_pcs else UNKNOWN,
            "get3_reads": reads, "get3_snapshot": snapshot,
            "profiled_bridge_operations": ops, "profiled_stop_bridge": OBSERVED if 2 in ops else UNKNOWN}


def exchange(row, layout):
    serial = word(row["serial"])
    flags, done = word(row["request_flags"]), optional_word(row.get("returned_flags"))
    wire, p = decode(packet(row["request_hex"]), word(row["byte_count"]), flags, layout)
    transport = {(1, 7): "wait-done-flag", (0, 6): "nowait-done-flag"}.get((flags, done), UNKNOWN)
    trace = read_trace(row.get("trace"), serial)
    result = trace_report(trace, layout)
    reply = decode_reply(wire["class"], None if row.get("reply_hex") is None else packet(row["reply_hex"]), p, layout)
    native_value = result["get3_snapshot"]
    reply_value = reply.get("word2") if reply else None
    comparison = UNKNOWN if native_value is None or reply_value is None else (
        "agrees" if native_value == reply_value else "differs")
    report = {"serial": serial, "wire": wire, "function_from_request_flags": flags >> 11,
              "transport_observation": transport, "captured_reply": reply,
              "v2_gate_model": predict_gate(p, layout, row.get("gate_pre")),
              "get3_reply_vs_reads": comparison, "trace": result}
    return report, trace


def continuation(rows, workers):
    """Positive landmarks only, not a proof of no intervening external activity."""
    if any(t.begin is None for _, t in rows):
        return []
    rows = sorted(rows, key=lambda r: r[1].begin)
    if any(a[1].end > b[1].begin for a, b in zip(rows, rows[1:])):
        return []
    out = []
    for i, ((stop, st), (get, gt)) in enumerate(zip(rows, rows[1:])):
        if not (stop["wire"]["class"] == "retail-set4"
                and stop["trace"]["stop_enable_stores"]["ordered"] == OBSERVED
                and get["wire"]["class"] == "retail-get3"
                and get["trace"]["get3_snapshot"] == 0 and get["get3_reply_vs_reads"] == "agrees"
                and get["transport_observation"] == "wait-done-flag"):
            continue
        next_begin = rows[i + 2][1].begin if i + 2 < len(rows) else None
        for activation, worker in workers:
            check, fallthrough, after, stores = None, None, None, []
            for e in worker.events:
                if e.t < st.begin:
                    if e.kind == "read" and e.pc == WORKER_CHECK.pc and fits(e, WORKER_CHECK):
                        check = e if e.value else None
                    if e.kind == "pc" and e.pc == WORKER_PASS and check is not None:
                        fallthrough = (check, e)
                if e.t > gt.end and (next_begin is None or e.t < next_begin):
                    store = e.kind == "write" and any(e.pc == s.pc and fits(e, s) for s in WORKER_STORES)
                    if store:
                        stores.append(e)
                    if after is None and (store or (e.kind == "pc" and e.pc in WORKER_LOOP)):
                        after = e
            if fallthrough is not None and after is not None:
                check, hit = fallthrough
                out.append({"worker": activation, "hart": worker.hart,
                            "stop_serial": stop["serial"], "get_serial": get["serial"],
                            "initial_enable_read_t": check.t, "startup_fallthrough_t": hit.t,
                            "post_get_pc": hex(after.pc), "post_get_t": after.t,
                            "post_get_write_pcs": hex_pcs(e.pc for e in stores)})
    return out


def analyze(doc):
    layout = Layout(doc["control_layout"]) if doc.get("control_layout") is not None else None
    rows = [exchange(row, layout) for row in doc["exchanges"]]
    workers = [(r["activation"], read_trace(r)) for r in doc.get("workers", [])]
    if any(not isinstance(name, str) or not name for name, _ in workers):
        raise ValueError("worker activation must be a nonempty label")
    serials = [r["serial"] for r, _ in rows]
    times = [e.t for _, t in rows + workers for e in t.events]
    activations = [(name, t.hart) for name, t in workers]
    if (len(set(serials)) != len(serials) or len(set(times)) != len(times)
            or len(set(activations)) != len(activations)):
        raise ValueError("duplicate serial, event ordinal, or worker activation")
    reports = [r for r, _ in rows]
    hits = continuation(rows, workers)
    return {"exchanges": reports,
            "coverage": {"wire_classes": dict(Counter(r["wire"]["class"] for r in reports)),
                         "callbacks_with_any_pc": sum(r["trace"]["pc_samples"] > 0 for r in reports),
                         "callback_events_without_pc": sum(r["trace"]["events_without_pc"] for r in reports),
                         "ordered_stop_enable_stores": sum(r["trace"]["stop_enable_stores"]["ordered"] == OBSERVED for r in reports),
                         "ordered_get3_reads": sum(r["trace"]["get3_reads"]["ordered"] == OBSERVED for r in reports),
                         "profiled_stop_bridge": sum(r["trace"]["profiled_stop_bridge"] == OBSERVED for r in reports)},
            "old_worker_continuation": OBSERVED if hits else UNKNOWN, "worker_witnesses": hits,
            "device_quiescence": "not-established"}


def summarize_wire(w):
    """Summarize s7's aggregate format; it provides no per-callback PCs."""
    classes, coverage = w["classes"], w["coverage"]
    names = {"legacy-12": "native-bootstrap", "api1-NCS2": "cold-setup",
             "api2-NRQ1": "rro", "control-v2": "control-v2"}
    n = sum(word(v) for v in classes.values())
    pairs = sorted(w["control_pairs"], key=lambda r: word(r["serial"]))
    for p in pairs:
        if (p["class"] != "control-v2" or word(p["bytes"]) != V2_BYTES
                or OPS.get(word(p["opcode"])) != p["operation"] or p["operation"] not in OPS.values()):
            raise ValueError("unrecognized control pair")
    if (classes.keys() != names.keys() or coverage != {v: classes[k] for k, v in names.items()}
            or n != sum(word(v) for v in w["outgoing_flags"].values())
            or classes["control-v2"] != len(pairs) or len({word(p["serial"]) for p in pairs}) != len(pairs)
            or Counter(p["operation"] for p in pairs) != w["control_operations"]
            or sum(word(v) for v in w["bootstrap_headers"].values()) != classes["legacy-12"]):
        raise ValueError("inconsistent wire-summary counts")
    adjacent = {word(p["serial"]) + d for p in pairs if p["operation"] == "STOP" for d in (-1, 0, 1)}
    fields = ("serial", "opcode", "operation", "sequence", "request_epoch", "reply_epoch")
    return {"exchanges": n, "classes": classes, "envelope_coverage": coverage,
            "bootstrap_headers_only": w["bootstrap_headers"], "input_flags": word(w["transport"]["input_flags"]),
            "outgoing_flags": w["outgoing_flags"], "control_operations": w["control_operations"],
            "stop_and_adjacent_control": [{k: p[k] for k in fields} for p in pairs if word(p["serial"]) in adjacent],
            "unmodeled_non_control_rows": word(w["unmodeled_non_control_rows"]),
            "callback_pc_coverage": UNKNOWN, "device_quiescence": "not-established"}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("file", nargs="?", default="-", help="trace JSON, or - for stdin")
    cli.add_argument("--wire-summary", action="store_true", help="read the s7 aggregate JSON instead")
    args = cli.parse_args()
    try:
        if args.file == "-":
            doc = json.load(sys.stdin)
        else:
            with open(args.file, encoding="utf-8") as source:
                doc = json.load(source)
        result = summarize_wire(doc) if args.wire_summary else analyze(doc)
    except (ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
        cli.error(f"unsupported input: {exc}")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
