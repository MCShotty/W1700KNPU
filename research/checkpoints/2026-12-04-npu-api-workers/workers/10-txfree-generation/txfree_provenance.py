#!/usr/bin/env python3
"""Offline TX7 evidence verifier. No device, queue, IDR or DMA operations."""
import argparse
import json
from pathlib import Path
import re
import struct

U32 = (1 << 32) - 1
U64 = (1 << 64) - 1
SCOPE = ("run", "idr", "token")
NON_COMPLETIONS = {
    "txdone-setup", "cold-slot", "firmware-rx-source-return", "doorbell",
    "irq", "napi-complete", "status", "scheduler-return",
}


class Evidence(Exception):
    def __init__(self, classification, reason):
        super().__init__(reason)
        self.classification = classification


def gap(reason):
    raise Evidence("insufficient", reason)


def require(ok, reason):
    if not ok:
        raise Evidence("conflicting", reason)


def field(row, key, *, nullable=False):
    if row is None:
        gap("missing " + key)
    require(type(row) is dict, "expected an object containing " + key)
    if key not in row or (row[key] is None and not nullable):
        gap("missing " + key)
    return row[key]


def uint(row, key, hi=U64, lo=0):
    v = field(row, key)
    require(type(v) is int and lo <= v <= hi, "invalid " + key)
    return v


def address(row, key, hi=U64, lo=1):
    v = field(row, key)
    if type(v) is str and re.fullmatch(r"0x[0-9a-fA-F]{1,16}", v):
        v = int(v, 16)
    require(type(v) is int and lo <= v <= hi, "invalid " + key)
    return v


def text(row, key):
    v = field(row, key)
    require(type(v) is str and bool(v.strip()), "invalid " + key)
    return v


def array(row, key):
    v = field(row, key)
    require(type(v) is list, "invalid " + key)
    return v


def assess(check, *args):
    try:
        return {"classification": "observed", **check(*args)}
    except Evidence as exc:
        return {"classification": exc.classification, "reason": str(exc)}


def setup(row):
    """s1: consume delivered_calls, not attempted host_messages or host errno."""
    calls = {}
    for pos, call in enumerate(array(row, "delivered_calls")):
        api, sel = uint(call, "api", U32), uint(call, "selector", U32)
        require((api, sel) in {(22, 0), (0, 10), (1, 10)} and api not in calls,
                "unknown or repeated setup callback")
        calls[api] = (pos, call)
        if api != 1:
            raw = address(call, "value", U32, lo=0)
            stored = (raw & 0x3fffffff) | 0x40000000 if api == 22 else raw
            require(uint(call, "exact_write_bytes", U32) == 4 and
                    address(call, "stored", U32, lo=0) == stored,
                    "native pointer store differs")
            name = "firmware_ring_pointer" if api == 22 else "pcie_pointer"
            require(address(row, name, U32, lo=0) == stored, "pointer readback differs")
    if 22 not in calls or 1 not in calls:
        gap("SET22 or completed API1 callback not observed")
    pos, done = calls[1]
    count = uint(done, "value", U32)
    backing = uint(row, "backing_bytes", U32)
    require(calls[22][0] < pos and count == 512 and
            uint(done, "descriptor_write_bytes", U32) == 16 * count and
            uint(done, "descriptor_allocated_bytes", U32) == backing >= 16 * count,
            "setup order, count or logical extent differs")
    require(uint(done, "callback_result", U32) == 1 and uint(row, "ready", 1) == 1 and
            uint(row, "active_retained", U32) == 1 and field(row, "stopped", nullable=True) is None,
            "API1 setup receipt is inconsistent")
    return {"reason": "native ring initialization, not a runtime return", "slots": count}


def hex_bytes(row, key, size):
    v = text(row, key)
    require(len(v) == 2 * size and re.fullmatch(r"[0-9a-fA-F]+", v), "invalid " + key)
    return bytes.fromhex(v)


def cold_slot(row):
    """s2: validate one cold TXDONE RX-buffer slot and its separate ID halfword."""
    index = uint(row, "index", 511)
    packet_id, = struct.unpack("<H", hex_bytes(row, "id_le", 2))
    require(address(row, "id_address", U32) == 0x3e8adc70 + 2 * index,
            "ID is not from the firmware slot's sidecar")
    packet = address(row, "packet_base", U32) + packet_id * uint(row, "packet_stride", U32, lo=1)
    require(packet <= U32, "packet address outside projected u32 range")
    expected = ((packet & 0x3fffffff) + 0x80000080, 0x07000100, 0, 0)
    require(struct.unpack("<4I", hex_bytes(row, "slot_le", 16)) == expected,
            "cold descriptor does not match the firmware packet ID")
    return {"reason": "firmware packet-pool ID, not a Linux TX token", "packet_id": packet_id}


def rx_return(row):
    """s7: validate the documented publication/free-list order projection."""
    lane, outcome = text(row, "lane"), text(row, "outcome")
    require(lane in {"RX0", "RX1"}, "not a firmware RX lane")
    if outcome == "delivered":
        expected = ["copy-complete", "extra-info", "fence", "owner", "fence",
                    "producer", "source-id-return"]
    elif outcome == "primary-busy-drop":
        require(lane == "RX1", "primary RX0 busy is not the RX1 source-return path")
        expected = ["source-id-return"]
    else:
        gap("no supported firmware source-ID return observation")
    require(array(row, "stages") == expected, "RX source-return order differs")
    return {"reason": "firmware RX source returned, not Linux TX completion"}


def identity(row, *, full=False):
    out = dict(run=text(row, "run"), idr=address(row, "idr"), token=uint(row, "token", U32),
               lane=text(row, "lane"), queue=address(row, "queue"), txwi=address(row, "txwi"),
               desc_dma=address(row, "desc_dma"), addr_word=address(row, "addr_word", U32, lo=0))
    if full:
        out["payload_dma"] = address(row, "payload_dma")
    return out


def pending(row):
    """s4/s5: a local IDR/queue snapshot, not an allocation history."""
    own = identity(field(row, "owner"))
    require((own["lane"], own["token"]) == ("TX1", 8192), "not selected TX1/token 8192")
    require(address(row, "idr_find", lo=0) == own["txwi"] and uint(row, "token_count", 0xffff) == 1,
            "IDR lookup/count do not show the selected owner")
    require(address(row, "txwi_addr_word", U32, lo=0) == own["addr_word"],
            "TXWI and descriptor address words differ")
    # Equality of compared byte-window digests is evidence of content, not lifetime.
    arm = hex_bytes(row, "arm_descriptor_sha256", 32)
    rv = hex_bytes(row, "rv_descriptor_sha256", 32)
    require(arm == rv, "ARM/RV descriptor digests differ")
    require(tuple(uint(row, k, U32) for k in ("head", "tail", "queued")) == (1, 0, 1),
            "not the selected pending queue shape")
    producer, consumer = uint(row, "producer", U32), uint(row, "consumer", U32)
    require(producer in (0, 1) and consumer == 0, "not the selected provider indices")
    return {"reason": "pending IDR owner, not a device return", "provider_published": producer == 1}


def optional_seq(row, name):
    if field(row, name, nullable=True) is None:
        return None
    return uint(row, name, lo=1)


def binding(row, snapshot, history, origin):
    """Audit a claimed same-owner link, assuming independently captured inputs.

    Sequence numbers are instrumentation ordinals. No field is read from a
    hardware token for generation. A live lookup is never the origin witness.
    """
    if snapshot["classification"] != "observed":
        gap("pending identity not established")
    if origin is None:
        gap("no independent allocation-origin link")
    offered = identity(field(origin, "owner"), full=True)
    current = identity(field(row, "owner"), full=True)
    scope = tuple(current[k] for k in SCOPE)
    require(tuple(offered[k] for k in SCOPE) == scope, "run/IDR/token scope differs")
    at, start = uint(row, "seq", lo=1), uint(origin, "alloc_seq", lo=1)
    require(start <= at, "origin allocation is after the snapshot")
    through = uint(history, "through", lo=1)
    if through < at:
        gap("allocation history does not cover the snapshot")
    # One ordered per-(run, IDR, token) slice, with explicit closure records.
    live = claimed = None
    previous_end = 0
    for entry in array(history, "rows"):
        seq = uint(entry, "alloc_seq", lo=1)
        post, end = optional_seq(entry, "post_seq"), optional_seq(entry, "end_seq")
        owner = identity(field(entry, "owner"), full=True)
        require(tuple(owner[k] for k in SCOPE) == scope, "mixed lifetime scopes")
        require(previous_end is not None and previous_end < seq <= through and
                (end is None or seq < end <= through) and
                (post is None or (seq < post <= through and (end is None or post < end))),
                "overlapping, unordered or out-of-window lifetime history")
        previous_end = end
        rec = (owner, post, end)
        if seq == start:
            claimed = rec
        if seq <= at and (end is None or at < end):
            live = rec
    if claimed is None:
        gap("claimed allocation has no insertion witness")
    require(claimed[0] == offered, "origin queue/address/owner differs from the recorded allocation")
    if live is None:
        gap("no live insertion witness at the snapshot")
    require(live[0] == current, "live history and pending queue/address/owner differ")
    _, post, end = claimed
    if end is not None and end <= at:
        raise Evidence("stale", "origin allocation demonstrably ended before or at the snapshot")
    if post is None or post > at or not snapshot["provider_published"]:
        gap("publication for that allocation is not established at the snapshot")
    return {"reason": "queue/address/software-lifetime link only", "alloc_seq": start}


def native_completion(row):
    if row is None:
        gap("no runtime native TXFREE record observed")
    kind = text(row, "kind")
    require(kind not in NON_COMPLETIONS, "offered record is not a runtime TXFREE: " + kind)
    gap("no verified runtime TXFREE decoder and producer-to-IDR origin in s1-s7")


def analyze(case):
    """Classify one normalized evidence bundle; does not authenticate a capture."""
    if type(case) is not dict:
        raise ValueError("case must be an object")
    row = case.get("pending")
    result = {"setup": assess(setup, case.get("setup")),
              "cold_slot": assess(cold_slot, case.get("cold_slot")),
              "rx_return": assess(rx_return, case.get("rx_return")),
              "pending": assess(pending, row),
              "native_completion": assess(native_completion, case.get("completion"))}
    result["binding"] = assess(binding, row, result["pending"], case.get("history"), case.get("origin"))
    # A contradiction outranks a stale attribution. Neither status claims that
    # an event occurred. Auxiliary setup/RX observations do not affect this gate.
    result["txfree"] = dict(next((result[k] for k in ("native_completion", "pending", "binding")
                                 if result[k]["classification"] == "conflicting"),
                                result["binding"] if result["binding"]["classification"] == "stale"
                                else result["native_completion"]))
    return result


def unique_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate key: " + k)
        obj[k] = v
    return obj


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="JSON object mapping case names to evidence bundles")
    args = parser.parse_args()
    try:
        cases = json.loads(args.path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
        if type(cases) is not dict:
            raise ValueError("expected an object of named evidence bundles")
        result = {name: analyze(case) for name, case in cases.items()}
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
