#!/usr/bin/env python3
"""Offline IRQ evidence checks. No dispatch, device I/O or trace authentication.

An omitted schema means writer-latch-v1: a declared writer -> status-latch
edge only. It cannot describe delivery, a handler or an acknowledgement.
irq-chain-v1 is an explicit, test-only profile for an isolated writer -> latch
-> handler -> W1C chain. Every record (including the edge witness) must identify
its own capture, device, owner, reset epoch, generation, source and descriptor.
References are to sequence numbers within that capture, not wire counters or
PCs. A match means consistency within the declared scope, not physical proof.
"""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

# s4 page-relative writes and s5 regmap byte offsets at the second resource.
RESOURCE = 0x1E900000
STATUS = 0x30D030
RX = {"RX0": (0x30D034, 0x00010000), "RX1": (0x30D038, 0x00020000)}
WRITER_LATCH = "writer-latch-v1"
TEST_CHAIN = "irq-chain-v1"
QUALIFYING = {"test-only", "device-trace"}
ORIGINS = QUALIFYING | {"modeled", "scheduled", "static", "service-only"}


def u32(x):
    return type(x) is int and 0 <= x < (1 << 32)


def u64(x):
    return type(x) is int and 0 <= x < (1 << 64)


def text(x):
    return type(x) is str and bool(x.strip())


def source(x):
    return type(x) is str and x in RX


def origin(x):
    return type(x) is str and x in ORIGINS


def boolean(x):
    return type(x) is bool


def digest(x):
    return type(x) is str and re.fullmatch(r"[a-f0-9]{64}", x) is not None


def disabled_mask(before, lane):
    """Selected regmap update, not a whole-register zero write (s5)."""
    return before & ~RX[lane][1]


def w1c_after(before, lane):
    """Immediate modeled result of writing this lane's bit to STATUS."""
    return before & ~RX[lane][1]


KEY = dict(capture=text, owner=text, generation=u32, source=source)
CHAIN_KEY = dict(KEY, device=text, reset_epoch=u64, descriptor_id=text, descriptor_sha256=digest)
EVENT = dict(seq=u64, origin=origin)
WIDTH = dict(width_bytes=u32)
SIGNAL = dict(mask=lambda x: isinstance(x, dict), cpu_enabled=boolean)
MASK = dict(WIDTH, offset=u32, value=u32)
PARTS = {
    "writer": dict(EVENT, committed=boolean, address_space=text, address=u64, value=u32),
    "latch": dict(EVENT, offset=u32, before=u32, after=u32),
    "edge": dict(origin=origin, writer_seq=u64, latch_seq=u64, witness=text),
}
LEGACY_OPTIONAL = {"writer": WIDTH, "latch": dict(WIDTH, **SIGNAL)}
CHAIN_PARTS = {
    "writer": dict(PARTS["writer"], **WIDTH),
    "latch": dict(PARTS["latch"], **WIDTH, **SIGNAL),
    "edge": dict(PARTS["edge"], trigger=text),
    "handler": dict(EVENT, **WIDTH, latch_seq=u64, dispatch=text, offset=u32, status=u32),
    "ack": dict(EVENT, **WIDTH, handler_seq=u64, actor=text, operation=text,
                offset=u32, value=u32, before=u32, after=u32),
}
RETAINED = dict(KEY, token=u32, descriptor_sha256=digest, payload_sha256=digest,
                producer=u32, consumer=u32, journal_sha256=digest)


def _read(obj, name, kind, prefix, missing=None):
    value = obj.get(name)
    path = prefix + name
    if value is None:
        if missing is not None:
            missing.append(path)
    elif not kind(value):
        raise ValueError(f"invalid {path}: {value!r}")
    return value


def _object(obj, path):
    if not isinstance(obj, dict):
        raise ValueError(f"{path} must be an object or, where optional, null")
    return obj


def _only(obj, fields, path):
    extra = sorted(set(obj) - set(fields), key=repr)
    if extra:
        raise ValueError(f"unknown field(s) in {path}: {extra!r}")


def _part(parent, name, required, missing, prefix="", *, optional=None):
    path = prefix + name
    raw = parent.get(name)
    if raw is None:
        missing.append(path)
        return {}
    _object(raw, path)
    optional = optional or {}
    _only(raw, set(required) | set(optional), path)
    parsed = {f: _read(raw, f, kind, path + ".", missing) for f, kind in required.items()}
    parsed.update({f: _read(raw, f, kind, path + ".") for f, kind in optional.items()})
    return parsed


def check_retention(record):
    """Compare observations in a declared no-change window, not across a commit."""
    if record is None:
        return {"result": "not-sampled", "changed": [], "missing": []}
    _object(record, "retention")
    _only(record, ("before", "after"), "retention")
    missing = []
    before, after = (_part(record, side, RETAINED, missing, "retention.")
                     for side in ("before", "after"))
    changed = [k for k in RETAINED if before.get(k) is not None and
               after.get(k) is not None and before[k] != after[k]]
    return {"result": "changed" if changed else "incomplete" if missing else "preserved",
            "changed": changed, "missing": missing}


def _order(parts, chain, conflicts):
    refs = [("edge", "writer"), ("edge", "latch")]
    steps = [("writer", "latch")]
    if chain:
        refs += [("handler", "latch"), ("ack", "handler")]
        steps += [("latch", "handler"), ("handler", "ack")]

    def same_capture(a, b):
        return a.get("capture") is not None and a["capture"] == b.get("capture")

    for holder, target in refs:
        a, b = parts[holder], parts[target]
        ref, seq = a.get(target + "_seq"), b.get("seq")
        if same_capture(a, b) and ref is not None and seq is not None and ref != seq:
            conflicts.append(f"{holder}.{target}_seq does not reference {target}.seq")
    for first, second in steps:
        a, b = parts[first], parts[second]
        sa, sb = a.get("seq"), b.get("seq")
        if same_capture(a, b) and sa is not None and sb is not None and sa >= sb:
            conflicts.append(f"{first} does not strictly precede {second} in capture order")
    wseq, lseq = (parts["edge"].get(f) for f in ("writer_seq", "latch_seq"))
    if wseq is not None and lseq is not None and wseq >= lseq:
        conflicts.append("edge endpoints not in writer -> latch order")


def _check_chain(parts, unmasked, cpu_enabled, conflicts, blockers):
    for stage, name, wanted in (("edge", "trigger", "producer-commit"),
                                ("handler", "dispatch", "device-line"),
                                ("ack", "actor", "handler"), ("ack", "operation", "w1c")):
        got = parts[stage].get(name)
        if got is not None and got != wanted:
            blockers.append(f"{stage}.{name} must be {wanted!r} for a test chain")
    if unmasked is False or cpu_enabled is False:
        blockers.append("test chain needs device unmasked and CPU enabled at the latch")

    latch, handler, ack = (parts[n] for n in ("latch", "handler", "ack"))
    lane, before, after = (latch.get(k) for k in ("source", "before", "after"))
    status, ack_before = handler.get("status"), ack.get("before")
    if after is not None and status is not None and after != status:
        conflicts.append("handler.status does not equal latch.after in the isolated chain")
    if status is not None and ack_before is not None and status != ack_before:
        conflicts.append("ack.before does not equal handler.status in the isolated chain")
    if lane is not None and before is not None and after is not None and after != (before | RX[lane][1]):
        conflicts.append("latch must assert exactly the source bit in the isolated chain")

    lane = ack.get("source")
    if lane is not None:
        bit = RX[lane][1]
        if ack.get("value") is not None and ack["value"] != bit:
            conflicts.append("ack.value must write only the source bit")
        if ack_before is not None:
            if not ack_before & bit:
                conflicts.append("source not pending before ack")
            if ack.get("after") is not None and ack["after"] != w1c_after(ack_before, lane):
                conflicts.append("ack.after must clear only the source bit")


def check_join(sample):
    """Validate a declared link; temporal adjacency alone cannot match."""
    _object(sample, "sample")
    schema = sample.get("schema", WRITER_LATCH)
    if schema not in (WRITER_LATCH, TEST_CHAIN):
        raise ValueError(f"unsupported IRQ sample schema: {schema!r}")
    chain = schema == TEST_CHAIN
    keys, shapes = (CHAIN_KEY, CHAIN_PARTS) if chain else (KEY, PARTS)
    _only(sample, set(shapes) | {"schema", "retention"}, "sample")
    missing, conflicts, blockers = [], [], []
    parts = {n: _part(sample, n, dict(keys, **fields), missing,
                      optional=None if chain else LEGACY_OPTIONAL.get(n))
             for n, fields in shapes.items()}
    w, l = parts["writer"], parts["latch"]
    for key in keys:
        known = {n: p[key] for n, p in parts.items() if p.get(key) is not None}
        if len(set(known.values())) > 1:
            conflicts.append(f"{key} differs: {known}")
    _order(parts, chain, conflicts)

    provenance = {p["origin"] for p in parts.values() if p.get("origin") is not None}
    disallowed = provenance - ({"test-only"} if chain else QUALIFYING)
    if disallowed:
        blockers.append("non-qualifying origin(s): " + ", ".join(sorted(disallowed)))
    if len(provenance) > 1:
        blockers.append("incompatible observation scopes")
    if w.get("committed") is False:
        blockers.append("no committed writer event in the sample")

    mask = (_part(l, "mask", MASK if chain else {}, missing, "latch.",
                  optional=None if chain else MASK) if l.get("mask") is not None else {})
    for name, record in {**parts, "latch.mask": mask}.items():
        width = record.get("width_bytes")
        if width is not None and width != 4:
            conflicts.append(f"{name}.width_bytes must be 4")
    if w.get("width_bytes") == 4 and w.get("address") is not None and w["address"] % 4:
        conflicts.append("writer.address is not word-aligned in its declared byte address space")
    for name in ("latch", "handler", "ack"):
        offset = parts.get(name, {}).get("offset")
        if offset is not None and offset != STATUS:
            conflicts.append(f"{name}.offset is not the shared RX status register")

    cpu_enabled, device_unmasked = l.get("cpu_enabled"), None
    lane = l.get("source")
    if lane is not None:
        expected_mask, bit = RX[lane]
        offset, value = mask.get("offset"), mask.get("value")
        if offset is not None and offset != expected_mask:
            conflicts.append("latch.mask.offset does not belong to latch.source")
        mask_width = mask.get("width_bytes")
        if offset == expected_mask and value is not None and (mask_width == 4 or (not chain and mask_width is None)):
            device_unmasked = bool(value & bit)
        if l.get("before") is not None and l["before"] & bit:
            blockers.append("source already pending before the claimed latch")
        if l.get("after") is not None and not l["after"] & bit:
            blockers.append("source not pending after the claimed latch")
    if chain:
        _check_chain(parts, device_unmasked, cpu_enabled, conflicts, blockers)

    # A masked latch can exist. A successful test chain is not real delivery.
    result = ("mismatch" if conflicts else "incomplete" if missing else
              "not-joined" if blockers else "matched")
    return {"schema": schema, "result": result,
            "match_scope": next(iter(provenance)) if result == "matched" else None,
            "joined_through": ("handler-ack" if chain else "latch") if result == "matched" else None,
            "missing": missing, "conflicts": conflicts, "blockers": blockers,
            "device_unmasked": device_unmasked, "cpu_enabled": cpu_enabled,
            "physical_delivery": "not-established",
            "retention": check_retention(sample.get("retention")), "evidence": deepcopy(sample)}


def _unique_object(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def _reject_constant(value):
    raise ValueError(f"not JSON: {value}")


def load_json(path):
    raw = Path(path).read_bytes()
    doc = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    return doc, sha256(raw).hexdigest()


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    cli.add_argument("sample", help="writer-latch-v1 or explicit test-only irq-chain-v1 JSON")
    args = cli.parse_args(argv)
    try:
        sample, checksum = load_json(args.sample)
        report = check_join(sample)
        report["input_sha256"] = checksum
    except (OSError, ValueError) as exc:
        print(f"invalid input: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return {"matched": 0, "mismatch": 1, "not-joined": 1, "incomplete": 3}[report["result"]]


if __name__ == "__main__":
    sys.exit(main())
