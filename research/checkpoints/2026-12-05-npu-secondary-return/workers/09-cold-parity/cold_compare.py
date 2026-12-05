#!/usr/bin/env python3
"""Offline W26/W27 receipt and checked-CODE comparator. See README.md."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

BASE = 0x84000000
PAIR = "f61f955d695863bdbdd8d21d1636dc453cf63ed6c41b7f9b9d6b8690ac1a3550"
BOOT_SHA = "d9e94dc93bb03561e49fa47a862a1cb3c2d4bb93a5f716db8fb80febf59b69f6"
W26_CODE = {"base": BASE, "bytes": 1099244,
            "sha256": "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a"}
SCOPE = {"scope": "two-loader-resets/normal-cold/pre-use-pool-initialization",
         "physical": False, "observer_writes": False, "forced_ready": False}
LOOPS = {"small": 16384, "regular": 28672, "zero": 28672}
CAP_CELL = 1049627584
CAP = {"reads": [{"count": 2048, "hart": 0, "pc": 2214948922, "value": 28672}],
       "samples": dict.fromkeys(("builder_entry", "builder_return", "parked", "published"), 28672)}
# (caller entry, instruction PC), from the historical text listing in s1:7.
CALLS = ((0x8400b0a6, 0x8400b100), (0x8400b432, 0x8400b4e0),
         (0x8400b6ba, 0x8400b766), (0x8400b7e8, 0x8400b894),
         (0x8400bd96, 0x8400bda2), (0x8400bea8, 0x8400beb4))
POP, PUT = 0x84004d80, 0x84004d0e
PCS = tuple(pc for _, pc in CALLS) + (POP, PUT)
RUNS = ("w26", "w27")


class Invalid(ValueError):
    pass


def need(ok, msg):
    if not ok:
        raise Invalid(msg)


def diff(got, want, at):
    """First structural difference; JSON booleans and integers are distinct."""
    if type(got) is not type(want):
        return f"{at}: expected {type(want).__name__}, got {type(got).__name__}"
    if isinstance(want, dict):
        if got.keys() != want.keys():
            return (f"{at}: missing {sorted(want.keys() - got.keys())}, "
                    f"extra {sorted(got.keys() - want.keys())}")
        pairs = ((got[k], v, f"{at}.{k}") for k, v in want.items())
    elif isinstance(want, list):
        if len(got) != len(want):
            return f"{at}: expected length {len(want)}, got {len(got)}"
        pairs = ((a, b, f"{at}[{i}]") for i, (a, b) in enumerate(zip(got, want)))
    else:
        return None if got == want else f"{at}: expected {want!r}, got {got!r}"
    for a, b, path in pairs:
        mismatch = diff(a, b, path)
        if mismatch:
            return mismatch
    return None


def equal(got, want, at):
    error = diff(got, want, at)
    if error:
        raise Invalid(error)


def fields(obj, keys, at):
    keys = set(keys)
    need(type(obj) is dict and obj.keys() == keys, f"{at}: expected keys {sorted(keys)}")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hash_field(value, at):
    need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value), f"{at}: expected SHA-256")


def unique_object(pairs):
    result = {}
    for key, val in pairs:
        need(key not in result, f"duplicate JSON key {key!r}")
        result[key] = val
    return result


def reject_number(value):
    raise Invalid(f"expected integer JSON number, not {value!r}")


def load_json(path):
    raw = Path(path).read_bytes()
    return (json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                       parse_float=reject_number, parse_constant=reject_number), digest(raw))


def w26_reference(boot, cap, checks, files):
    equal(files["boot_sha256"], BOOT_SHA, "s2 raw SHA-256 (s3.boot pin)")
    equal(cap["boot"], BOOT_SHA, "s3.boot")
    for label, evidence in (("s2", boot), ("s3", cap), ("s4", checks)):
        equal(evidence["pair"], PAIR, label + ".pair")
        equal(evidence["physical"], False, label + ".physical")
    equal(boot["schema"], "w26-pool-cold/v1", "s2.schema")
    equal({k: boot[k] for k in SCOPE}, SCOPE, "s2 qualifiers")
    # The W26 run is s2's child, not its W25 parent.
    init, cohort = (boot[k]["child"] for k in ("initializer", "cohorts"))
    equal(cohort["pre"]["code"], W26_CODE, "s2.child.pre.code (s1 CODE pin)")
    equal(cohort["allocated_id_count"], 2048, "s2.child.allocated_id_count")
    equal(cohort["descriptor_count"], 8192, "s2.child.descriptor_count")
    equal(cohort["parked_samples"], [{"admission": 0, "parked": [1] * 8}] * 5,
          "s2.child.parked_samples")
    fields(cohort["terminal_pcs"], map(str, range(8)), "s2.child.terminal_pcs")
    fields(init["loops"], LOOPS, "s2.child.loops")
    equal(init["rejoin_order"], list(LOOPS), "s2.child.rejoin_order")
    for name, count in LOOPS.items():
        equal(init["loops"][name]["halfwords"], count, f"s2.child.loops.{name}.halfwords")
        equal(init["loops"][name]["all_registers_matched"], True, f"s2.child.loops.{name}.registers")
    equal(init["pointer_publications_match"], True, "s2.child.pointer_publications_match")
    equal(init["wait_entries"], 1, "s2.child.wait_entries")
    equal(init["reinit_public_entries"], 0, "s2.child.reinit_public_entries")
    fills = sum(LOOPS.values())
    fixed = sum(row[0] == "store" for row in init["sequence"])
    equal(checks["checks"]["05-init-oracle"]["measured"],
          {"fill_stores": fills, "fixed_stores": fixed, "observed_builder_writes": fills + fixed,
           "wait_entries": init["wait_entries"]}, "s4 init-oracle vs s2")
    equal(checks["checks"]["09-boot-observer"]["measured"]["cold_reinit"],
          {"w25": boot["initializer"]["parent"]["reinit_public_entries"], "w26": 0}, "s4 cold_reinit")
    equal(cap["cell"], CAP_CELL, "s3.cell")
    for side in ("parent", "child"):
        equal(cap["cohorts"][side], CAP, f"s3.cohorts.{side}")
    return {"sites": boot["sites"], "initializer": init, "cohort": cohort,
            "capacity": {"cell": cap["cell"], **cap["cohorts"]["child"]}}


def addr(pc):
    return f"0x{pc:08x}"


def offset(pc, length, size):
    need(type(pc) is int and pc % 2 == 0 and BASE <= pc <= BASE + size - length,
         f"unaligned/out-of-extent CODE PC: {pc!r}")
    return pc - BASE


def verify_anchors(anchors, size):
    fields(anchors, "schema w26_pair w27_code_sha256 secondary_hooks".split(), "anchors")
    equal(anchors["schema"], "w27-cold-anchors/v1", "anchors.schema")
    equal(anchors["w26_pair"], PAIR, "anchors.w26_pair")
    child_sha = anchors["w27_code_sha256"]
    hash_field(child_sha, "anchors.w27_code_sha256")
    need(child_sha != W26_CODE["sha256"], "W27 CODE pin is the W26 image")
    hooks = anchors["secondary_hooks"]
    fields(hooks, ("source_sha256", "redirects"), "anchors.secondary_hooks")
    hash_field(hooks["source_sha256"], "anchors.secondary_hooks.source_sha256")
    rows = hooks["redirects"]
    need(type(rows) is list and len(rows) == 2, "expected two reviewed W26 redirects")
    spans = []
    for row in rows:
        fields(row, ("pc", "bytes_hex"), "redirect span")
        pc, text = row["pc"], row["bytes_hex"]
        need(type(text) is str and re.fullmatch(r"(?:[0-9a-f]{4}){1,8}", text),
             "redirect bytes_hex must contain 1–8 halfwords in file order")
        raw = bytes.fromhex(text)
        offset(pc, len(raw), size)
        spans.append((pc, raw))
    spans.sort(key=lambda span: span[0])
    need(spans[0][0] + len(spans[0][1]) <= spans[1][0], "overlapping W26 redirect pins")
    return spans


def code_pins(ref, anchors):
    w26 = ref["cohort"]["pre"]["code"]
    return {"w26": w26, "w27": dict(w26, sha256=anchors["w27_code_sha256"])}


def receipt_pins(files, anchors_sha):
    return {"w26_pair": PAIR, **files, "anchors_sha256": anchors_sha}


def compare_receipt(ref, files, receipt, anchors, anchors_sha):
    fields(receipt, ("schema", "pins", "sites", "resets", *SCOPE), "receipt")
    equal(receipt["schema"], "w27-cold-parity/v1", "receipt.schema")
    equal(receipt["pins"], receipt_pins(files, anchors_sha), "receipt.pins")
    equal({k: receipt[k] for k in SCOPE}, SCOPE, "receipt qualifiers")
    fields(receipt["resets"], RUNS, "resets")
    codes = code_pins(ref, anchors)
    errors = []
    visits = {"status": "reported_by_passive_observer"}

    def compare(got, want, at):
        mismatch = diff(got, want, at)
        if mismatch:
            errors.append(mismatch)

    compare(receipt["sites"], ref["sites"], "sites")
    for side in RUNS:
        path = "resets." + side
        run = receipt["resets"][side]
        fields(run, ("capture", "cohort", "initializer", "capacity", "visits"), path)
        capture = run["capture"]
        fields(capture, ("id", "stream_sha256", "complete"), path + ".capture")
        need(type(capture["id"]) is str and capture["id"].strip(), path + ": missing capture ID")
        hash_field(capture["stream_sha256"], path + ".capture.stream_sha256")
        equal(capture["complete"], True, path + ".capture.complete")
        equal(run["cohort"]["pre"]["code"], codes[side], path + ".cohort.pre.code pin")
        pre = dict(ref["cohort"]["pre"], code=codes[side])
        compare(run["cohort"], dict(ref["cohort"], pre=pre), path + ".cohort")
        for key in ("initializer", "capacity"):
            compare(run[key], ref[key], path + "." + key)
        fields(run["visits"], tuple(map(addr, PCS)), path + ".visits")
        counts = {}
        for site, vector in run["visits"].items():
            need(type(vector) is list and len(vector) == 8 and
                 all(type(n) is int and n >= 0 for n in vector),
                 f"{path}.visits.{site}: need eight nonnegative integer counts")
            counts[site] = {"per_hart": vector, "total": sum(vector)}
        visits[side] = {"capture": capture, "counts": counts}
    need(visits["w26"]["capture"]["id"] != visits["w27"]["capture"]["id"], "reused capture ID")
    for pc in map(addr, PCS):
        compare(visits["w27"]["counts"][pc]["per_hart"], visits["w26"]["counts"][pc]["per_hart"],
                "visits.w27." + pc)
    return visits, errors


def instruction(image, pc):
    start = offset(pc, 2, len(image))
    h = int.from_bytes(image[start:start + 2], "little")
    length = 2 if h & 3 != 3 else 4
    need(h & 31 != 31, f"unsupported instruction length at {addr(pc)}")
    offset(pc, length, len(image))
    raw = image[start:start + length]
    w = int.from_bytes(raw, "little")
    if length == 4 and w & 0x7f == 0x6f:
        kind, rd, bits = "jal", (w >> 7) & 31, 21
        imm = ((w >> 31) << 20 | (w >> 12 & 255) << 12 |
               (w >> 20 & 1) << 11 | (w >> 21 & 1023) << 1)
    elif length == 2 and h & 0xe003 in (0x2001, 0xa001):
        kind, rd, bits = ("c.j", 0, 12) if h & 0x8000 else ("c.jal", 1, 12)
        imm = ((h >> 12 & 1) << 11 | (h >> 11 & 1) << 4 | (h >> 9 & 3) << 8 |
               (h >> 8 & 1) << 10 | (h >> 7 & 1) << 6 | (h >> 6 & 1) << 7 |
               (h >> 3 & 7) << 1 | (h >> 2 & 1) << 5)
    else:
        return {"hex": raw.hex(), "kind": "other", "class": "no_decoded_direct_target"}
    sign = 1 << (bits - 1)
    target = (pc + ((imm ^ sign) - sign)) & 0xffffffff
    cls = "direct_jump" if rd == 0 else "direct_other_link"
    if rd in (1, 5):
        cls = "direct_call_listed_pop" if target == POP else "direct_call_other"
    return {"hex": raw.hex(), "kind": kind, "rd": rd, "target": addr(target), "class": cls}


def compare_loaded(images, codes, redirects):
    for side in RUNS:
        equal(len(images[side]), codes[side]["bytes"], side + " CODE length")
        equal(digest(images[side]), codes[side]["sha256"], side + " CODE SHA-256")
    sites, spans, errors = {}, [], []
    for pc in PCS:
        site = addr(pc)
        decoded = {side: instruction(images[side], pc) for side in RUNS}
        sites[site] = decoded
        if decoded["w26"]["hex"] != decoded["w27"]["hex"]:
            errors.append(f"loaded.sites.{site}: instruction changed")
    for pc, raw in redirects:
        start = offset(pc, len(raw), len(images["w26"]))
        words = {side: images[side][start:start + len(raw)].hex() for side in RUNS}
        equal(words["w26"], raw.hex(), f"W26 redirect pin at {addr(pc)}")
        if words["w27"] != raw.hex():
            errors.append(f"loaded.redirects.{addr(pc)}: pinned W26 bytes changed")
        spans.append({"pc": addr(pc), "pin": raw.hex(), **words})
    return {"status": "checked_CODE_bytes", "sites": sites, "redirects": spans}, errors


def baseline_report(ref, files):
    return {
        "w26": {"pair": PAIR, **files, "code": ref["cohort"]["pre"]["code"],
                "builder_halfwords": LOOPS, "allocated_ids": 2048, "descriptor_effects": 8192,
                "parked_harts_per_sample": [8] * 5, "software_capacity": 28672},
        "historical": {"basis": "s1:7 native listing", "pop_entry": addr(POP), "producer_entry": addr(PUT),
                       "calls": [{"caller_entry": addr(entry), "pc": addr(pc), "kind": "jal",
                                  "target": addr(POP)} for entry, pc in CALLS]},
        "loaded": {"status": "CODE_not_supplied"},
        "visits": {"status": "unavailable", **{side: {pc: None for pc in map(addr, PCS)} for side in RUNS}},
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("w26_dir", type=Path)
    p.add_argument("--receipt", default=(Path(os.environ["W27_HERE"]) / "W27_COLD_PARITY.json"
                                         if os.environ.get("W27_HERE") else None))
    p.add_argument("--anchors", help="independently reviewed w27-cold-anchors/v1 JSON")
    p.add_argument("--hooks-source", help="optional original W26 hooks file, hashed but not parsed")
    p.add_argument("--parent-code", default=os.environ.get("W27_PARENT_CODE"))
    p.add_argument("--child-code", default=os.environ.get("W27_CHILD_CODE"))
    args = p.parse_args(argv)
    try:
        boot, b = load_json(args.w26_dir / "BOOT.json")
        cap, c = load_json(args.w26_dir / "CAPACITY.json")
        checks, k = load_json(args.w26_dir / "CHECKS.json")
        files = {"boot_sha256": b, "capacity_sha256": c, "checks_sha256": k}
        ref = w26_reference(boot, cap, checks, files)
        result = baseline_report(ref, files)
        if not args.receipt:
            need(not any((args.anchors, args.hooks_source, args.parent_code, args.child_code)),
                 "W27 inputs require a receipt")
            result["status"] = "baseline_only"
            code = 2
        else:
            need(args.anchors, "receipt comparison requires independent --anchors")
            need(bool(args.parent_code) == bool(args.child_code), "supply both CODE images or neither")
            anchors, a = load_json(args.anchors)
            spans = verify_anchors(anchors, ref["cohort"]["pre"]["code"]["bytes"])
            hook_sha = anchors["secondary_hooks"]["source_sha256"]
            if args.hooks_source:
                equal(digest(Path(args.hooks_source).read_bytes()), hook_sha, "W26 hooks source SHA-256")
            receipt, r = load_json(args.receipt)
            result["visits"], errors = compare_receipt(ref, files, receipt, anchors, a)
            result.update(receipt_sha256=r, anchors_sha256=a, code_pins=code_pins(ref, anchors),
                          hooks_source_sha256=hook_sha, hooks_source_hash_checked=bool(args.hooks_source))
            if args.parent_code:
                images = {side: Path(path).read_bytes() for side, path in
                          zip(RUNS, (args.parent_code, args.child_code))}
                result["loaded"], static_errors = compare_loaded(images, result["code_pins"], spans)
                errors.extend(static_errors)
            result["regressions"] = errors
            result["status"] = "regression" if errors else "receipt_parity"
            code = 1 if errors else 0
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        result, code = {"status": "invalid", "error": str(exc)}, 1
    print(json.dumps(result, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
