"""Read-only, byte-backed audit of W29 checked Linux loader captures."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path


class EvidenceError(ValueError):
    """Missing, unsupported or inconsistent local evidence."""


# W28 LOADER_OBS.json: pair; W29 INTERFACES.md: direct parent CODE.
W28_PAIR_PIN = "27e83285122c8b62ac5746627b1935bfb08b942345d7dd639328b024ff5c1d9f"
W28_CODE_PIN = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
CODE_LEN, DATA_LEN, DESC = 1099244, 25728, 25600
FILES = {
    "input_code": ("CODE.bin", CODE_LEN),
    "input_data": ("DATA.bin", DATA_LEN),
    "before_code": ("CODE-before.bin", CODE_LEN),
    "before_data": ("DATA-before.bin", DATA_LEN),
    "copied": ("CODE-copied.bin", CODE_LEN),
    "published_data": ("DATA-published.bin", DATA_LEN),
}
# Capture roles, not the historical PAIR.loader.rows names. In particular,
# rows.parent denotes stock, whereas the capture named previous is W28.
CASES = {
    "candidate": ("W29", "W29", True),
    "corrupt-data-payload": ("W29", "damaged-W29", False),
    "mixed-code": ("W29", "stock", False),
    "mixed-data": ("stock", "W29", False),
    "new-code-parent-data": ("W29", "W28", False),
    "parent-code-new-data": ("W28", "W29", False),
    "previous": ("W28", "W28", True),
    "repeated": ("W29", "W29", True),
}
DIRECT_MIXES = {"new-code-parent-data", "parent-code-new-data"}


def _need(ok, why):
    if not ok:
        raise EvidenceError(why)


def _same(actual, expected, label):
    # JSON comparison distinguishes true, 1 and 1.0 in receipts and sidecars.
    _need(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True),
          f"{label}: mismatch")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _digest(value, label):
    _need(type(value) is str and len(value) == 64 and
          all(c in "0123456789abcdef" for c in value), f"{label}: invalid SHA-256")
    return value


def _read(path, limit, exact=False):
    path = Path(path)
    try:
        _need(path.is_file(), f"{path}: required regular file missing")
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except OSError as exc:
        raise EvidenceError(f"{path}: cannot read evidence") from exc
    if exact:
        _need(len(data) == limit, f"{path}: expected {limit} bytes")
    else:
        _need(len(data) <= limit, f"{path}: JSON exceeds size limit")
    return data


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def _nonfinite(_):
    raise EvidenceError("non-finite JSON number")


def _float(text):
    value = float(text)
    _need(math.isfinite(value), "non-finite JSON number")
    return value


def _json(path):
    raw = _read(path, 256 * 1024)
    try:
        obj = json.loads(raw, object_pairs_hook=_unique, parse_constant=_nonfinite,
                         parse_float=_float)
    except (ValueError, RecursionError) as exc:
        why = str(exc) if isinstance(exc, EvidenceError) else "invalid JSON"
        raise EvidenceError(f"{path}: {why}") from exc
    _need(type(obj) is dict, f"{path}: expected an object")
    return obj, _sha(raw)


def _counters(ok):
    return dict(checked_pair=ok, copies=2 if ok else 0, exposed=ok,
                io_reads=19 if ok else 0, io_writes=14 if ok else 0,
                module_pins=1 if ok else 0, published=ok, random_calls=1 if ok else 0,
                requests=2, result=0 if ok else -22)


def _damage(clean, damaged):
    # The caller already checked the full lengths. Include the descriptor in
    # the comparison, then ensure the only changed bit lies before it.
    change = None
    for offset, (old, new) in enumerate(zip(clean, damaged)):
        mask = old ^ new
        if mask:
            _need(change is None and not (mask & (mask - 1)), "damage is not exactly one bit")
            change = offset, mask
    _need(change is not None, "damage is not exactly one bit")
    offset, mask = change
    _need(offset < DESC, "damage is outside the raw DATA payload")
    return dict(bits=1, byte_offset=offset, xor_mask=mask, descriptor_unchanged=True)


def _pointer_words(path, captures):
    # Optional supplied file-word expectations, never a physical mapping.
    if path is None:
        return {"status": "not-checked", "checks": []}
    plan, _ = _json(path)
    checks = plan.get("checks")
    _need(set(plan) == {"checks"} and type(checks) is list and 0 < len(checks) <= 128,
          "pointer plan: expected a nonempty bounded checks list")
    results, seen = [], set()
    for i, check in enumerate(checks):
        label = f"pointer check {i}"
        fields = ("case", "image", "offset", "base", "target_offset")
        _need(type(check) is dict and set(check) == set(fields), f"{label}: wrong fields")
        name, image, offset, base, delta = (check[key] for key in fields)
        _need(type(name) is str and name in captures and image in ("input_data", "published_data"),
              f"{label}: expected a case and a DATA image")
        _need(all(type(n) is int and 0 <= n < 2**32 for n in (offset, base, delta))
              and base + delta < 2**32, f"{label}: expected unsigned 32-bit coordinates")
        data = captures[name][image]
        key = name, image, offset
        _need(key not in seen and offset % 4 == 0 and offset + 4 <= len(data),
              f"{label}: duplicate or out-of-range/unaligned file offset")
        seen.add(key)
        measured = int.from_bytes(data[offset:offset + 4], "little") - base
        _need(measured == delta, f"{label}: target offset mismatch")
        results.append(dict(case=name, image=image, byte_offset=offset, target_offset=measured))
    return {"status": "verified-supplied-words", "checks": results}


def _audit(capture, here, parent_here, codes, pointers, obs_sha256):
    pair, pair_sha = _json(here / "PAIR.json")
    parent, parent_sha = _json(parent_here / "PAIR.json")
    _same(parent_sha, W28_PAIR_PIN, "W28 PAIR raw pin")
    obs, obs_sha = _json(here / "LOADER_OBS.json")
    if obs_sha256 is not None:
        _same(obs_sha, _digest(obs_sha256, "supplied observation pin"), "W29 LOADER_OBS raw pin")

    build, old_build = pair["build"], parent["build"]
    new_loader, old_loader = pair["loader"], parent["loader"]
    _same(old_build["code"], W28_CODE_PIN, "W28 direct-parent CODE pin")
    _same([build[k] for k in ("parent", "parent_code", "parent_data")],
          [parent_sha, old_build["code"], old_build["data"]], "W29 direct-parent links")
    _same([obs["pair"], obs["previous"]], [pair_sha, parent_sha], "observation PAIR links")
    _same(obs["raw_data_descriptor_offset"], DESC, "raw DATA descriptor offset")
    _same(obs["fixture"], "healthy-initialized-cpu-owned", "observation fixture")
    _same(obs["device_io"], "mocked by checked Linux C harness", "observation I/O scope")
    _need(type(obs["schema"]) is str and obs["schema"].strip(), "missing observation schema")
    _need(all(d["physical"] is False for d in (pair, parent, obs)) and
          all(d["production_selected"] is False for d in (pair, parent, obs, new_loader, old_loader)),
          "evidence must be nonphysical and not production selected")
    source = _digest(old_loader["kernel_source"], "W28 Linux source")
    _same(new_loader["kernel_source"], source, "checked Linux source pin")
    binary = _digest(new_loader["binary"], "W29 observer")
    _same([obs["observer"], obs["source"]], [binary, source], "observation observer/source links")

    rows, old_rows = new_loader["rows"], old_loader["rows"]
    stock = old_rows["parent"]
    _same(rows["parent"], stock, "historical stock comparator row")
    cohorts = {"W29": build, "W28": old_build, "stock": stock}
    for kind in ("code", "data"):
        digests = {_digest(role[kind], f"{name} {kind}") for name, role in cohorts.items()}
        _need(len(digests) == 3, f"{kind}: cohorts not distinct")
    observed = obs["cases"]
    _need(type(observed) is dict and set(observed) == set(CASES),
          "expected exactly eight named observation cases")

    captures, cases, inputs, ids = {}, {}, {}, set()
    for name, (code_role, data_role, accepted) in CASES.items():
        directory, row = capture / name, observed[name]
        counts, _ = _json(directory / "row.json")
        _same(counts, _counters(accepted), f"{name}/row.json ten counters")
        _same(row["measurements"], counts, f"{name} observation counters")
        run = row["run_id"]
        _need(type(run) is str and run.strip() and run not in ids, f"{name}: missing/duplicate run ID")
        ids.add(run)
        snap = {k: _read(directory / file, size, exact=True) for k, (file, size) in FILES.items()}
        digests = {k: _sha(v) for k, v in snap.items()}
        for k, digest in digests.items():
            _same(digest, row[k], f"{name}/{FILES[k][0]} capture SHA-256")
        _same(row["lengths"], {k: len(v) for k, v in snap.items()}, f"{name} capture lengths")
        for key, role, kind in (("input_code", code_role, "code"), ("input_data", data_role, "data")):
            if role != "damaged-W29":
                _same(digests[key], cohorts[role][kind], f"{name} {role} {kind} cohort")
            _need(snap[key] == inputs.setdefault((key, role), snap[key]), f"{name}: cohort bytes differ")

        projected = dict(counts, code=digests["input_code"], data=digests["input_data"],
                         copied=digests["copied"], runtime_data=digests["published_data"])
        if name in DIRECT_MIXES:
            _same(counts, pair["mixed"][name], f"{name} W29 PAIR counters")
        else:
            pin = old_rows["candidate"] if name == "previous" else rows[name]
            _same(projected, pin, f"{name} PAIR row")

        first = captures.get("candidate", snap)
        _need(all(snap[k] == first[k] for k in ("before_code", "before_data")),
              f"{name}: initial destinations differ from candidate")
        code_same = snap["copied"] == snap["before_code"]
        data_same = snap["published_data"] == snap["before_data"]
        if accepted:
            _need(not code_same and snap["copied"] == snap["input_code"], f"{name}: incorrect CODE copy")
            _need(not data_same and snap["published_data"] != snap["input_data"],
                  f"{name}: missing initialized DATA publication")
        else:
            _need(code_same and data_same, f"{name}: rejection changed a destination")
        captures[name] = snap
        cases[name] = dict(run_id=run, code_cohort=code_role, raw_data_cohort=data_role,
                           measurements=counts, sha256=digests,
                           initialized_data_sha256=digests["published_data"] if accepted else None,
                           code_unchanged=code_same, data_unchanged=data_same)

    codes_checked = []
    for role, path in codes.items():
        if path is not None:
            _need(_read(path, CODE_LEN, exact=True) == inputs[("input_code", role)],
                  f"{role}: supplied CODE differs from capture bytes")
            codes_checked.append(role)
    _need(captures["candidate"] == captures["repeated"], "candidate/repeated capture bytes differ")
    damaged = inputs[("input_data", "damaged-W29")]
    damage = _damage(inputs[("input_data", "W29")], damaged)
    _need(all(_sha(damaged) != role["data"] for role in cohorts.values()),
          "damaged DATA matches a clean cohort")
    accepts = {role: sum(c["measurements"]["result"] == 0 and c["code_cohort"] == role
                         for c in cases.values()) for role in ("W29", "W28")}
    rejected = sum(case["measurements"]["result"] == -22 for case in cases.values())
    _need(accepts == {"W29": 2, "W28": 1} and rejected == 5,
          "expected two W29 accepts, one W28 accept and five refusals")
    return dict(mode="byte-backed-capture-audit", physical=False, production_selected=False,
                device_io=obs["device_io"], fixture=obs["fixture"],
                receipt_sha256={"W29/PAIR.json": pair_sha, "W28/PAIR.json": parent_sha,
                                 "W29/LOADER_OBS.json": obs_sha},
                accepted=sum(accepts.values()), accepted_by_cohort=accepts, rejected=rejected,
                capture_files_checked=sum(map(len, captures.values())), sidecars_checked=len(cases),
                candidate_repeated_identical=True, external_code_cohorts_checked=codes_checked,
                raw_data_descriptor_offset=DESC, one_bit_damage=damage,
                pointer_offsets=_pointer_words(pointers, captures), cases=cases)


def verify(capture, w29_here, w28_here, *, child_code=None, parent_code=None,
           shipping_code=None, pointers=None, obs_sha256=None):
    """Audit the local capture and receipts; raise EvidenceError on inconsistency."""
    try:
        return _audit(Path(capture), Path(w29_here), Path(w28_here),
                      {"W29": child_code, "W28": parent_code, "stock": shipping_code},
                      pointers, obs_sha256)
    except (KeyError, TypeError, RecursionError) as exc:
        raise EvidenceError("invalid or incomplete receipt schema") from exc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for flag, env in (("capture", "W29_CAPTURE"), ("w29", "W29_HERE"), ("w28", "W28_HERE"),
                      ("child-code", "W29_CHILD_CODE"), ("parent-code", "W29_PARENT_CODE"),
                      ("shipping-code", "W29_SHIPPING_CODE")):
        parser.add_argument("--" + flag, default=os.environ.get(env), help=f"local path (default: {env})")
    parser.add_argument("--pointers", help="local independent DATA word/target-offset plan")
    parser.add_argument("--obs-sha256", help="independently pinned W29 LOADER_OBS.json SHA-256")
    args = parser.parse_args(argv)
    if not (args.capture and args.w29 and args.w28):
        parser.error("capture, W29 and W28 paths are required (no receipt-only mode)")
    try:
        report = verify(args.capture, args.w29, args.w28, child_code=args.child_code or None,
                        parent_code=args.parent_code or None, shipping_code=args.shipping_code or None,
                        pointers=args.pointers, obs_sha256=args.obs_sha256)
    except EvidenceError as exc:
        parser.exit(1, f"verification failed: {exc}\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
