"""Read-only audit of the eight assigned W30 Linux loader observations.

Input contract: W30 INTERFACES.md and the W29 LOADER_OBS.json / loader
actual.py. Use W30_HERE and W29_HERE for PAIR.json, W30_HERE for
LOADER_OBS.json, W30_CAPTURE for the six binaries and flat row.json per
case, and W30_{CHILD,PARENT,SHIPPING}_CODE for independent CODE references.
No supplemental W30 receipt or trace interface is assumed.

This checks consistency of host-supplied captures in the fixed mocked Linux
fixture, not their custody or any physical/production behavior. No loader,
harness, or firmware runs, and no inputs are generated or replayed. The
summary from check() is diagnostic, not a final receipt adapter.
"""

import hashlib
import json
import os
from pathlib import Path
import re


class EvidenceError(ValueError):
    """Required evidence is absent or inconsistent."""


# W29 is the published direct ancestor, not the shipping comparator. Only
# published ancestor identities are pinned; W30's PAIR hash is measured.
W29_PAIR_SHA256 = "d636dac326ed37f108694b88454ed8cf5256a77feeba4c6a227d7449283b93d8"
W29_CODE_SHA256 = "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713"
CODE_LEN, DATA_LEN, DESCRIPTOR_OFFSET = 1099244, 25728, 25600
JSON_LIMIT = 256 * 1024
FILES = {
    "input_code": ("CODE.bin", CODE_LEN),
    "input_data": ("DATA.bin", DATA_LEN),
    "before_code": ("CODE-before.bin", CODE_LEN),
    "before_data": ("DATA-before.bin", DATA_LEN),
    "copied": ("CODE-copied.bin", CODE_LEN),
    "published_data": ("DATA-published.bin", DATA_LEN),
}
CASES = {
    "candidate": ("child", "child"),
    "corrupt-data-payload": ("child", "damaged"),
    "mixed-code": ("child", "shipping"),
    "mixed-data": ("shipping", "child"),
    "new-code-parent-data": ("child", "parent"),
    "parent-code-new-data": ("parent", "child"),
    "previous": ("parent", "parent"),
    "repeated": ("child", "child"),
}
GENERATION_MIXES = {"new-code-parent-data", "parent-code-new-data"}
CODE_ENVS = {
    "child": "W30_CHILD_CODE", "parent": "W30_PARENT_CODE",
    "shipping": "W30_SHIPPING_CODE",
}


def _need(condition, label):
    if not condition:
        raise EvidenceError(label)


def _equal(actual, expected):
    # Python equality alone accepts True == 1 and 1.0 == 1.
    if type(actual) is not type(expected):
        return False
    if type(expected) is dict:
        return actual.keys() == expected.keys() and all(
            _equal(actual[key], value) for key, value in expected.items())
    if type(expected) is list:
        return len(actual) == len(expected) and all(
            _equal(a, b) for a, b in zip(actual, expected))
    return actual == expected


def _same(actual, expected, label):
    _need(_equal(actual, expected), f"{label}: mismatch")


def _fields(obj, keys, label):
    _need(type(obj) is dict and obj.keys() == set(keys),
          f"{label}: unexpected or missing fields")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _env(name):
    path = os.environ.get(name)
    _need(bool(path), f"{name}: required evidence path not set")
    return Path(path)


def _read(path, limit, *, exact=False):
    try:
        _need(path.is_file(), f"{path}: required regular file missing")
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except OSError as exc:
        raise EvidenceError(f"{path}: cannot read evidence") from exc
    _need(len(data) == limit if exact else len(data) <= limit,
          f"{path}: wrong file size")
    return data


def _object(pairs):
    obj = {}
    for key, value in pairs:
        _need(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj


def _invalid_constant(_token):
    raise EvidenceError("non-JSON number")


def _json(path, *, pin=None):
    raw = _read(path, JSON_LIMIT)
    digest = _sha(raw)
    if pin is not None:
        _same(digest, pin, f"{path} raw SHA-256")
    try:
        obj = json.loads(raw, object_pairs_hook=_object, parse_constant=_invalid_constant)
    except EvidenceError as exc:
        raise EvidenceError(f"{path}: {exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise EvidenceError(f"{path}: invalid JSON") from exc
    _need(type(obj) is dict, f"{path}: expected a JSON object")
    return obj, digest


def _digest(value, label):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
          f"{label}: expected lowercase SHA-256")
    return value


def _identity(record, label):
    return {key: _digest(record[key], f"{label}.{key}") for key in ("code", "data")}


def _check_counters(row, accept, label):
    _same(row, dict(checked_pair=accept, copies=2 if accept else 0,
                    exposed=accept, io_reads=19 if accept else 0,
                    io_writes=14 if accept else 0, module_pins=1 if accept else 0,
                    published=accept, random_calls=1 if accept else 0,
                    requests=2, result=0 if accept else -22), label)


def _check_destinations(case, snap, accept):
    if accept:
        _need(snap["copied"] == snap["input_code"] != snap["before_code"],
              f"{case}: incorrect CODE copy")
        _need(snap["published_data"] not in (snap["before_data"], snap["input_data"]),
              f"{case}: DATA publication is unchanged or still raw")
    else:
        _need(snap["copied"] == snap["before_code"], f"{case}: refusal changed CODE")
        _need(snap["published_data"] == snap["before_data"], f"{case}: refusal changed DATA")


def _check_damage(clean, damaged):
    # Inspect the existing negative fixture only. Never construct or emit it.
    changed = [(i, a ^ b) for i, (a, b) in enumerate(zip(clean, damaged)) if a != b]
    label = "corrupt-data-payload: expected one changed bit before the raw descriptor"
    _need(len(clean) == len(damaged) and len(changed) == 1, label)
    offset, mask = changed[0]
    _need(offset < DESCRIPTOR_OFFSET and (mask & (mask - 1)) == 0, label)


def _audit(here, previous_here, capture, code_paths):
    pair, pair_sha = _json(here / "PAIR.json")
    old_pair, previous_sha = _json(previous_here / "PAIR.json", pin=W29_PAIR_SHA256)
    obs, _ = _json(here / "LOADER_OBS.json")
    build, old_build = pair["build"], old_pair["build"]
    checked = pair["loader"]
    rows, old_rows = checked["rows"], old_pair["loader"]["rows"]

    cohorts = dict(child=_identity(build, "W30 build"),
                   parent=_identity(old_build, "W29 build"),
                   shipping=_identity(rows["parent"], "W30 shipping comparator"))
    parent = cohorts["parent"]
    _same(parent["code"], W29_CODE_SHA256, "W29 direct CODE identity")
    _same([build[k] for k in ("parent", "parent_code", "parent_data")],
          [previous_sha, parent["code"], parent["data"]], "W30 direct W29 parent links")
    # PAIR.loader.rows.parent is the shipping comparator, not the accepted
    # 'previous' capture. Only its raw identities are needed as references.
    _same(cohorts["shipping"], _identity(old_rows["parent"], "W29 shipping comparator"),
          "shipping comparator continuity")
    _need(pair["physical"] is False and pair["production_selected"] is False
          and checked["production_selected"] is False,
          "PAIR must not be physical or production-selected")
    links = dict(schema="w30-loader-v1", fixture="healthy-initialized-cpu-owned",
                 pair=pair_sha, previous=previous_sha,
                 observer=_digest(checked["binary"], "PAIR loader.binary"),
                 source=_digest(checked["kernel_source"], "PAIR loader.kernel_source"),
                 physical=False, production_selected=False,
                 device_io="mocked by checked Linux C harness",
                 raw_data_descriptor_offset=DESCRIPTOR_OFFSET)
    _fields(obs, links.keys() | {"cases"}, "LOADER_OBS")
    for key, expected in links.items():
        _same(obs[key], expected, f"LOADER_OBS.{key}")
    _fields(obs["cases"], CASES, "LOADER_OBS.cases")

    for kind in ("code", "data"):
        _need(len({identity[kind] for identity in cohorts.values()}) == 3,
              f"{kind}: child, direct parent and shipping must be distinct")
    external = {}
    for role, path in code_paths.items():
        data = _read(path, CODE_LEN, exact=True)
        _same(_sha(data), cohorts[role]["code"], f"{CODE_ENVS[role]} direct SHA-256")
        external[role] = data

    snapshots, measurements, run_ids = {}, {}, set()
    for case, (code_role, data_role) in CASES.items():
        accept = code_role == data_role
        directory, row = capture / case, obs["cases"][case]
        _fields(row, FILES.keys() | {"lengths", "measurements", "run_id"}, f"LOADER_OBS.{case}")
        run_id = row["run_id"]
        _need(type(run_id) is str and bool(run_id.strip()) and run_id.strip() not in run_ids,
              f"{case}: missing or duplicate run ID")
        run_ids.add(run_id.strip())
        measured, _ = _json(directory / "row.json")
        _check_counters(measured, accept, f"{case}/row.json counters")
        _same(row["measurements"], measured, f"{case} LOADER_OBS counters")

        snap, hashes = {}, {}
        for key, (filename, size) in FILES.items():
            # Read every case's own files, including both before images and
            # the repeat. Never substitute an earlier matching capture.
            data = _read(directory / filename, size, exact=True)
            snap[key], hashes[key] = data, _sha(data)
            _same(hashes[key], row[key], f"{case}/{filename} capture SHA-256")
        _same(row["lengths"], {k: len(data) for k, data in snap.items()},
              f"{case} capture lengths")
        _need(snap["input_code"] == external[code_role], f"{case}: wrong input CODE cohort")
        if data_role != "damaged":
            _same(hashes["input_data"], cohorts[data_role]["data"], f"{case} raw DATA cohort")
        _check_destinations(case, snap, accept)

        if case in GENERATION_MIXES:
            _same(pair["mixed"][case], measured, f"{case} PAIR refusal")
        else:
            reference = old_rows["candidate"] if case == "previous" else rows[case]
            projected = dict(measured, code=hashes["input_code"], data=hashes["input_data"],
                             copied=hashes["copied"], runtime_data=hashes["published_data"])
            _same(reference, projected, f"{case} PAIR row")
        snapshots[case], measurements[case] = snap, measured

    candidate = snapshots["candidate"]
    for case, snap in snapshots.items():
        _need(all(snap[key] == candidate[key] for key in ("before_code", "before_data")),
              f"{case}: before images differ from the candidate fixture")
    repeat_equal = (snapshots["repeated"] == candidate and
                    _equal(measurements["repeated"], measurements["candidate"]))
    _need(repeat_equal, "candidate/repeated snapshots or counters differ")
    _check_damage(candidate["input_data"], snapshots["corrupt-data-payload"]["input_data"])

    return dict(cases=len(snapshots), binary_files=sum(map(len, snapshots.values())),
                counter_files=len(measurements), external_code_files=len(external),
                accepted=sum(row["result"] == 0 for row in measurements.values()),
                refused=sum(row["result"] == -22 for row in measurements.values()),
                repeat_equal=repeat_equal)


def check():
    """Return diagnostic counts only after the complete assigned audit passes."""
    try:
        return _audit(_env("W30_HERE"), _env("W29_HERE"), _env("W30_CAPTURE"),
                      {role: _env(name) for role, name in CODE_ENVS.items()})
    except (KeyError, TypeError, RecursionError) as exc:
        raise EvidenceError("invalid or incomplete loader metadata") from exc


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True, separators=(",", ":")))
