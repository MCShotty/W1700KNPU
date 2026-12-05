"""Audit only the fixed W29 loader captures. No loader or firmware is executed."""

import hashlib
import json
import os
from pathlib import Path


class EvidenceError(ValueError):
    """Required local evidence is missing or inconsistent."""


# PAIR file identities recorded by both W29 loader reports. The W28 CODE
# identity is also published in INTERFACES.md (not the shipping comparator).
W29_PAIR = "d636dac326ed37f108694b88454ed8cf5256a77feeba4c6a227d7449283b93d8"
W28_PAIR = "27e83285122c8b62ac5746627b1935bfb08b942345d7dd639328b024ff5c1d9f"
W28_CODE = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
CODE_LEN, DATA_LEN, DESCRIPTOR_OFFSET = 1099244, 25728, 25600
FILES = {
    "input_code": ("CODE.bin", CODE_LEN),
    "input_data": ("DATA.bin", DATA_LEN),
    "before_code": ("CODE-before.bin", CODE_LEN),
    "before_data": ("DATA-before.bin", DATA_LEN),
    "copied": ("CODE-copied.bin", CODE_LEN),
    "published_data": ("DATA-published.bin", DATA_LEN),
}
# These are capture names, not PAIR row names. PAIR.loader.rows.parent
# names shipping; the accepted capture named previous is the pinned W28.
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
W28_MIXES = ("new-code-parent-data", "parent-code-new-data")


def _need(condition, message):
    if not condition:
        raise EvidenceError(message)


def _same(actual, expected, label):
    # Do not let Python's True == 1 or 1 == 1.0 weaken receipt checks.
    _need(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True),
          f"{label}: mismatch")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _env(name):
    path = os.environ.get(name)
    _need(bool(path), f"{name}: required evidence path not set")
    return Path(path)


def _read(path, size, *, exact):
    try:
        _need(path.is_file(), f"{path}: required regular file missing")
        with path.open("rb") as stream:
            data = stream.read(size + 1)
    except OSError as exc:
        raise EvidenceError(f"{path}: cannot read evidence") from exc
    _need(len(data) == size if exact else len(data) <= size, f"{path}: wrong file size")
    return data


def _object(items):
    obj = {}
    for key, value in items:
        _need(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj


def _json(path, pin=None):
    data = _read(path, 256 * 1024, exact=False)
    if pin is not None:
        _same(_sha(data), pin, f"{path} raw SHA-256")
    try:
        obj = json.loads(data, object_pairs_hook=_object)
    except (ValueError, RecursionError) as exc:
        raise EvidenceError(f"{path}: invalid JSON") from exc
    _need(type(obj) is dict, f"{path}: expected JSON object")
    return obj


def _counters(accept):
    return dict(checked_pair=accept, exposed=accept, published=accept,
                requests=2, result=0 if accept else -22, copies=2 if accept else 0,
                io_reads=19 if accept else 0, io_writes=14 if accept else 0,
                module_pins=1 if accept else 0, random_calls=1 if accept else 0)


def _check_destinations(case, snap, accept):
    if accept:
        _need(snap["copied"] == snap["input_code"] != snap["before_code"],
              f"{case}: incorrect CODE copy")
        published = snap["published_data"]
        _need(published != snap["before_data"] and published != snap["input_data"],
              f"{case}: DATA publication is unchanged or still raw")
    else:
        _need(snap["copied"] == snap["before_code"], f"{case}: refusal changed CODE")
        _need(snap["published_data"] == snap["before_data"], f"{case}: refusal changed DATA")


def _check_damage(clean, damaged):
    changes = [(i, a ^ b) for i, (a, b) in enumerate(zip(clean, damaged)) if a != b]
    _need(len(clean) == len(damaged) and len(changes) == 1,
          "corrupt-data-payload: expected one changed payload bit")
    offset, mask = changes[0]
    _need(offset < DESCRIPTOR_OFFSET and (mask & (mask - 1)) == 0,
          "corrupt-data-payload: expected one changed payload bit before descriptor")


def _audit(here, older, capture):
    pair = _json(here / "PAIR.json", W29_PAIR)
    old_pair = _json(older / "PAIR.json", W28_PAIR)
    obs = _json(here / "LOADER_OBS.json")
    loader = _json(here / "LOADER.json")
    build, old_build = pair["build"], old_pair["build"]
    checked, old_checked = pair["loader"], old_pair["loader"]
    rows, old_rows = checked["rows"], old_checked["rows"]
    _same(old_build["code"], W28_CODE, "W28 direct CODE identity")
    _same([build[k] for k in ("parent", "parent_code", "parent_data")],
          [W28_PAIR, W28_CODE, old_build["data"]], "W29 direct parent links")
    _same(rows["parent"], old_rows["parent"], "shipping comparator continuity")
    _same(checked["kernel_source"], old_checked["kernel_source"], "loader source continuity")
    _need(pair["physical"] is False and all(
        r["production_selected"] is False for r in (pair, checked, obs)),
        "capture must not be physical or production-selected")
    _same([obs["schema"], obs["fixture"]],
          ["w29-loader-v1", "healthy-initialized-cpu-owned"], "observation interface")
    links = dict(pair=W29_PAIR, previous=W28_PAIR, observer=checked["binary"],
                 source=checked["kernel_source"], physical=False,
                 device_io="mocked by checked Linux C harness",
                 raw_data_descriptor_offset=DESCRIPTOR_OFFSET)
    for label, report in (("LOADER_OBS", obs), ("LOADER", loader)):
        _same({key: report[key] for key in links}, links, f"{label} scope and links")
        _need(type(report["cases"]) is dict and set(report["cases"]) == set(CASES),
              f"{label}: expected the eight fixed cases")

    cohorts = dict(child=build, parent=old_build, shipping=rows["parent"])
    for kind in ("code", "data"):
        _need(len({cohort[kind] for cohort in cohorts.values()}) == 3,
              f"{kind}: child, parent and shipping must be distinct")
    external = {}
    for role, env in (("child", "W29_CHILD_CODE"), ("parent", "W29_PARENT_CODE"),
                      ("shipping", "W29_SHIPPING_CODE")):
        external[role] = _read(_env(env), CODE_LEN, exact=True)
        _same(_sha(external[role]), cohorts[role]["code"], f"{env} direct SHA-256")

    snapshots, measurements, run_ids = {}, {}, set()
    for case, (code_role, data_role) in CASES.items():
        accept = code_role == data_role
        directory, row = capture / case, obs["cases"][case]
        # ACTUAL.md: a flat object of exactly ten fields, without case or run_id.
        measured = _json(directory / "row.json")
        _same(measured, _counters(accept), f"{case}/row.json counters")
        _same(row["measurements"], measured, f"{case} LOADER_OBS counters")
        run_id = row["run_id"]
        _need(type(run_id) is str and bool(run_id.strip()) and run_id not in run_ids,
              f"{case}: missing or duplicate observation run ID")
        run_ids.add(run_id)

        snap, hashes = {}, {}
        for key, (file, size) in FILES.items():
            data = _read(directory / file, size, exact=True)
            snap[key], hashes[key] = data, _sha(data)
            _same(hashes[key], row[key], f"{case}/{file} capture SHA-256")
        _same(row["lengths"], {k: len(v) for k, v in snap.items()}, f"{case} capture lengths")
        reduced = {k: hashes[k] for k in ("input_code", "input_data", "copied", "published_data")}
        _same(loader["cases"][case], dict(reduced, measurements=measured), f"{case} LOADER row")

        _need(snap["input_code"] == external[code_role], f"{case}: wrong input CODE cohort")
        if data_role != "damaged":
            _same(hashes["input_data"], cohorts[data_role]["data"], f"{case} raw DATA cohort")
        _check_destinations(case, snap, accept)
        initial = snapshots.get("candidate", snap)
        _need(all(snap[k] == initial[k] for k in ("before_code", "before_data")),
              f"{case}: before images differ from candidate fixture")

        # PAIR's raw DATA and initialized runtime_data are different fields.
        if case in W28_MIXES:
            _same(pair["mixed"][case], measured, f"{case} PAIR refusal")
        else:
            reference = old_rows["candidate"] if case == "previous" else rows[case]
            projected = dict(measured, code=hashes["input_code"], data=hashes["input_data"],
                             copied=hashes["copied"], runtime_data=hashes["published_data"])
            _same(projected, reference, f"{case} PAIR row")
        snapshots[case], measurements[case] = snap, measured

    candidate, repeated = snapshots["candidate"], snapshots["repeated"]
    repeat_equal = candidate == repeated and measurements["candidate"] == measurements["repeated"]
    _need(repeat_equal, "candidate/repeated snapshots or counters differ")
    _check_damage(candidate["input_data"], snapshots["corrupt-data-payload"]["input_data"])
    return dict(cases=len(snapshots), binary_files=sum(map(len, snapshots.values())),
                counter_files=len(measurements), external_code_files=len(external),
                accepted=sum(row["result"] == 0 for row in measurements.values()),
                refused=sum(row["result"] == -22 for row in measurements.values()),
                repeat_equal=repeat_equal)


def check():
    """Return compact counts after comparing actual read-only files; fail closed."""
    try:
        return _audit(_env("W29_HERE"), _env("W28_HERE"), _env("W29_CAPTURE"))
    except (KeyError, TypeError, RecursionError) as exc:
        raise EvidenceError("invalid or incomplete loader receipt schema") from exc


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True, separators=(",", ":")))
