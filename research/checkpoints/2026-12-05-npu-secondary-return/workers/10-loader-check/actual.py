"""Byte-backed, offline audit of the W27 checked-loader captures (role 10)."""

import hashlib
import json
import os
from pathlib import Path


class EvidenceError(ValueError):
    """Required local evidence is absent or inconsistent."""


# Raw PAIR.json pins published by W27's LOADER and LOADER_OBS receipts.
_PAIR27 = "383c7f15e0180b6d2f443a006e8fe09e595a773747313f91d84fee52ea7cc9a3"
_PAIR26 = "f61f955d695863bdbdd8d21d1636dc453cf63ed6c41b7f9b9d6b8690ac1a3550"
_ENV = ("W27_CAPTURE", "W27_HERE", "W26_HERE", "W27_PARENT_CODE", "W27_CHILD_CODE")

# Run order, not the historical PAIR.loader.rows names. In particular, the
# capture 'previous' is direct parent W26; PAIR.loader.rows['parent'] is not.
_INPUTS = {
    "candidate": ("W27", "W27"),
    "corrupt-data-payload": ("W27", "damaged-W27"),
    "mixed-code": ("W27", "legacy-selected"),
    "mixed-data": ("legacy-selected", "W27"),
    "new-code-parent-data": ("W27", "W26"),
    "parent-code-new-data": ("W26", "W27"),
    "previous": ("W26", "W26"),
    "repeated": ("W27", "W27"),
}
_ACCEPT = {"candidate", "previous", "repeated"}
_DIRECT_MIXES = {"new-code-parent-data", "parent-code-new-data"}
_CODE_LEN, _DATA_LEN, _DESC = 1099244, 25728, 25600
_FILES = {
    "input_code": ("CODE.bin", _CODE_LEN),
    "input_data": ("DATA.bin", _DATA_LEN),
    "before_code": ("CODE-before.bin", _CODE_LEN),
    "before_data": ("DATA-before.bin", _DATA_LEN),
    "copied": ("CODE-copied.bin", _CODE_LEN),
    "published_data": ("DATA-published.bin", _DATA_LEN),
}
_LOADER_FIELDS = ("input_code", "input_data", "copied", "published_data", "measurements")
_ROW_FIELDS = set(_FILES) | {"lengths", "measurements", "run_id"}


def _need(condition, label):
    if not condition:
        raise EvidenceError(label)


def _same(actual, expected, label):
    # JSON comparison preserves types: true is not 1, and 2 is not 2.0.
    _need(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True),
          f"{label}: mismatch")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _read(path):
    try:
        _need(path.is_file(), f"{path}: required regular evidence file missing")
        return path.read_bytes()
    except OSError as exc:
        raise EvidenceError(f"{path}: cannot read evidence file") from exc


def _unique_object(items):
    obj = {}
    for key, value in items:
        _need(key not in obj, f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _json_file(path, pin=None):
    data = _read(path)
    digest = _sha(data)
    if pin is not None:
        _same(digest, pin, f"{path} raw SHA-256 pin")
    try:
        obj = json.loads(data, object_pairs_hook=_unique_object)
    except ValueError as exc:
        raise EvidenceError(f"{path}: invalid JSON: {exc}") from exc
    _need(isinstance(obj, dict), f"{path}: expected JSON object")
    return obj, digest


def _measurements(accepted):
    return {
        "checked_pair": accepted, "copies": 2 if accepted else 0,
        "exposed": accepted, "io_reads": 19 if accepted else 0,
        "io_writes": 14 if accepted else 0, "module_pins": 1 if accepted else 0,
        "published": accepted, "random_calls": 1 if accepted else 0,
        "requests": 2, "result": 0 if accepted else -22,
    }


def _pair_row(row):
    return dict(row["measurements"], code=row["input_code"], data=row["input_data"],
                copied=row["copied"], runtime_data=row["published_data"])


def _destinations(capture, accepted, name):
    code_same = capture["copied"] == capture["before_code"]
    data_same = capture["published_data"] == capture["before_data"]
    if accepted:
        _need(capture["copied"] == capture["input_code"], f"{name}: copied CODE != input CODE")
        _need(not code_same and not data_same, f"{name}: destination unexpectedly unchanged")
    else:
        _need(code_same, f"{name}: rejected run changed CODE destination")
        _need(data_same, f"{name}: rejected run changed DATA destination")
    return {"code_unchanged": code_same, "data_unchanged": data_same}


def _payload_damage(clean, damaged, descriptor):
    _need(len(clean) == len(damaged) and 0 < descriptor < len(clean),
          "corrupt-data-payload: inconsistent DATA lengths or descriptor offset")
    changes = [(i, old ^ new) for i, (old, new) in enumerate(zip(clean, damaged)) if old != new]
    bits = sum(bin(mask).count("1") for _, mask in changes)
    _need(bits == 1, f"corrupt-data-payload: expected one differing bit, found {bits}")
    offset, mask = changes[0]
    _need(offset < descriptor, "corrupt-data-payload: bit difference is not in payload")
    return {"bits": bits, "byte_offset": offset, "xor_mask": mask, "descriptor_offset": descriptor}


def _check(paths):
    here, previous = paths["W27_HERE"], paths["W26_HERE"]
    pair, pair_sha = _json_file(here / "PAIR.json", _PAIR27)
    parent, parent_sha = _json_file(previous / "PAIR.json", _PAIR26)
    loader, loader_sha = _json_file(here / "LOADER.json")
    obs, obs_sha = _json_file(here / "LOADER_OBS.json")
    ordering, ordering_sha = _json_file(here / "ORDERING.json")
    w27, w26 = pair["build"], parent["build"]
    _same([w27["parent"], w27["parent_code"], w27["parent_data"]],
          [parent_sha, w26["code"], w26["data"]], "W27 direct-parent pins")
    _same(ordering["pair"], pair_sha, "ORDERING.json pair pin")
    _same(obs["schema"], "w27-loader-v1", "LOADER_OBS.json schema")
    _same(obs["fixture"], "healthy-initialized-cpu-owned", "LOADER_OBS.json fixture")
    old, new = parent["loader"], pair["loader"]
    _same([new["binary"], new["kernel_source"]], [old["binary"], old["kernel_source"]],
          "W27 vs W26 observer/source receipt pins")
    for filename, receipt in (("LOADER.json", loader), ("LOADER_OBS.json", obs)):
        _same([receipt["pair"], receipt["previous"]], [pair_sha, parent_sha], f"{filename} pair pins")
        _same([receipt["observer"], receipt["source"]], [new["binary"], new["kernel_source"]],
              f"{filename} observer/source pins")
        _same(receipt["device_io"], "mocked by checked Linux C harness", f"{filename} I/O scope")
        _same(receipt["raw_data_descriptor_offset"], _DESC, f"{filename} descriptor offset")
        _need(isinstance(receipt["cases"], dict) and set(receipt["cases"]) == set(_INPUTS),
              f"{filename}: incorrect case labels")
    _need(all(doc["physical"] is False for doc in (pair, parent, loader, obs, ordering)),
          "receipt scope is not nonphysical")
    _need(all(doc["production_selected"] is False for doc in (pair, parent, old, new, obs)),
          "receipt scope claims production selection")

    rows, parent_rows = new["rows"], old["rows"]
    selected = rows["parent"]
    _same(selected, parent_rows["parent"], "legacy selected pair unchanged across receipts")
    build = {"W27": w27, "W26": w26, "legacy-selected": selected}
    public = {"W27": _read(paths["W27_CHILD_CODE"]), "W26": _read(paths["W27_PARENT_CODE"])}
    public_sha = {role: _sha(data) for role, data in public.items()}
    for role, data in public.items():
        _need(len(data) == _CODE_LEN, f"{role}: public merged CODE length mismatch")
        _same(public_sha[role], build[role]["code"], f"{role} public merged CODE pin")
    for name, role, pair_row in (("child", "W27", rows["candidate"]),
                                 ("parent", "W26", parent_rows["candidate"]),
                                 ("selected", "legacy-selected", selected)):
        cohort = ordering["cohorts"][name]
        _same([cohort["code"], cohort["runtime_data"]], [build[role]["code"], pair_row["runtime_data"]],
              f"ORDERING.json {name} CODE/runtime DATA cohort")

    summary, captures = {}, {}
    for run_no, (name, (code_role, data_role)) in enumerate(_INPUTS.items(), 1):
        directory = paths["W27_CAPTURE"] / name
        sidecar, _ = _json_file(directory / "row.json")
        row = obs["cases"][name]
        _need(set(row) == _ROW_FIELDS, f"{name}/row.json: wrong observation fields")
        _same(sidecar, row["measurements"], f"{name}/row.json vs measured counters")
        _same(row["run_id"], f"w27-loader-{run_no:02d}-{name}", f"{name} run ID")
        _same({key: row[key] for key in _LOADER_FIELDS}, loader["cases"][name],
              f"{name} observation vs LOADER.json")
        accepted = name in _ACCEPT
        _same(row["measurements"], _measurements(accepted), f"{name} exact measurements")
        if name == "previous":
            _same(_pair_row(row), parent_rows["candidate"], "previous vs W26 PAIR.json candidate")
        elif name in _DIRECT_MIXES:
            _same(row["measurements"], pair["mixed"][name], f"{name} vs W27 PAIR.json direct mix")
        else:
            _same(_pair_row(row), rows[name], f"{name} vs W27 PAIR.json loader row")

        capture = {}
        for key, (filename, size) in _FILES.items():
            data = _read(directory / filename)
            _need(len(data) == size, f"{name}/{filename}: wrong capture length")
            _same(_sha(data), row[key], f"{name}/{filename} capture SHA-256")
            capture[key] = data
        _same({key: len(data) for key, data in capture.items()}, row["lengths"], f"{name} capture lengths")
        _same(row["input_code"], build[code_role]["code"], f"{name} input CODE cohort")
        data_pin = (rows[name]["data"] if data_role == "damaged-W27" else build[data_role]["data"])
        _same(row["input_data"], data_pin, f"{name} input DATA cohort")
        if code_role in public:
            _need(capture["input_code"] == public[code_role], f"{name}: input differs from public CODE bytes")
        seed = rows["corrupt-data-payload"]
        _same([row["before_code"], row["before_data"]], [seed["copied"], seed["runtime_data"]],
              f"{name} initial destination pins")
        summary[name] = {
            "run_id": row["run_id"], "code_cohort": code_role, "data_cohort": data_role,
            "measurements": row["measurements"], **_destinations(capture, accepted, name),
        }
        captures[name] = capture

    _need(captures["candidate"] == captures["repeated"], "candidate/repeated capture bytes differ")
    damage = _payload_damage(captures["candidate"]["input_data"],
                             captures["corrupt-data-payload"]["input_data"], _DESC)
    return {
        "mode": "actual-captures",
        "scope": "Offline evidence from the host's mocked checked-loader runs only; no hardware or datapath verification.",
        "physical": obs["physical"], "production_selected": obs["production_selected"],
        "device_io": obs["device_io"],
        "receipt_sha256": {
            "W27/PAIR.json": pair_sha, "W26/PAIR.json": parent_sha,
            "W27/LOADER.json": loader_sha, "W27/LOADER_OBS.json": obs_sha,
            "W27/ORDERING.json": ordering_sha,
        },
        "public_merged_code_sha256": public_sha,
        "capture_files_checked": sum(map(len, captures.values())), "row_files_checked": len(summary),
        "candidate_repeated_byte_match": True, "one_bit_damage": damage, "cases": summary,
    }


def check():
    """Require all local byte captures and return one JSON-serializable report.

    Missing or inconsistent inputs raise EvidenceError; there is no receipt-only
    success path. Nothing is written and no guest code or observer is executed.
    """
    paths = {}
    for key in _ENV:
        value = os.environ.get(key)
        _need(value, f"{key} is required for actual verification (no digest-only mode)")
        paths[key] = Path(value)
    try:
        return _check(paths)
    except (KeyError, TypeError) as exc:
        raise EvidenceError(f"invalid or incomplete receipt schema: {exc}") from exc
