"""Read-only audit of the eight W31 checked-loader captures.

Check the measured W31 receipts and their W30 predecessor links against the
supplied snapshots and native counters. Unsupported layouts and missing
files are errors. No loader, firmware, or host harness is executed here.
"""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sys


class EvidenceError(ValueError):
    """Required evidence is missing, inconsistent, or unsupported."""


# Anchors published in the W31 interface and W30 LOADER_OBS. The shipping
# identities are W30 mixed-data.input_code and mixed-code.input_data, not the
# W30 previous row. Neither a W31 identity nor shipping counters are constants.
W30_PAIR = "cafa11fbd1513f5bb411bd48dacf176e23d6a666716846383ef4c3a76492bdb8"
W30_CODE = "6104a1fd77b253980a0f69b3ebd1cf4bff7dd159bed9c5f4d88ad906bbfa9e0d"
SHIPPING = {
    "code": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "data": "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
}
CODE_SIZE, DATA_SIZE, DESCRIPTOR_OFFSET = 1099244, 25728, 25600
JSON_LIMIT = 1024 * 1024
FILES = {
    "input_code": ("CODE.bin", CODE_SIZE),
    "input_data": ("DATA.bin", DATA_SIZE),
    "before_code": ("CODE-before.bin", CODE_SIZE),
    "before_data": ("DATA-before.bin", DATA_SIZE),
    "copied": ("CODE-copied.bin", CODE_SIZE),
    "published_data": ("DATA-published.bin", DATA_SIZE),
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
GENERATION_MIXES = ("new-code-parent-data", "parent-code-new-data")
CODE_ENV = {role: f"W31_{role.upper()}_CODE" for role in ("child", "parent", "shipping")}
# These are the historical W30 checked-fixture measurements. Do not use them
# as a source of measurements, or as an expectation for the shipping row.
W30_ACCEPT = dict(checked_pair=True, copies=2, exposed=True, io_reads=19,
                  io_writes=14, module_pins=1, published=True, random_calls=1,
                  requests=2, result=0)
W30_REFUSE = dict(checked_pair=False, copies=0, exposed=False, io_reads=0,
                  io_writes=0, module_pins=0, published=False, random_calls=0,
                  requests=2, result=-22)


def _require(condition, label):
    if not condition:
        raise EvidenceError(label)


def _same(actual, expected, label):
    # Type check first, including the leaves: True and 1 are not equivalent.
    _require(type(actual) is type(expected), f"{label}: wrong type")
    if type(expected) is dict:
        _fields(actual, expected, label, exact=True)
        for key in expected:
            _same(actual[key], expected[key], f"{label}.{key}")
    else:
        _require(actual == expected, f"{label}: mismatch")


def _fields(obj, keys, label, *, exact=False):
    keys = set(keys)
    _require(type(obj) is dict and keys <= obj.keys(), f"{label}: missing fields or not an object")
    _require(not exact or keys == obj.keys(), f"{label}: unexpected fields")
    return obj


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _digest(value, label):
    _require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
             f"{label}: expected a lowercase SHA-256")
    return value


def _read(path, label, limit, *, exact=False):
    try:
        _require(path.is_file(), f"{label}: required regular file missing")
        with path.open("rb") as file:
            data = file.read(limit + 1)
    except OSError as exc:
        raise EvidenceError(f"{label}: unreadable evidence") from exc
    _require(len(data) == limit if exact else len(data) <= limit, f"{label}: wrong file size")
    return data


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        _require(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj


def _invalid_number(_token):
    raise EvidenceError("non-JSON number")


def _json(path, label, *, pin=None):
    blob = _read(path, label, JSON_LIMIT)
    sha = _sha(blob)
    if pin is not None:
        _same(sha, pin, f"{label} file digest")
    try:
        obj = json.loads(blob.decode("utf-8"), object_pairs_hook=_unique_object,
                         parse_constant=_invalid_number)
    except EvidenceError as exc:
        raise EvidenceError(f"{label}: {exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise EvidenceError(f"{label}: invalid JSON") from exc
    return _fields(obj, (), label), sha


def _env(name):
    value = os.environ.get(name)
    _require(bool(value), f"{name}: required evidence path not set")
    return Path(value)


def _identity(row, label):
    _fields(row, ("code", "data"), label)
    return {key: _digest(row[key], f"{label}.{key}") for key in ("code", "data")}


def _native(row, label, *, exact=False):
    _fields(row, W30_ACCEPT, label, exact=exact)
    for key, example in W30_ACCEPT.items():
        value = row[key]
        _require(type(value) is type(example), f"{label}.{key}: wrong native counter type")
        if type(value) is int and key != "result":
            _require(value >= 0, f"{label}.{key}: negative native counter")
    return {key: row[key] for key in W30_ACCEPT}


def _fingerprint(row):
    counters = _native(row, "counter fingerprint", exact=True)
    return _sha(json.dumps(counters, sort_keys=True, separators=(",", ":")).encode("ascii"))


def _cases(rows, label):
    _fields(rows, CASES, label, exact=True)
    seen = set()
    for case, row in rows.items():
        where = f"{label}.{case}"
        _fields(row, FILES.keys() | {"lengths", "measurements", "run_id"}, where)
        run = row["run_id"]
        _require(type(run) is str and run.strip() and run.strip() not in seen,
                 f"{where}: missing or duplicate run ID")
        seen.add(run.strip())
        for key in FILES:
            _digest(row[key], f"{where}.{key}")
        _same(row["lengths"], {key: size for key, (_, size) in FILES.items()}, f"{where}.lengths")
        _native(row["measurements"], f"{where}.measurements", exact=True)
    return rows


def _w31_loader(here, obs, cases):
    # The compact receipt has no run IDs or before-buffer claims. It projects
    # four hashes and the measurements from each full LOADER_OBS case.
    label = "W31 LOADER.json"
    receipt, sha = _json(here / "LOADER.json", label)
    shared = ("device_io", "observer", "pair", "physical", "previous",
              "raw_data_descriptor_offset", "source")
    _fields(receipt, (*shared, "cases"), label)
    for key in shared:
        _same(receipt[key], obs[key], f"{label}.{key}")
    compact = _fields(receipt["cases"], CASES, f"{label}.cases", exact=True)
    for case, observed in cases.items():
        _same(compact[case], {k: observed[k] for k in ("input_code", "input_data", "copied",
                                                      "published_data", "measurements")},
              f"{label}.cases.{case}")
    return sha


@dataclass(frozen=True)
class _Public:
    label: str
    pair_sha: str
    obs_sha: str
    build: dict
    rows: dict
    mixed: dict
    cases: dict
    loader_sha: str = ""


def _public(here, version, *, pin=None):
    pair_label, obs_label = f"{version} PAIR.json", f"{version} LOADER_OBS.json"
    pair, pair_sha = _json(here / "PAIR.json", pair_label, pin=pin)
    obs, obs_sha = _json(here / "LOADER_OBS.json", obs_label)
    _fields(pair, ("build", "loader", "mixed", "physical", "production_selected"), pair_label)
    build = _fields(pair["build"], ("parent",), f"{pair_label}.build")
    checked = _fields(pair["loader"], ("rows", "binary", "kernel_source", "production_selected"),
                      f"{pair_label}.loader")
    _same(pair["physical"], False, f"{pair_label}.physical")
    _same(pair["production_selected"], False, f"{pair_label}.production_selected")
    _same(checked["production_selected"], False, f"{pair_label}.loader.production_selected")
    links = dict(pair=pair_sha, previous=_digest(build["parent"], f"{pair_label}.build.parent"),
                 observer=_digest(checked["binary"], f"{pair_label}.loader.binary"),
                 source=_digest(checked["kernel_source"], f"{pair_label}.loader.kernel_source"),
                 physical=False, production_selected=False, fixture="healthy-initialized-cpu-owned",
                 device_io="mocked by checked Linux C harness", raw_data_descriptor_offset=DESCRIPTOR_OFFSET)
    schemas = {"W30": "w30-loader-v1", "W31": "w31-loader-v1"}
    _require(version in schemas, f"{obs_label}: unsupported version")
    links["schema"] = schemas[version]
    _fields(obs, links.keys() | {"cases"}, obs_label)
    for key, value in links.items():
        _same(obs[key], value, f"{obs_label}.{key}")
    rows = _fields(checked["rows"], ("parent", "candidate", "repeated", "corrupt-data-payload",
                                     "mixed-code", "mixed-data"), f"{pair_label}.loader.rows")
    mixed = _fields(pair["mixed"], GENERATION_MIXES, f"{pair_label}.mixed")
    cases_label = f"{obs_label}.cases"
    cases = _cases(obs["cases"], cases_label)
    loader_sha = ""
    if version == "W31":
        # CASES is in the recorded W31 run order (01-08). Uniqueness alone
        # would accept mislabeling candidate and repeated, whose bytes match.
        for ordinal, case in enumerate(CASES, 1):
            _same(cases[case]["run_id"], f"w31-loader-{ordinal:02d}-{case}",
                  f"{cases_label}.{case}.run_id")
        loader_sha = _w31_loader(here, obs, cases)
    return _Public(version, pair_sha, obs_sha, build, rows, mixed, cases, loader_sha)


def _projection(hashes, native):
    return dict(native, code=hashes["input_code"], data=hashes["input_data"],
                copied=hashes["copied"], runtime_data=hashes["published_data"])


def _pair_case(public, case, hashes, counters, parent=None):
    if case in GENERATION_MIXES:
        # These PAIR entries attest the native refusal row only, not effects.
        _same(public.mixed[case], counters, f"{public.label} PAIR.mixed.{case}")
    elif case == "previous":
        if parent is not None:
            _same(parent.rows["candidate"], _projection(hashes, counters),
                  f"{parent.label} PAIR candidate vs {public.label} previous")
    else:
        _same(public.rows[case], _projection(hashes, counters), f"{public.label} PAIR loader row {case}")


def _shipping(current, previous):
    _same(_identity(previous, "W30 shipping"), SHIPPING, "W30 shipping identities")
    _same(_identity(current, "W31 shipping"), SHIPPING, "W31 shipping identities")
    old = _native(previous, "W30 shipping")
    new = _native(current, "W31 shipping")
    _same(new, old, "shipping counter continuity")
    # Compare output identities too if the comparator receipts publish them.
    for field in ("copied", "runtime_data"):
        if field in previous or field in current:
            _fields(previous, (field,), "W30 shipping")
            _fields(current, (field,), "W31 shipping")
            _same(current[field], _digest(previous[field], f"W30 shipping.{field}"),
                  f"shipping {field} continuity")
    return {"W30": _fingerprint(old), "W31": _fingerprint(new)}


def _snapshots(directory, case, public_row):
    snap, digests = {}, {}
    for key, (filename, size) in FILES.items():
        label = f"{case}/{filename}"
        blob = _read(directory / filename, label, size, exact=True)
        snap[key], digests[key] = blob, _sha(blob)
        _same(digests[key], public_row[key], f"{label} capture digest")
    _same({key: len(blob) for key, blob in snap.items()}, public_row["lengths"], f"{case} capture lengths")
    return snap, digests


def _effects(snap):
    # These observations are made from actual bytes, not row.json or PAIR.
    return dict(code_equals_input=snap["copied"] == snap["input_code"],
                code_unchanged=snap["copied"] == snap["before_code"],
                data_unchanged=snap["published_data"] == snap["before_data"],
                published_equals_raw=snap["published_data"] == snap["input_data"])


def _check_effects(case, *, accepted, effects):
    if accepted:
        _require(effects["code_equals_input"] and not effects["code_unchanged"],
                 f"{case}: accepted CODE was not copied over the before image")
        _require(not effects["data_unchanged"] and not effects["published_equals_raw"],
                 f"{case}: accepted DATA output is unchanged or is still raw DATA")
    else:
        _require(effects["code_unchanged"], f"{case}: refusal changed CODE")
        _require(effects["data_unchanged"], f"{case}: refusal changed DATA")


def _check_existing_damage(good, observed):
    # Validate the already-captured control; do not construct or emit one.
    label = "corrupt-data-payload: inconsistent existing control DATA"
    changed = False
    _require(len(good) == len(observed), label)
    for offset, (a, b) in enumerate(zip(good, observed)):
        bits = a ^ b
        if bits:
            _require(not changed and offset < DESCRIPTOR_OFFSET and bits & (bits - 1) == 0, label)
            changed = True
    _require(changed, label)


def _audit(here, previous_here, capture, codes, repeat_code):
    old = _public(previous_here, "W30", pin=W30_PAIR)
    new = _public(here, "W31")
    parent = _identity(old.build, "W30 build")
    _same(parent["code"], W30_CODE, "W30 pinned CODE")
    _fields(new.build, ("parent_code", "parent_data"), "W31 build")
    _same(new.build["parent"], old.pair_sha, "W31 parent PAIR link")
    for kind in ("code", "data"):
        _same(new.build[f"parent_{kind}"], parent[kind], f"W31 parent {kind} link")
    identities = dict(child=_identity(new.build, "W31 build"), parent=parent, shipping=SHIPPING)
    for kind in ("code", "data"):
        _require(len({item[kind] for item in identities.values()}) == 3,
                 f"{kind}: child, direct parent, and shipping are not distinct inputs")
    ship_fingerprints = _shipping(new.rows["parent"], old.rows["parent"])

    external = {}
    for role, env in CODE_ENV.items():
        external[role] = _read(codes[role], env, CODE_SIZE, exact=True)
        _same(_sha(external[role]), identities[role]["code"], f"{env} independent digest")
    repeat = _read(repeat_code, "W31_REPEAT_CODE", CODE_SIZE, exact=True)

    snapshots, measured, prior_counters, case_summary = {}, {}, {}, {}
    for case, (code_role, data_role) in CASES.items():
        accept = code_role == data_role
        w30, w31 = old.cases[case], new.cases[case]
        previous_counters = w30["measurements"]
        _same(previous_counters, W30_ACCEPT if accept else W30_REFUSE, f"W30 {case} historical counters")
        _pair_case(old, case, w30, previous_counters)
        prior_counters[case] = previous_counters

        directory = capture / case
        row, _ = _json(directory / "row.json", f"{case}/row.json")
        counters = _native(row, f"{case}/row.json", exact=True)
        _same(counters, w31["measurements"], f"W31 {case} public vs private counters")
        _same(counters, previous_counters, f"{case} checked-fixture native counter continuity")

        snap, hashes = _snapshots(directory, case, w31)
        _require(snap["input_code"] == external[code_role], f"{case}: wrong input CODE cohort")
        if data_role != "damaged":
            _same(hashes["input_data"], identities[data_role]["data"], f"{case} raw DATA cohort")
        effects = _effects(snap)
        _check_effects(case, accepted=accept, effects=effects)
        _pair_case(new, case, hashes, counters, parent=old)
        snapshots[case], measured[case] = snap, counters
        case_summary[case] = dict(effects, run_id=w31["run_id"], result=counters["result"],
                                  input_code_sha256=hashes["input_code"], copied_code_sha256=hashes["copied"],
                                  raw_data_sha256=hashes["input_data"], published_data_sha256=hashes["published_data"])

    candidate = snapshots["candidate"]
    for case, snap in snapshots.items():
        _require(all(snap[key] == candidate[key] for key in ("before_code", "before_data")),
                 f"{case}: before images do not match the common fixture")
    _require(snapshots["repeated"] == candidate, "candidate/repeated: different snapshots")
    _same(measured["repeated"], measured["candidate"], "candidate/repeated counters")
    _require(repeat == snapshots["repeated"]["copied"], "W31_REPEAT_CODE: wrong repeat CODE")
    _check_existing_damage(candidate["input_data"], snapshots["corrupt-data-payload"]["input_data"])

    receipts = {r.label: {"pair": r.pair_sha, "loader_obs": r.obs_sha} for r in (new, old)}
    receipts["W31"]["loader"] = new.loader_sha
    return dict(cases=len(snapshots), binary_files=sum(map(len, snapshots.values())),
                counter_files=len(measured), external_code_files=len(external) + 1,
                accepted=sum(row["result"] == 0 for row in measured.values()),
                refused=sum(row["result"] == -22 for row in measured.values()), repeat_equal=True,
                physical=False, production_selected=False, case_results=case_summary,
                image_digests=identities, repeat_code_sha256=_sha(repeat),
                counter_fingerprints={"W31": {k: _fingerprint(v) for k, v in measured.items()},
                                      "W30": {k: _fingerprint(v) for k, v in prior_counters.items()},
                                      "shipping": ship_fingerprints},
                receipt_digests=receipts)


def check():
    """Return a JSON-compatible summary only after checking all required evidence."""
    return _audit(_env("W31_HERE"), _env("W30_HERE"), _env("W31_CAPTURE"),
                  {role: _env(name) for role, name in CODE_ENV.items()}, _env("W31_REPEAT_CODE"))


if __name__ == "__main__":
    try:
        print(json.dumps(check(), sort_keys=True, separators=(",", ":")))
    except EvidenceError as exc:
        print(f"loader evidence not verified: {exc}", file=sys.stderr)
        sys.exit(1)
