"""Read-only comparison of W24 and W25 cold-reset receipts (standard library)."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re


W25_SCHEMA = "w25-id-return-cold/v1"
APPROVAL_SCHEMA = "w25-cold-approval/v1"
SCOPE = "two-loader-resets/normal-cold/no-service-injection"
_HARTS = tuple(str(h) for h in range(8))
_FLAGS = dict(forced_ready=False, observer_writes=False, physical=False)
_W24_PAIR = "a03599acd4adafbceea542b895d4e49ffb9b7b216862da926f65f731f4fc8a2f"
_W23_PRE = (
    "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac",
    "a8ef028d1b41ed7a722d2bc8eaf95f5646c0fccc38904dd60503c2d45cf1ed15",
)
_W24_PRE = (
    "493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab",
    "47d0b4887816d3ab0ff1fe851749c667f1dc133ab19f9852b905610182181cbd",
)
_W24_SITES = {
    "gate_core2_idle": 2214877604,
    "gate_core2_idle_site": 2214653158,
    "gate_core2_outer": 2214877304,
    "gate_core2_outer_site": 2214653122,
    "gate_core2_startup": 2214876996,
    "gate_core2_startup_site": 2214653054,
    "hart2_entry": 2214653450,
    "original_publish": 2214654388,
    "original_writer": 2214654442,
    "outer_c": 2214955028,
    "outer_dispatch": 2214955008,
    "rx_service": 2214632868,
    "source_publish": 2214949376,
    "source_writer": 2214949888,
    "worker": 2214653000,
}
_ADDED = (
    "id_return_public", "id_return_patch", "id_return_epilogue",
    "native_acquire", "native_release", "hart_id_leaf", "id_return_window",
)
_VISIT_FIELDS = ("site_counts_per_hart", "observed_sites", "first_site_per_hart")


class EvidenceError(ValueError):
    """Malformed evidence or a mismatch at the indicated field."""


def probe_sites():
    """New dict of all point and range probes, for *both* fresh resets."""
    return dict(
        _W24_SITES,
        id_return_public=0x84004B96,
        id_return_patch=0x84004BAA,
        id_return_epilogue=0x84004C04,
        native_acquire=0x840064B4,
        native_release=0x8400651C,
        hart_id_leaf=0x84004212,
        id_return_window={"base": 0x84058C00, "bytes": 0x400},
    )


def _pre(code, runtime_data):
    return {
        "code": {"base": 2214592512, "bytes": 1099244, "sha256": code},
        "runtime_data": {"base": 1049624576, "bytes": 25728, "sha256": runtime_data},
    }


def w24_reference():
    """Semantic pin transcribed from s2. Not a producer of new evidence."""
    old_order = ("hart2_entry", "worker", "gate_core2_startup_site", "gate_core2_startup")
    gate = [
        ("public", 2214650672, 2214592884, 2214731216),
        ("gate_call", 2214650746, 2214942212, 2214731200),
        ("gate", 2214883328, 2214650750, 2214731200),
    ]
    initializers = [
        ("fill", 2214944082, 2214942246, 2214731184, [1049100288, 0, 262144], 1049100288),
        ("anchors", 2214639912, 2214942938, 2214731168, [], 0),
        ("strided", 2214640302, 2214942978, 2214731168, [], 2215018496),
        ("lookup", 2214943974, 2214942278, 2214731184, [1048670240, 1, 3], 1048694848),
        ("lookup", 2214943974, 2214942330, 2214731184, [1048670240, 1, 4], 1048825952),
        ("ids", 2214943488, 2214942374, 2214731184, [], 1049287792),
        ("rx", 2214943558, 2214942390, 2214731184, [], 0),
    ]
    child = dict(
        pre=_pre(*_W24_PRE),
        gate=[dict(label=label, pc=pc, ra=ra, sp=sp) for label, pc, ra, sp in gate],
        initializers=[dict(role=role, pc=pc, ra=ra, sp=sp, args=args, returned=value)
                      for role, pc, ra, sp, args, value in initializers],
        allocated_id_count=2048,
        descriptor_count=8192,
        descriptor_events="9477b5f7c46bb12bab59103ebc0d88f10748e583a55657bea52dfef5e2935c4b",
        pop_port_trace="70ecf9bb93b688f5cc3aee1d3391b340b90f8d0a9bd4d170c26facb85d94a632",
        l2="76717ae9c218b9c0624320319f811670abe6e3961c3ee8021383fe5c384c6757",
        terminal_pcs={h: 2214884574 if h == "0" else 2214854834 for h in _HARTS},
        parked_samples=[dict(admission=0, parked=[1] * 8) for _ in range(5)],
        first_site_per_hart=[[2, name, _W24_SITES[name]] for name in old_order],
        observed_sites={name: int(name in old_order) for name in _W24_SITES},
    )
    parent = deepcopy(child)
    parent["pre"] = _pre(*_W23_PRE)
    return dict(
        schema="w24-outer-cold/v1", scope=SCOPE, pair=_W24_PAIR,
        previous="ba440f0dc77ab81641183547d4f3bc70d13e2e8dbad7affd7aa6021fde01819a",
        sites=dict(_W24_SITES), cohorts=dict(parent=parent, child=child), **_FLAGS,
    )


def _fail(where, reason):
    raise EvidenceError(f"{where}: {reason}")


def _json(raw, where):
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    def bad_constant(token):
        raise ValueError(f"non-JSON constant {token}")

    if type(raw) is not bytes:
        _fail(where, "expected raw UTF-8 JSON bytes")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                          parse_constant=bad_constant)
    except (ValueError, RecursionError) as exc:
        raise EvidenceError(f"{where}: {exc}") from exc


def _keys(actual, wanted, where):
    if type(actual) is not dict:
        _fail(where, "expected an object")
    wanted = set(wanted)
    if actual.keys() != wanted:
        _fail(where, f"missing {sorted(wanted - actual.keys())!r}; "
                     f"unexpected {sorted(actual.keys() - wanted)!r}")


def _exact(actual, expected, where):
    if type(actual) is not type(expected):
        _fail(where, f"expected {type(expected).__name__}, got {type(actual).__name__}")
    if type(expected) is dict:
        _keys(actual, expected, where)
        for key in expected:
            _exact(actual[key], expected[key], f"{where}.{key}")
    elif type(expected) is list:
        if len(actual) != len(expected):
            _fail(where, f"expected {len(expected)} items, got {len(actual)}")
        for i, (value, want) in enumerate(zip(actual, expected)):
            _exact(value, want, f"{where}[{i}]")
    elif actual != expected:
        _fail(where, f"expected {expected!r}, got {actual!r}")


def _bounds(spec):
    if type(spec) is int:
        return spec, spec
    return spec["base"], spec["base"] + spec["bytes"] - 1


def _entry_key(hart, name, pc, sites, where):
    if type(hart) is not int or not 0 <= hart < len(_HARTS):
        _fail(where, "invalid hart")
    if type(name) is not str or name not in sites:
        _fail(where, "unknown probe")
    begin, end = _bounds(sites[name])
    if type(pc) is not int or not begin <= pc <= end:
        _fail(where, f"PC outside probe {name}")
    return hart, name


def install_passive_probes(add, code_hook, current_hart):
    """In an existing qualified hook context, install once per fresh reset.

    `add` and the code callback have the convention shown in s3; `current_hart`
    reads the harness's current hart number. Call the returned snapshot function
    only after the normal observation completes. This does not run the harness.
    """
    sites = probe_sites()
    counts = {h: dict.fromkeys(sites, 0) for h in _HARTS}
    order = []

    def callback(name):
        def entry(_vm, addr, _width, _user):
            hart = current_hart()
            _entry_key(hart, name, addr, sites, "code hook")
            row = counts[str(hart)]
            if not row[name]:
                order.append([hart, name, addr])
            row[name] += 1
        return entry

    for name, spec in sites.items():
        begin, end = _bounds(spec)
        add(code_hook, callback(name), begin=begin, end=end)

    def snapshot():
        return dict(site_counts_per_hart=deepcopy(counts), first_site_per_hart=deepcopy(order),
                    observed_sites={name: sum(row[name] for row in counts.values()) for name in sites})

    return snapshot


def _check_visits(row, historical, sites, where):
    counts = row["site_counts_per_hart"]
    path = f"{where}.site_counts_per_hart"
    _keys(counts, _HARTS, path)
    hits = set()
    totals = dict.fromkeys(sites, 0)
    for hart, counts_for_hart in counts.items():
        _keys(counts_for_hart, sites, f"{path}.{hart}")
        for name, n in counts_for_hart.items():
            if type(n) is not int or n < 0:
                _fail(f"{path}.{hart}.{name}", "expected a nonnegative integer count")
            totals[name] += n
            if n:
                hits.add((int(hart), name))

    path = f"{where}.observed_sites"
    _exact(row["observed_sites"], totals, path)
    _exact({name: totals[name] for name in _W24_SITES}, historical["observed_sites"], path)

    path = f"{where}.first_site_per_hart"
    order = row["first_site_per_hart"]
    if type(order) is not list:
        _fail(path, "expected an ordered array of first hits")
    for i, visit in enumerate(order):
        entry_path = f"{path}[{i}]"
        if type(visit) is not list or len(visit) != 3:
            _fail(entry_path, "expected [hart, probe, PC]")
        key = _entry_key(*visit, sites, entry_path)
        if key not in hits:
            _fail(entry_path, "duplicate first hit or hit without a positive count")
        hits.remove(key)
    if hits:
        _fail(path, f"missing first hits for {sorted(hits)!r}")
    # In the pinned W24 receipt every positive legacy total is one. These two
    # projections therefore also fix the original positive counts by hart.
    _exact([v for v in order if v[1] in _W24_SITES], historical["first_site_per_hart"], path)

    for name in ("id_return_patch", "id_return_window"):
        if totals[name]:
            _fail(f"{where}.observed_sites.{name}",
                  f"changed-code probe entered ({totals[name]} visits); not an unchanged cold reset")


def _approval(raw, pair):
    approved = _json(raw, "approval")
    _keys(approved, ("schema", "pair", "child"), "approval")
    _exact(approved["schema"], APPROVAL_SCHEMA, "approval.schema")
    child = approved["child"]
    _keys(child, ("code", "runtime_data"), "approval.child")
    for path, digest in (("approval.pair", approved["pair"]),
                         ("approval.child.code", child["code"]),
                         ("approval.child.runtime_data", child["runtime_data"])):
        if type(digest) is not str or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            _fail(path, "expected lowercase SHA-256")
    if approved["pair"] == _W24_PAIR or child["code"] in (_W23_PRE[0], _W24_PRE[0]):
        _fail("approval", "old publication is not W25")
    if type(pair) is not bytes or sha256(pair).hexdigest() != approved["pair"]:
        _fail("W25 PAIR", "raw receipt does not match approved SHA-256")
    return approved


def compare(w24_boot, w25_boot, w25_pair, approval):
    """Check raw file bytes and return a match summary, or raise EvidenceError.

    Approval must come from independent review of the W25 pair and its checked
    loader publications, not from the candidate's BOOT receipt.
    """
    old = _json(w24_boot, "W24")
    _exact(old, w24_reference(), "W24")
    historical = old["cohorts"]["child"]  # W24, not its W23 parent
    approved = _approval(approval, w25_pair)
    previous = sha256(w24_boot).hexdigest()
    new = _json(w25_boot, "W25")
    sites = probe_sites()
    metadata = dict(schema=W25_SCHEMA, scope=SCOPE, previous=previous,
                    pair=approved["pair"], sites=sites, **_FLAGS)
    _keys(new, set(metadata) | {"cohorts"}, "W25")
    for key, value in metadata.items():
        _exact(new[key], value, f"W25.{key}")
    cohorts = new["cohorts"]
    _keys(cohorts, ("parent", "child"), "W25.cohorts")
    child_pre = _pre(approved["child"]["code"], approved["child"]["runtime_data"])
    for label, pre in (("parent", historical["pre"]), ("child", child_pre)):
        row = cohorts[label]
        where = f"W25.cohorts.{label}"
        _keys(row, set(historical) | set(_VISIT_FIELDS), where)
        _exact(row["pre"], pre, f"{where}.pre")
        for key in historical:
            if key != "pre" and key not in _VISIT_FIELDS:
                _exact(row[key], historical[key], f"{where}.{key}")
        _check_visits(row, historical, sites, where)
    parent, child = cohorts["parent"], cohorts["child"]
    for key in _VISIT_FIELDS:
        _exact(child[key], parent[key], f"W25.cohorts.child.{key}")

    return dict(
        result="matched recorded cold evidence", w24_boot_sha256=previous,
        w25_pair_sha256=approved["pair"],
        loader_publications={label: row["pre"] for label, row in cohorts.items()},
        historical_return_probes="not instrumented",
        matched_added_probes=dict(
            observed_sites={name: child["observed_sites"][name] for name in _ADDED},
            site_counts_per_hart={h: {name: child["site_counts_per_hart"][h][name]
                                      for name in _ADDED} for h in _HARTS},
            first_site_per_hart=[v for v in child["first_site_per_hart"] if v[1] in _ADDED],
        ),
    )


def check_files(w24_boot, w25_boot, w25_pair, approval):
    """Read four explicit local regular files; never launch a reset or write evidence."""
    def read(path):
        path = Path(path)
        if not path.is_file():
            _fail(str(path), "expected a regular file")
        return path.read_bytes()

    return compare(*(read(p) for p in (w24_boot, w25_boot, w25_pair, approval)))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("w24_boot", type=Path)
    parser.add_argument("w25_boot", type=Path)
    parser.add_argument("--pair", type=Path, required=True, help="local W25 PAIR.json")
    parser.add_argument("--approval", type=Path, required=True, help="independently reviewed identities")
    args = parser.parse_args(argv)
    try:
        result = check_files(args.w24_boot, args.w25_boot, args.pair, args.approval)
    except (EvidenceError, OSError) as exc:
        parser.exit(1, f"cold evidence rejected: {exc}\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
