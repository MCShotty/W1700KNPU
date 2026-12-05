"""Check the recorded W29 nominal reset against W28 and the paired image.

Only the documented local files are read. W28 detailed pool/worker rows and
W29 digest summaries are not assumed to have the same serialization. The
cross-generation comparison uses initialized inputs, counts and endpoints;
the W29 digests are compared between images in the separate fixture run.
"""

import hashlib
import json
import os
from pathlib import Path


SIDES = ("parent", "child")
W28_BOOT_SHA = "070562e99083c3840e3fc29b88d3142589c6d00a8462ecb6ff7d0b21b2833390"
W29_PAIR_SHA = "d636dac326ed37f108694b88454ed8cf5256a77feeba4c6a227d7449283b93d8"
W29_CODE_SHA = "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713"
# Observed W29 BOOT values (s3); also check parent versus child, not just format.
RESET_DIGESTS = {
    "descriptor_hash": "9477b5f7c46bb12bab59103ebc0d88f10748e583a55657bea52dfef5e2935c4b",
    "l2_hash": "76717ae9c218b9c0624320319f811670abe6e3961c3ee8021383fe5c384c6757",
    "nominal_events": "bc1de2215612c5b5ae79bf9b5796266ae3437a61913edd05377e29e5ccb00bda",
    "id_order": "cc76b029564c7257d6c27e130546ac40603f1e3ae5efc1106b2656294f599ec5",
    "fills": "362aa3d7ff53bd8a4f24cf4a269947d24e0a8c82aed7d8c2212a693269745a52",
    "fields": "a3d89fecf2c7f450232ce37cc691083812b8faae33a59ad4eb867d4a7f679717",
    "workers": "b911760c741abf6f705c64b959defea346b1d80130d0e8567b84359f1463f695",
}
CHANGED = {"boot": [2, 10, 14, 15], "small_ptr": [], "small_clear": [],
           "regular_ptr": [], "finish": [15]}
FILLS = (("small", 16384), ("regular", 28672), ("zero", 28672))
# Only the fixed nominal fixture, in the wrapper order documented by s2.
READERS = ("byte", "word", "word", "word", "word", "byte")


class EvidenceError(ValueError):
    """The captured evidence is unavailable or disagrees with the comparison."""


def _keys(value, keys, path):
    if type(value) is not dict or value.keys() != set(keys):
        raise EvidenceError(f"{path}: unexpected or missing keys")


def _exact(actual, expected, path):
    # In particular, false/true must not pass as admission/park/visit integers.
    if type(actual) is not type(expected):
        raise EvidenceError(f"{path}: different type")
    if type(expected) is dict:
        _keys(actual, expected, path)
        for key, value in expected.items():
            _exact(actual[key], value, f"{path}.{key}")
    elif type(expected) is list:
        if len(actual) != len(expected):
            raise EvidenceError(f"{path}: different length")
        for i, (item, value) in enumerate(zip(actual, expected)):
            _exact(item, value, f"{path}[{i}]")
    elif actual != expected:
        raise EvidenceError(f"{path}: different value")


def _env(name):
    value = os.environ.get(name)
    if not value:
        raise EvidenceError(f"missing required local input {name}")
    return Path(value)


def _read(path, limit):
    try:
        with path.open("rb") as file:
            data = file.read(limit + 1)
    except OSError as exc:
        raise EvidenceError(f"{path}: cannot read local input") from exc
    if len(data) > limit:
        raise EvidenceError(f"{path}: input exceeds size bound")
    return data


def _unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate JSON key")
    return value


def _report(path, pin=None):
    raw = _read(path, 4 * 1024 * 1024)
    digest = hashlib.sha256(raw).hexdigest()
    if pin is not None:
        _exact(digest, pin, f"{path} file SHA-256")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError) as exc:
        raise EvidenceError(f"{path}: invalid or ambiguous JSON") from exc
    if type(value) is not dict:
        raise EvidenceError(f"{path}: expected JSON object")
    return value, digest


def _w28_reference(boot, boot_sha, phases):
    for key, expected in {"schema": "w28-pool-setup/v1",
                          "scope": "cold-pool-setup/actual-registers-and-worker-progress",
                          "physical": False, "observer_writes": False}.items():
        _exact(boot[key], expected, f"W28.BOOT.{key}")
    park = {"admission": 0, "parked": [1] * 8}
    terminal = {str(hart): 2214854834 if hart else 2214884574 for hart in range(8)}
    phase_rows, observations = {}, {}
    for side in SIDES:
        row, phase = boot["cohorts"][side], boot["phases"][side]
        path = f"W28.BOOT.{side}"
        init = row["initializer"]
        stores = [r[2:] for r in init["sequence"] if r[0] == "store"]
        _exact(len(stores), 15, path + ".fixed_stores")
        _exact([[r["width"], r["value"]] for r in phase["stores"]], stores,
               path + ".store_sequence")
        loops = init["loops"]
        _keys(loops, (name for name, _ in FILLS), path + ".loops")
        _exact([r for r in init["sequence"] if r[0] == "fill"],
               [["fill", name, count, loops[name]["ordered"]] for name, count in FILLS],
               path + ".fill_sequence")
        for name, count in FILLS:
            _exact(loops[name]["halfwords"], count, f"{path}.loops.{name}.halfwords")
        stages = phase["stages"]
        _keys(stages, CHANGED, path + ".stages")
        _exact(phase["standalone"], 0, path + ".standalone_in_cold_run")
        phase_rows[side] = {
            name: {"before": stages[name]["before"]["gpr"],
                   "after": stages[name]["after"]["gpr"], "changed": mask}
            for name, mask in CHANGED.items()
        }
        reads = row["limit"]["reads"]
        _exact(reads, [{"count": 2048, "hart": 0, "pc": 2214948922, "value": 28672}],
               path + ".limit.reads")
        _exact(row["allocated_ids"], 2048, path + ".allocated_ids")
        _exact(row["descriptor_effects"], 8192, path + ".descriptor_effects")
        _exact(row["terminal_pcs"], terminal, path + ".terminal_pcs")
        _exact(row["park"], park, path + ".park")
        observations[side] = {
            "ids": row["allocated_ids"], "limit_reads": reads[0]["count"],
            "descriptor_events": row["descriptor_effects"], "terminal": row["terminal_pcs"],
            # W28 reports one state. Both independently recorded W29 samples must equal it.
            "samples": [row["park"], row["park"]],
        }
    # PHASES summarizes W28's captured vectors, not a W29 register capture.
    _exact(phases, {"boot": boot_sha, "capture": boot["register_capture"],
                    "cohorts": phase_rows, "cold_joins_per_image": len(CHANGED),
                    "fixed_stores_per_cold": 15, "physical": False,
                    "leaf": "3cebb2edfc478aa7874d146d2fafd7e54e7de2a01c16d3e82287cc3e8b1c1fe8",
                    "registers_per_vector": 32, "standalone_joins_per_image": 6,
                    "vectors_per_image": 2 * len(CHANGED)}, "W28.PHASES")

    # W28 child is the direct parent of W29. Bridge the detailed worker witnesses
    # to the shared terminal map, not to an undocumented W29 hash serialization.
    workers = boot["workers"]["child"]
    _keys(workers, ("3", "5"), "W28.BOOT.workers.child")
    reference = observations["child"]
    for hart, visits in (("3", 23), ("5", 20)):
        worker = workers[hart]
        path = f"W28.BOOT.workers.child.{hart}"
        _exact(worker["hart"], int(hart), path + ".hart")
        _exact(worker["before_first_park_blocks"], 5, path + ".before_first_park_blocks")
        _exact(worker["owner_instruction_visits"], visits, path + ".owner_instruction_visits")
        _exact(sum(count for _, count in worker["pc_counts"]), visits, path + ".pc_counts total")
        _exact(worker["park_visits"], 1, path + ".park_visits")
        _exact(worker["terminal_pc"], reference["terminal"][hart], path + ".terminal_pc")
        first_park = worker["first_park"]
        _exact(len(first_park), 1, path + ".first_park count")
        _exact(first_park[0][0], worker["terminal_pc"], path + ".first_park pc")
        _exact(first_park[0][3:], [visits, worker["last_owner_pc"]], path + ".first_park progress")
    return boot["cohorts"]["child"]["pre"], reference


def _compare_cohorts(cohorts, expected):
    """Match all reset observations except the separately validated pre/source."""
    _keys(cohorts, SIDES, "W29.BOOT.cohorts")
    measured = {}
    for side in SIDES:
        path = f"W29.BOOT.cohorts.{side}"
        row = cohorts[side]
        _keys(row, set(expected) | {"pre", "source"}, path)
        source = [[0, "w29_read_" + reader] for reader in READERS] if side == "child" else []
        _exact(row["source"], source, path + ".source")
        measured[side] = {key: row[key] for key in expected}
    _exact(measured["child"], measured["parent"], "W29.BOOT.cohorts.child")
    _exact(measured["parent"], expected, "W29.BOOT.cohorts.parent")
    return measured["child"]


def _check_inputs(cohorts, previous_pre, pair):
    # PAIR.build hashes raw DATA. Use the initialized digest from the loader row.
    initialized = pair["loader"]["rows"]["candidate"]["runtime_data"]
    candidate_pre = {
        "code": {**previous_pre["code"], "sha256": W29_CODE_SHA},
        "runtime_data": {**previous_pre["runtime_data"], "sha256": initialized},
    }
    for side, required, variable in (("parent", previous_pre, "W29_PARENT_CODE"),
                                     ("child", candidate_pre, "W29_CHILD_CODE")):
        _exact(cohorts[side]["pre"], required, f"W29.BOOT.cohorts.{side}.pre")
        code = required["code"]
        raw = _read(_env(variable), code["bytes"])
        _exact(len(raw), code["bytes"], variable + " length")
        _exact(hashlib.sha256(raw).hexdigest(), code["sha256"], variable + " SHA-256")


def check():
    """Verify mounted evidence or raise; return a compact JSON summary."""
    old, current = _env("W28_HERE"), _env("W29_HERE")
    w28, w28_sha = _report(old / "BOOT.json", W28_BOOT_SHA)
    phases, _ = _report(old / "PHASES.json")
    prior_pre, inherited = _w28_reference(w28, w28_sha, phases)
    pair, pair_sha = _report(current / "PAIR.json", W29_PAIR_SHA)
    boot, _ = _report(current / "BOOT.json")
    _exact({k: v for k, v in boot.items() if k != "cohorts"}, {
        "schema": "w29-nominal-cold/v1",
        "scope": "nominal-fixture-full-reset/checked-W28-W29/no-denied-requests",
        "previous": w28_sha, "pair": pair_sha, "fixture_producer": True,
        "denial_cases_run": False, "forced_ready": False, "physical": False,
    }, "W29.BOOT")
    cohorts = boot.get("cohorts")
    measured = _compare_cohorts(cohorts, {**inherited, **RESET_DIGESTS})
    _check_inputs(cohorts, prior_pre, pair)
    return {"boundary": "separate-nominal-fixture-reset",
            **{key: measured[key] for key in ("ids", "limit_reads", "descriptor_events")},
            "park_samples_per_image": len(measured["samples"]),
            "parked_per_sample": sum(measured["samples"][0]["parked"]),
            "admission": measured["samples"][0]["admission"],
            "c_visits": {side: len(cohorts[side]["source"]) for side in SIDES},
            "w28_cold_joins_per_image": phases["cold_joins_per_image"]}


if __name__ == "__main__":
    print(json.dumps(check(), separators=(",", ":"), sort_keys=True))
