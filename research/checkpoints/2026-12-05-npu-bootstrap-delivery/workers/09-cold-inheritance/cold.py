#!/usr/bin/env python3
"""Verify paired, offline W29 cold observations against the W28 checkpoint."""

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path


# s2 child is W28. s2 parent is historical and is not the W29 direct parent.
BOOT_SHA = "070562e99083c3840e3fc29b88d3142589c6d00a8462ecb6ff7d0b21b2833390"
W28_CODE_SHA = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
LEAF_SHA = "3cebb2edfc478aa7874d146d2fafd7e54e7de2a01c16d3e82287cc3e8b1c1fe8"
BASE, CODE_BYTES = 0x84000000, 1099244
ROLES = ("parent", "child")
ISLAND = (0x8405C000, 0x8405C800)
FILLS = (("small", 16384), ("regular", 28672), ("zero", 28672))
CHANGES = {"boot": [2, 10, 14, 15], "small_ptr": [], "small_clear": [],
           "regular_ptr": [], "finish": [15]}
BOUNDARIES = ("fixed-fixture", "module-capture-replay", "continuous-software")
WAIT_PTR = "dc37ea2681293c2e9781da8029a9c2777c59f29f8028d48d5a2244ba26c66853"
WAIT_SITE, WAIT_WORD = 2214650656, 955719715
WAIT_FIELDS = ("cell", "events", "pointer_hash", "wait_argument", "writer_before_delay",
               "writer_function", "writer_site")
DIAG_PC = 0x8400FBA0
MAX_REPORT = 4 * 1024 * 1024


@dataclass(frozen=True)
class Wrapper:
    selector: int
    entry: int
    width: int
    call: int
    inner: int

    @property
    def txcheck(self):
        return self.selector == 32

    @property
    def patch(self):
        return (self.call - 2, self.call + 4) if self.txcheck else (self.entry, self.entry + 4)


# s1: fixed successful order, not a request format or sending interface.
WRAPPERS = (
    Wrapper(18, 0x8400FF88, 1, 0x8400FF90, 0x8400DCC0),
    Wrapper(32, 0x8400FB84, 4, 0x8400FBA6, 0x8400E30E),
    Wrapper(8, 0x8400FEBE, 4, 0x8400FEC4, 0x8400DBBE),
    Wrapper(23, 0x8400FB2E, 4, 0x8400FB34, 0x8400E2BC),
    Wrapper(7, 0x8400FEAC, 4, 0x8400FEB2, 0x8400DC0E),
    Wrapper(12, 0x8400FF0C, 1, 0x8400FF14, 0x8400DACE),
)


class VerificationError(ValueError):
    """Missing, malformed, unbound, or incompatible evidence."""


def require(ok, path, reason):
    if not ok:
        raise VerificationError(f"{path}: {reason}")


def fields(value, names, path):
    require(type(value) is dict and value.keys() == set(names), path,
            "missing or unexpected fields")


def exact(actual, expected, path):
    # JSON bools are not counts or RV32 values. Never sort lists or drop keys.
    require(type(actual) is type(expected), path, "different type")
    if type(expected) is dict:
        fields(actual, expected, path)
        for key, value in expected.items():
            exact(actual[key], value, f"{path}.{key}")
    elif type(expected) is list:
        require(len(actual) == len(expected), path, "different length")
        for i, (item, value) in enumerate(zip(actual, expected)):
            exact(item, value, f"{path}[{i}]")
    else:
        require(actual == expected, path, "different value")


def unsigned(value, bits, path):
    require(type(value) is int and 0 <= value < 1 << bits, path,
            f"expected unsigned {bits}-bit integer")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(value, path):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
            path, "expected lowercase SHA-256 hex")


def bounded(path, limit):
    path = Path(path)
    try:
        with path.open("rb") as f:
            data = f.read(limit + 1)
    except OSError as exc:
        raise VerificationError(f"{path}: cannot read local input ({exc.strerror})") from exc
    require(len(data) <= limit, str(path), "input is too large")
    return data


def read_report(path, pin=None):
    def object_pairs(pairs):
        out = {}
        for key, val in pairs:
            if key in out:
                raise ValueError("duplicate JSON member")
            out[key] = val
        return out

    def invalid_number(_):
        raise ValueError("non-integer JSON number")

    data = bounded(path, MAX_REPORT)
    digest = sha256(data)
    if pin is not None:
        exact(digest, pin, f"{path} file SHA-256")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=object_pairs,
                           parse_float=invalid_number, parse_constant=invalid_number)
    except (ValueError, RecursionError) as exc:
        raise VerificationError(f"{path}: invalid/ambiguous JSON") from exc
    require(type(value) is dict, str(path), "expected JSON object")
    return value, digest


def coverage(boot, role):
    """Cross-check cardinalities on the pinned reference, not on a verdict field."""
    p = f"W28.BOOT.cohorts.{role}"
    cohort = boot["cohorts"][role]
    init = cohort["initializer"]
    sequence = init["sequence"]
    fixed = [[row[2], row[3]] for row in sequence if row[0] == "store"]
    phase = boot["phases"][role]
    exact(len(fixed), 15, p + ".fixed_stores")
    exact([[row["width"], row["value"]] for row in phase["stores"]], fixed,
          p + ".fixed_store_sequence")
    fills = []
    for name, count in FILLS:
        loop = init["loops"][name]
        exact(loop["halfwords"], count, p + f".loops.{name}.halfwords")
        exact(loop["all_registers_matched"], True, p + f".loops.{name}.registers")
        fills.append(["fill", name, count, loop["ordered"]])
    exact([row for row in sequence if row[0] == "fill"], fills, p + ".ordered_fills")
    exact(phase["standalone"], 0, p + ".standalone")
    exact(set(phase["stages"]), set(CHANGES), p + ".cold_stage_names")
    exact(cohort["allocated_ids"], 2048, p + ".allocated_ids")
    exact(cohort["limit"]["reads"], [{"count": 2048, "hart": 0, "pc": 2214948922,
                                      "value": 28672}], p + ".limit.reads")
    exact(cohort["descriptor_effects"], 8192, p + ".descriptor_effects")
    exact(cohort["park"], {"admission": 0, "parked": [1] * 8}, p + ".park")
    exact(cohort["terminal_pcs"], {str(h): 2214854834 if h else 2214884574
                                  for h in range(8)}, p + ".terminal_pcs")
    fields(boot["workers"][role], ("3", "5"), f"W28.BOOT.workers.{role}")
    return {"ordered_pool_data_stores": len(fixed) + sum(row[2] for row in fills),
            "cold_gpr_joins": len(phase["stages"]), "regular_ids": cohort["allocated_ids"],
            "limit_reads": cohort["limit"]["reads"][0]["count"],
            "descriptor_effects": cohort["descriptor_effects"],
            "parked_contexts": sum(cohort["park"]["parked"])}


def reference(directory):
    directory = Path(directory)
    boot, boot_sha = read_report(directory / "BOOT.json", BOOT_SHA)
    phases, _ = read_report(directory / "PHASES.json")
    wait, _ = read_report(directory / "WAIT.json")
    exact(boot["schema"], "w28-pool-setup/v1", "W28.BOOT.schema")
    exact(boot["scope"], "cold-pool-setup/actual-registers-and-worker-progress", "W28.BOOT.scope")
    exact(boot["physical"], False, "W28.BOOT.physical")
    exact(boot["observer_writes"], False, "W28.BOOT.observer_writes")
    exact(boot["cohorts"]["child"]["pre"]["code"],
          {"base": BASE, "bytes": CODE_BYTES, "sha256": W28_CODE_SHA}, "W28.BOOT.child CODE")
    counts = {role: coverage(boot, role) for role in ROLES}
    phase_cohorts = {}
    for role in ROLES:
        stages = boot["phases"][role]["stages"]
        phase_cohorts[role] = {name: {"before": stages[name]["before"]["gpr"],
                                     "after": stages[name]["after"]["gpr"], "changed": changes}
                               for name, changes in CHANGES.items()}
    exact(phases, {"boot": boot_sha, "capture": boot["register_capture"], "cohorts": phase_cohorts,
                   "cold_joins_per_image": 5, "fixed_stores_per_cold": 15, "leaf": LEAF_SHA,
                   "physical": False, "registers_per_vector": 32, "standalone_joins_per_image": 6,
                   "vectors_per_image": 10}, "W28.PHASES")
    events = [["published", "zero"], ["guest-store", 0, 2214592662, "zero"],
              ["builder-read", 0, 2214612746, "zero"], ["guest-store", 0, WAIT_SITE, WAIT_PTR],
              ["native-wait", 0, 2214609418, 100], ["builder-read", 0, 2214612758, WAIT_PTR]]
    for role in ROLES:
        exact(boot["resident"][role], events, f"W28.BOOT.resident.{role}")
    exact(wait, {"boot": boot_sha, "pair": boot["pair"], "physical": False,
                 "cell": 1049642652, "events": events, "pointer_hash": WAIT_PTR,
                 "wait_argument": 100, "writer_before_delay": True,
                 "writer_function": 2214650638, "writer_site": WAIT_SITE,
                 "linked_words": {role: WAIT_WORD for role in (*ROLES, "selected")},
                 "scope": "CPU observation at a known bootstrap callback store. No physical mapping, "
                          "hardware signal, or device completion is inferred."}, "W28.WAIT")
    return boot, wait, counts["child"]


def code_word(code, pc, width=4):
    offset = pc - BASE
    return int.from_bytes(code[offset:offset + width], "little")


def jal(code, pc, path):
    word = code_word(code, pc)
    require(word & 0x7F == 0x6F, path, "expected fixed-site JAL")
    delta = (((word >> 31) & 1) << 20 | ((word >> 21) & 0x3FF) << 1 |
             ((word >> 20) & 1) << 11 | ((word >> 12) & 0xFF) << 12)
    if delta & (1 << 20):
        delta -= 1 << 21
    return [(word >> 7) & 31, pc + delta]


def island_pc(code, pc, path):
    unsigned(pc, 32, path)
    start, end = ISLAND
    require(start <= pc < end and pc % 2 == 0, path, "outside the W29 instruction island")
    half = code_word(code, pc, 2)
    require(half != 0 and pc + (4 if half & 3 == 3 else 2) <= end, path,
            "empty or incomplete island instruction")


def images(parent, child):
    for role, code in zip(ROLES, (parent, child)):
        exact(len(code), CODE_BYTES, role + " CODE length")
        exact(code_word(code, WAIT_SITE), WAIT_WORD, role + " CODE WAIT writer word")
    parent_sha, child_sha = sha256(parent), sha256(child)
    exact(parent_sha, W28_CODE_SHA, "parent CODE SHA-256")
    require(child_sha != parent_sha, "child CODE", "not a distinct W29 image")
    require(not any(parent[ISLAND[0] - BASE:ISLAND[1] - BASE]), "parent CODE island", "not zero")
    at = 0
    for lo, hi in sorted([w.patch for w in WRAPPERS] + [ISLAND, (BASE + CODE_BYTES,) * 2]):
        end = lo - BASE
        require(parent[at:end] == child[at:end], "child CODE",
                f"changed bytes in immutable interval [0x{BASE + at:08x},0x{lo:08x})")
        at = hi - BASE
    routes = {}
    for w in WRAPPERS:
        label = f"CODE wrapper {w.selector}"
        exact(jal(parent, w.call, label), [1, w.inner], label + " parent call")
        source = w.call if w.txcheck else w.entry
        rd, target = jal(child, source, label)
        exact(rd, int(w.txcheck), label + " route link register")
        island_pc(child, target, label + " route target")
        if w.txcheck:
            exact(code_word(child, w.call - 2, 2), 0x8522, label + " c.mv a0,s0")
        routes[w.selector] = target
    require(len(set(routes.values())) == len(WRAPPERS), "child CODE", "aliased routes")
    return {"parent": parent_sha, "child": child_sha}, routes


def vector(value, path):
    require(type(value) is list and len(value) == 32, path, "expected 32 registers")
    for i, register in enumerate(value):
        unsigned(register, 32, f"{path}[{i}]")
    exact(value[0], 0, path + ".x0")
    return value


def phase_vectors(vectors, stages, path):
    fields(vectors, CHANGES, path)
    for name, changes in CHANGES.items():
        p = f"{path}.{name}"
        pair = vectors[name]
        fields(pair, ("before", "after"), p)
        for side in ("before", "after"):
            v = vector(pair[side], p + "." + side)
            exact(v[1:3], [stages[name][side]["ra"], stages[name][side]["sp"]], p + "." + side + ".ra/sp")
        exact([i for i, (a, b) in enumerate(zip(pair["before"], pair["after"])) if a != b],
              changes, p + ".changed_registers")


def bootstrap(windows, role, routes, code, path):
    """Validate complete point observations; project only the specified loader substitution."""
    child = role == "child"
    require(type(windows) is list and len(windows) == len(WRAPPERS), path, "expected six windows")
    comparable, readers = [], {}
    for i, (win, w) in enumerate(zip(windows, WRAPPERS)):
        p = f"{path}[{i}]"
        fields(win, ("selector", "hart", "snapshot_sha256", "bytes", "success", "events"), p)
        exact(win["selector"], w.selector, p + ".selector")
        unsigned(win["hart"], 3, p + ".hart")
        exact(win["bytes"], 12, p + ".bytes")
        exact(win["success"], True, p + ".success")
        fingerprint(win["snapshot_sha256"], p + ".snapshot_sha256")
        tags = ["entry"]
        if w.txcheck:
            tags += ["diagnostic-call", "diagnostic-return"]
        tags += ["route", "c-read"] if child else ["load"]
        if not w.txcheck:
            tags.append("rejoin")
        tags += ["tail" if child and w.txcheck else "call", "inner", "native-return", "wrapper-return"]
        events = win["events"]
        require(type(events) is list and all(type(e) is list and e for e in events),
                p + ".events", "expected nonempty event rows")
        exact([e[0] for e in events], tags, p + ".event_order")
        rows = {e[0]: e[1:] for e in events}

        def state(tag, pc):
            row = rows[tag]
            exact(len(row), 2, p + "." + tag)
            exact(row[0], pc, p + "." + tag + ".pc")
            return vector(row[1], p + "." + tag + ".gpr")

        caller = state("entry", w.entry)[1]
        native = [win["hart"], win["snapshot_sha256"], rows["entry"]]
        if w.txcheck:
            state("diagnostic-call", DIAG_PC)
            state("diagnostic-return", DIAG_PC + 4)
            native += [rows["diagnostic-call"], rows["diagnostic-return"]]
        if child:
            exact(rows["route"], [w.call if w.txcheck else w.entry, routes[w.selector], int(w.txcheck)],
                  p + ".route")
            read = rows["c-read"]
            exact(len(read), 7, p + ".c-read")
            pc, offset, width, value, reads, writes, calls = read
            island_pc(code, pc, p + ".c-read.pc")
            require(pc not in routes.values(), p + ".c-read.pc", "reader aliases a route")
            exact([offset, width, reads, writes, calls], [8, w.width, 1, 0, 0], p + ".c-read.effects")
            exact(pc, readers.setdefault(w.width, pc), p + ".reader_identity")
        else:
            exact(len(rows["load"]), 3, p + ".load")
            offset, width, value = rows["load"]
            exact([offset, width], [8, w.width], p + ".load")
        unsigned(value, 8 * w.width, p + ".loaded_value")
        native.append(value)
        if not w.txcheck:
            state("rejoin", w.entry + 4)
            native.append(rows["rejoin"])
        if child and w.txcheck:
            tail = rows["tail"]
            exact(len(tail), 3, p + ".tail")
            island_pc(code, tail[0], p + ".tail.pc")
            exact(tail[1:], [w.inner, 0], p + ".tail target/link register")
        else:
            exact(rows["call"], [w.call, w.inner, 1], p + ".call")
        exact(state("inner", w.inner)[1], w.call + 4, p + ".inner.ra")
        state("native-return", w.call + 4)
        state("wrapper-return", caller)
        native += [rows["inner"], rows["native-return"], rows["wrapper-return"]]
        comparable.append(native)
    if child:
        require(len(set(readers.values())) == 2, path, "byte and word reader entries alias")
    return comparable


def compare_run(run, role, boot, wait, hashes, routes, code):
    path = f"W29.runs.{role}"
    fields(run, ("cohort", "phases", "workers", "wait", "phase_vectors", "bootstrap", "other_island_visits"), path)
    ref = boot["cohorts"]["child"]
    # One field substitution only. Runtime data identity and every other old field stay bound.
    expected = {**ref, "pre": {**ref["pre"], "code": {**ref["pre"]["code"], "sha256": hashes[role]}}}
    exact(run["cohort"], expected, path + ".cohort")
    exact(run["phases"], boot["phases"]["child"], path + ".phases")
    exact(run["workers"], boot["workers"]["child"], path + ".workers")
    expected_wait = {**{key: wait[key] for key in WAIT_FIELDS}, "linked_word": code_word(code, WAIT_SITE)}
    exact(run["wait"], expected_wait, path + ".wait")
    exact(run["other_island_visits"], 0, path + ".other_island_visits")
    phase_vectors(run["phase_vectors"], run["phases"]["stages"], path + ".phase_vectors")
    return bootstrap(run["bootstrap"], role, routes, code, path + ".bootstrap")


def verify(w28_directory, parent_code, child_code, observations):
    boot, wait, counts = reference(w28_directory)
    parent, child = bounded(parent_code, CODE_BYTES), bounded(child_code, CODE_BYTES)
    hashes, routes = images(parent, child)
    report, report_sha = read_report(observations)
    fields(report, ("schema", "w28_boot", "boundary", "physical", "observer_writes",
                    "branch_overrides", "runs"), "W29")
    exact(report["schema"], "w29-cold-evidence/v1", "W29.schema")
    exact(report["w28_boot"], BOOT_SHA, "W29.w28_boot")
    require(report["boundary"] in BOUNDARIES, "W29.boundary", "missing recognized reported provenance")
    for flag in ("physical", "observer_writes", "branch_overrides"):
        exact(report[flag], False, "W29." + flag)
    runs = report["runs"]
    fields(runs, ROLES, "W29.runs")
    p = compare_run(runs["parent"], "parent", boot, wait, hashes, routes, parent)
    c = compare_run(runs["child"], "child", boot, wait, hashes, routes, child)
    exact(runs["child"]["phase_vectors"], runs["parent"]["phase_vectors"], "W29.paired_cold_gprs")
    exact(c, p, "W29.paired_native_bootstrap")
    return {"result": "compatible-evidence", "scope": "fixed-nominal-software-only",
            "w28_boot_sha256": BOOT_SHA, "w29_observations_sha256": report_sha,
            "code_sha256": hashes, "coverage_per_run": counts,
            "reported_boundary": report["boundary"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path, help="local w29-cold-evidence/v1 JSON")
    parser.add_argument("--w28", default=os.environ.get("W28_HERE"), help="directory with W28 reports")
    parser.add_argument("--parent-code", default=os.environ.get("W29_PARENT_CODE"), help="local W28 CODE")
    parser.add_argument("--child-code", default=os.environ.get("W29_CHILD_CODE"), help="local W29 CODE")
    args = parser.parse_args(argv)
    if not all((args.w28, args.parent_code, args.child_code)):
        parser.error("specify local W28 report directory and both CODE roles (flags or environment)")
    try:
        result = verify(args.w28, args.parent_code, args.child_code, args.observations)
    except VerificationError as exc:
        print(f"cold: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
