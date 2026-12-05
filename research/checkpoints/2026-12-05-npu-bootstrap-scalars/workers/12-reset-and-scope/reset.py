"""Read-only nominal full-reset metadata checks (s1/s2), not a reset runner.

Use check() with W29_HERE and W30_HERE pointing to checkpoint directories,
or pass paths to their BOOT.json files. W29.child is the W29 baseline;
W29.parent is the W28 reference. Only the W29 nominal fields documented
for W30 are used. No W30 receipt version or new trace keys are assumed.
Counts and digests are compared as reported, not derived from raw events.
Closed admission is checked only at the two recorded park samples.

The full-reset event producer is a fixture. Its W29 read-route annotations
are ordinary bootstrap reads, not a delivery path. The three separate W30
volatile reads of the same CPU-local force byte (nominally zero, s1) are
not individual observations in BOOT. The optional s3 check is separate:
it checks W29 host-side completion metadata, including ordinary regmap
status reads, not physical delivery or consumption of a reply payload.
A genuine PCI-led model run needs independent execution evidence of PCI
host -> mt76 -> provider -> six guest callbacks -> real nested inner
return. Neither summary proves that outer path, a complete probe, or
endpoint activation. No hardware, harnesses, messages or resource setters
are used by this checker.
"""

import argparse
import json
import os
import re
from pathlib import Path


class EvidenceError(ValueError):
    """The supplied metadata is missing, malformed, or not nominal."""


_COUNTS = {"limit_reads": 2048, "descriptor_events": 8192, "ids": 2048}
_DIGESTS = ("descriptor_hash", "id_order", "fills", "fields", "l2_hash",
            "nominal_events", "workers")
_HARTS = tuple(str(hart) for hart in range(8))
_SIDES = ("parent", "child")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_FIXTURE_FLAGS = {"fixture_producer": True, "physical": False,
                  "forced_ready": False, "denial_cases_run": False}
_W29_CODE = "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713"
_W29_READS = ("w29_read_byte",) + ("w29_read_word",) * 4 + ("w29_read_byte",)
_HOST_APIS = (18, 32, 8, 23, 7, 12)
_HOST_EVENTS = ("bus-return", "regmap-status", "command-ret", "caller-resume")
_BUFFER_SCOPE = ("CPU instructions in the 12-byte shared source after bus return "
                 "until command caller resumes")
_NOT_EVIDENCE_FOR = ("outer PCI/mt76 ingress", "physical delivery",
                     "complete PCI probe", "endpoint activation")


def _need(condition, at, why):
    if not condition:
        raise EvidenceError(f"{at}: {why}")


def _object(value, at, *required):
    _need(isinstance(value, dict), at, "expected an object")
    for name in required:
        _need(name in value, f"{at}.{name}", "missing")
    return value


def _array(value, at, size):
    _need(isinstance(value, list) and len(value) == size, at,
          f"expected an array of {size} entries")
    return value


def _int_is(value, expected):
    return type(value) is int and value == expected


def _u32(value):
    return type(value) is int and 0 <= value < 2**32


def _digest(value, at):
    _need(isinstance(value, str) and _HEX64.fullmatch(value), at,
          "expected a lowercase 64-digit hex digest")


def _flags(value, at, expected):
    for name, flag in expected.items():
        _need(value.get(name) is flag, f"{at}.{name}", f"expected {str(flag).lower()}")


def _cohort(value, at):
    row = _object(value, at, *_COUNTS, *_DIGESTS, "samples", "terminal", "pre")
    for name, count in _COUNTS.items():
        _need(_int_is(row[name], count), f"{at}.{name}", f"expected integer {count}")
    for name in _DIGESTS:
        _digest(row[name], f"{at}.{name}")
    for i, sample in enumerate(_array(row["samples"], f"{at}.samples", 2)):
        here = f"{at}.samples[{i}]"
        _object(sample, here, "admission", "parked")
        _need(_int_is(sample["admission"], 0), f"{here}.admission", "not closed (integer 0)")
        parked = _array(sample["parked"], f"{here}.parked", len(_HARTS))
        _need(all(_int_is(p, 1) for p in parked), f"{here}.parked", "not all eight parked")
    terminal = _object(row["terminal"], f"{at}.terminal", *_HARTS)
    _need(len(terminal) == len(_HARTS) and all(_u32(pc) for pc in terminal.values()),
          f"{at}.terminal", "expected one RV32 terminal PC per hart")
    pre = _object(row["pre"], f"{at}.pre", "code")
    code = _object(pre["code"], f"{at}.pre.code", "base", "bytes", "sha256")
    _need(_u32(code["base"]) and _u32(code["bytes"]) and
          0 < code["bytes"] <= 2**32 - code["base"], f"{at}.pre.code", "invalid CODE span")
    _digest(code["sha256"], f"{at}.pre.code.sha256")
    return row


def _boot(value, generation):
    at = f"{generation}.BOOT"
    report = _object(value, at, "cohorts")
    if generation == "W29":
        _need(report.get("schema") == "w29-nominal-cold/v1", f"{at}.schema",
              "expected the W29 nominal reset schema")
        _need(report.get("scope") == "nominal-fixture-full-reset/checked-W28-W29/no-denied-requests",
              f"{at}.scope", "expected the recorded W29 reset scope")
    _flags(report, at, _FIXTURE_FLAGS)
    rows = _object(report["cohorts"], f"{at}.cohorts", *_SIDES)
    return {s: _cohort(rows[s], f"{at}.cohorts.{s}") for s in _SIDES}


def _code_id(row):
    return tuple(row["pre"]["code"][key] for key in ("base", "bytes", "sha256"))


def compare(w29_boot, w30_boot) -> dict:
    """Compare parsed BOOT documents; raise EvidenceError on any mismatch."""
    w29, w30 = _boot(w29_boot, "W29"), _boot(w30_boot, "W30")
    reference = w29["child"]
    w29_code = _code_id(reference)
    _need(w29_code[2] == _W29_CODE, "W29.BOOT.cohorts.child.pre.code.sha256",
          "not the checked W29 ancestor")
    _need(_code_id(w30["parent"]) == w29_code, "W30.BOOT.cohorts.parent.pre.code",
          "does not identify the W29 child CODE")
    _need(_code_id(w30["child"])[2] != w29_code[2], "W30.BOOT.cohorts.child.pre.code.sha256",
          "the W30 candidate must differ from W29")

    # These are provenance annotations, not semantic reset effects. Do not
    # infer absence of reads from an unannotated cohort or compare W30 labels.
    reads = reference.get("source")
    _need(reads == [[0, label] for label in _W29_READS] and
          all(type(entry[0]) is int for entry in reads), "W29.BOOT.cohorts.child.source",
          "unexpected ordinary read annotation sequence")
    _need(w29["parent"].get("source") == [], "W29.BOOT.cohorts.parent.source",
          "expected the unannotated W28 reference")

    # Per-run runtime snapshots and the linked CODE metadata are not effect
    # digests. Only pre.code is used above, for the recorded CODE lineage.
    compared = (("W29", "parent", w29["parent"]), ("W30", "parent", w30["parent"]),
                ("W30", "child", w30["child"]))
    for generation, side, row in compared:
        for name in (*_DIGESTS, "terminal"):
            _need(row[name] == reference[name], f"{generation}.BOOT.cohorts.{side}.{name}",
                  "does not match the W29 child")
    return {
        "scope": "offline nominal fixture full reset",
        "event_producer": "fixture",
        "physical": w30_boot["physical"],
        "forced_ready": w30_boot["forced_ready"],
        "denial_cases_run": w30_boot["denial_cases_run"],
        "counts": {name: reference[name] for name in _COUNTS},
        "matched_digests": {name: reference[name] for name in _DIGESTS},
        "park_samples": [{"harts_parked": sum(s["parked"]), "admission_closed": s["admission"] == 0}
                         for s in reference["samples"]],
        "terminal_metadata_matches": True,
        "w30_parent_pre_code_matches_w29_child": True,
        "compared_to_w29_child": [f"{generation}.{side}" for generation, side, _ in compared],
        "w29_child_ordinary_read_annotations": [label for _, label in reads],
        "not_evidence_for": list(_NOT_EVIDENCE_FOR),
    }


def summarize_w29_host_completion(value) -> dict:
    """Check the known s3 metadata only; not an adapter for any W30 host trace."""
    at = "W29.HOST_COMPLETION"
    doc = _object(value, at, "cohorts", "buffer_read_scope")
    _need(doc.get("schema") == "w29-host-completion/v1", f"{at}.schema",
          "expected W29 host completion, not BOOT")
    _flags(doc, at, {"physical": False, "new_messages": False,
                     "includes_modeled_kernel_memcpy": False})
    _need(doc["buffer_read_scope"] == _BUFFER_SCOPE, f"{at}.buffer_read_scope",
          "unexpected CPU source-read observation window")
    cohorts = _object(doc["cohorts"], f"{at}.cohorts", *_SIDES)
    replies = {}
    for side in _SIDES:
        there = f"{at}.cohorts.{side}"
        rows = _array(cohorts[side], there, len(_HOST_APIS))
        replies[side] = []
        for i, (row, api) in enumerate(zip(rows, _HOST_APIS)):
            here = f"{there}[{i}]"
            _object(row, here, "api", "phase", "events", "post_reply_flag_reads",
                    "post_reply_source_reads", "link", "sp", "resume", "real_return", "bus_reply")
            _need(_int_is(row["api"], api), f"{here}.api", "unexpected recorded call order")
            _need(row["phase"] == "replied" and row["events"] == list(_HOST_EVENTS),
                  f"{here}.events", "missing nominal host completion sequence")
            flags = _array(row["post_reply_flag_reads"], f"{here}.post_reply_flag_reads", 1)
            _need(_int_is(flags[0], 7), f"{here}.post_reply_flag_reads", "unexpected status annotation")
            _need(row["post_reply_source_reads"] == [], f"{here}.post_reply_source_reads",
                  "expected no recorded CPU source reads in scope")
            ret = _array(row["real_return"], f"{here}.real_return", 4)
            _need(all(_u32(v) for v in (*ret, row["link"], row["sp"], row["resume"])) and
                  ret[1:] == [row["link"], row["sp"], 0] and row["resume"] == row["link"],
                  f"{here}.real_return", "return record inconsistent with link, stack, or resume")
            _digest(row["bus_reply"], f"{here}.bus_reply")
            replies[side].append(row["bus_reply"])
    _need(replies["parent"] == replies["child"], f"{at}.cohorts", "reply digests differ")
    return {
        "observation": "software host-side completion, separate from the reset fixture",
        "calls_per_cohort": {s: len(cohorts[s]) for s in _SIDES},
        "event_order": list(_HOST_EVENTS),
        "ordinary_post_reply_flag_read_annotation": list(cohorts["child"][0]["post_reply_flag_reads"]),
        "buffer_read_scope": doc["buffer_read_scope"],
        "cpu_shared_source_reads_in_scope": 0,
        "includes_modeled_kernel_memcpy": doc["includes_modeled_kernel_memcpy"],
        "physical": doc["physical"],
        "not_evidence_for": list(_NOT_EVIDENCE_FOR),
    }


def _unique_object(pairs):
    value = {}
    for name, member in pairs:
        _need(name not in value, "JSON", "duplicate object member")
        value[name] = member
    return value


def _load(path):
    try:
        with Path(path).open(encoding="utf-8") as stream:
            return json.load(stream, object_pairs_hook=_unique_object)
    except (OSError, ValueError) as exc:
        raise EvidenceError(f"{path}: {exc}") from exc


def _boot_path(path, env):
    if path is not None:
        return path
    directory = os.environ.get(env)
    _need(bool(directory), env, "set the checkpoint directory or pass an explicit BOOT.json path")
    return Path(directory) / "BOOT.json"


def check(w29_boot=None, w30_boot=None, *, w29_host_completion=None) -> dict:
    """Read supplied local metadata; never fall back to synthetic data."""
    report = compare(_load(_boot_path(w29_boot, "W29_HERE")),
                     _load(_boot_path(w30_boot, "W30_HERE")))
    if w29_host_completion is not None:
        report["separate_w29_host_completion"] = summarize_w29_host_completion(_load(w29_host_completion))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check local nominal W29/W30 BOOT metadata")
    parser.add_argument("--w29-boot", help="W29 BOOT.json (default: $W29_HERE/BOOT.json)")
    parser.add_argument("--w30-boot", help="W30 BOOT.json (default: $W30_HERE/BOOT.json)")
    parser.add_argument("--w29-host-completion", help="optional, separate W29 HOST_COMPLETION.json")
    args = parser.parse_args()
    try:
        result = check(args.w29_boot, args.w30_boot, w29_host_completion=args.w29_host_completion)
    except EvidenceError as exc:
        parser.exit(1, f"reset evidence: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
