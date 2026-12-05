"""Offline static join for the documented hart2 RX public-entry paths."""
import argparse
from collections.abc import Mapping
import json
from pathlib import Path
import re

from rx_callers import (CODE_SHA256, HART, PATHS, RX, S1_ROLES, S1_SETUP,
                        WORKER, ValidationError, attest_code)
from rx_manifests import C_FORWARD, C_PUBLISH, COLD_ROLES, read_manifests

W24_SOURCE = 0x84058800  # design input, not a measured region or an ELF VMA pin
SHA256 = re.compile(r"[0-9a-f]{64}")


def _same(actual, expected, relation):
    if actual != expected:
        raise ValidationError(f"hash/site join failed: {relation}")


def _subjects(boot, outer, pair):
    subjects = {}
    for role in COLD_ROLES:
        pre = boot["cohorts"][role]["pre"]
        subjects[role] = (pre["code"]["sha256"], pre["runtime_data"]["sha256"])
    _same(boot["sites"]["rx_service"], RX, "cold public site ↔ caller target")
    _same(boot["sites"]["worker"], WORKER, "cold worker ↔ documented caller")
    _same(outer["parent"], subjects["w22"][0], "standalone native reference ↔ cold W22 CODE")
    build = pair["build"]
    _same(build["parent"], boot["publisher_pair"], "publisher pair reference")
    _same(build["parent_code"], subjects["publisher"][0], "build parent ↔ cold publisher CODE")
    _same(build["target"], boot["sites"]["source_writer"], "build target ↔ cold source forward")
    _same(build["original"], boot["sites"]["original_writer"], "native forward site identity")
    for name in ("candidate", "repeated"):
        row = pair["loader"]["rows"][name]
        _same((row["code"], row["data"]), (build["code"], build["data"]), f"{name} ↔ packaged pair")
        _same(row["copied"], row["code"], f"{name}: copied CODE")
        _same((row["code"], row["runtime_data"]), subjects["forward"], f"{name} ↔ cold forward")
    return subjects


def _paths():
    paths = []
    for path in PATHS:
        earlier_li, prior, branch, a1, a0, call = path.expected()
        paths.append({
            "band": path.band,
            "predecessor_a0_load": earlier_li.record(),
            "unchecked_halfword_before_predecessor_call": prior.pc - 2,
            "predecessor_call": prior.record(),
            "branch_to_argument_setup": branch.record(),
            "a1_setup": a1.record(),
            "a1_expression": "(s0 - 6) modulo 2**32",
            "a0_setup": a0.record(),
            "rx_call": call.record(),
        })
    return paths


def _caller_cohorts(code_images):
    if code_images is None:
        code_images = {}
    if not isinstance(code_images, Mapping) or set(code_images) - CODE_SHA256.keys():
        raise ValidationError("code_images must map known roles to immutable CODE bytes")
    rows = {}
    for role, digest in CODE_SHA256.items():
        row = {"code_sha256": digest, "status": "documented-s1" if role in S1_ROLES else "not-attested"}
        if role in code_images:
            row.update(attest_code(role, code_images[role]))
            row["status"] = "pinned-bytes-decoded"
        rows[role] = row
    return rows


def _selection(selected, subjects, callers, outer):
    if selected is None:
        return None
    if (type(selected) is not tuple or len(selected) != 2
            or any(type(s) is not str or not SHA256.fullmatch(s) for s in selected)):
        raise ValidationError("selected must be (lowercase CODE SHA-256, lowercase runtime-DATA SHA-256)")
    code, runtime = selected
    cold_role = next((role for role, key in subjects.items() if key == selected), None)
    caller_row = next((row for row in callers.values() if row["code_sha256"] == code), None)
    return {
        "code_sha256": code,
        "runtime_data_sha256": runtime,
        "cold_cohort": cold_role,
        "caller_status_by_code": caller_row["status"] if caller_row is not None else "not-attested",
        "standalone_native_code_matches": code == outer["parent"],
        "integrated_run_scope": "bounded-cold-nonentry" if cold_role else "no-matching-catalogued-run",
        "rx_service_execution": "not-observed-in-cold-window" if cold_role else "not-evidenced",
    }


def build_report(*, documents=None, code_images=None, selected=None):
    """Build a report from the reviewed facts or a validated local s2/s3/s4 bundle.

    `code_images`, if present, contains whole immutable bytes by pinned role.
    `selected` is an offline identity query, not a target or a selection action.
    No file names, caller guesses or self-supplied digests can upgrade a claim.
    """
    manifests, provenance = read_manifests(documents)
    boot, outer, pair = (manifests[source] for source in ("s2", "s3", "s4"))
    subjects = _subjects(boot, outer, pair)
    callers = _caller_cohorts(code_images)
    cold = {}
    for role, (code, runtime) in subjects.items():
        row = boot["cohorts"][role]
        cold[role] = {
            "code_sha256": code, "runtime_data_sha256": runtime,
            "caller_status_by_code": callers[role]["status"],
            "first_site_per_hart": row["first_site_per_hart"],
            "closed_sample_count": len(row["parked_samples"]),
            "observed_sites": row["observed_sites"],
            "scope": "bounded-cold-nonentry",
        }
    build = pair["build"]
    file_hash = provenance["s4"]["file_sha256"]
    return {
        "schema": "offline-hart2-rx-join/v1",
        "inputs": provenance,
        "caller_coverage": {
            "mode": "static-only", "hart_documented": HART,
            "worker_pc": WORKER, "public_rx_pc": RX,
            "native_abi_reference": "s5:4,25–31,109–140",
            "s1_constant_setup": S1_SETUP.record(),
            "paths": _paths(), "code_cohorts": callers,
        },
        "cold_nonentry": {
            "source": "s2", "scope": boot["scope"], "sites": boot["sites"],
            "cohorts": cold, "forced_ready": boot["forced_ready"],
            "observer_writes": boot["observer_writes"],
            "full_pair_reference": boot["full_pair"],
            "full_pair_reference_equals_s4_file_sha256": (
                None if file_hash is None else boot["full_pair"] == file_hash
            ),
        },
        "standalone_coverage": {
            "source": "s3", "scope": "separate-callable-comparison",
            "native_reference_code_sha256": outer["parent"],
            "active_outer": outer["active_outer"],
            "proposal_build": outer["build"], "linked_into_candidate": outer["linked_into_candidate"],
            "modeled_instruction_inputs": outer["modeled_instruction_inputs"],
            "case_count": len(outer["cases"]), "cases": outer["cases"],
        },
        "selected_integrated_coverage": {
            "offline_selection": _selection(selected, subjects, callers, outer),
            "w24_service": "not-evidenced",
            "w24_attested_identity": None,
            "historical_forward": {
                "scope": "loader-identity-and-cold-nonentry-only",
                "production_selected": pair["production_selected"],
                "cold_cohort": "forward", "loader_rows": ["candidate", "repeated"],
                "code_sha256": build["code"], "packaged_data_sha256": build["data"],
                "runtime_data_sha256": subjects["forward"][1],
                "build_parent_code_sha256": build["parent_code"],
                "loader_comparison_code_sha256": pair["loader"]["rows"]["parent"]["code"],
                "forward_edge_metadata": {k: build[k] for k in ("site", "link", "original", "target")},
            },
        },
        "w24_design_only": {
            "public_rx_pc": RX, "source_pc": W24_SOURCE,
            "c_forward_pc": C_FORWARD, "c_publisher_pc": C_PUBLISH,
            "eligible_full_a0_values": [0, 1], "requires_normal_inputs": True,
            "preserve_all_original_caller_instructions": True,
        },
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--boot", type=Path, metavar="JSON", help="use s2 instead of the reviewed fields")
    p.add_argument("--outer", type=Path, metavar="JSON", help="use s3 instead of the reviewed fields")
    p.add_argument("--full-pair", type=Path, metavar="JSON", help="use s4 instead of the reviewed fields")
    p.add_argument("--selected", nargs=2, metavar=("CODE_SHA256", "RUNTIME_DATA_SHA256"),
                   help="look up this exact identity; makes no changes")
    args = p.parse_args(argv)
    paths = {"s2": args.boot, "s3": args.outer, "s4": args.full_pair}
    provided = sum(path is not None for path in paths.values())
    if provided not in (0, len(paths)):
        p.error("--boot, --outer and --full-pair must be supplied together")
    try:
        docs = {source: path.read_bytes() for source, path in paths.items()} if provided else None
        selected = None if args.selected is None else tuple(args.selected)
        result = build_report(documents=docs, selected=selected)
    except (OSError, ValidationError) as exc:
        p.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
