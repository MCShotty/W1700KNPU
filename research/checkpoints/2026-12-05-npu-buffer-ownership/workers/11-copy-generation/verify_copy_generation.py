#!/usr/bin/env python3
"""Read-only verification of the s1–s7 named GDMA document projections."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

import copy_generation_pins as pins


class EvidenceError(ValueError):
    pass


def read_catalog(root):
    """Read only the seven named text files in a caller-supplied local checkout."""
    root = Path(root).resolve(strict=True)
    inputs = {}
    for sid, relative in pins.PATHS.items():
        path = (root / relative).resolve(strict=True)
        if not path.is_relative_to(root) or not path.is_file():
            raise EvidenceError(f"{sid}: not a regular source file under the checkout")
        inputs[sid] = path.read_bytes()
    return inputs


def _pairs_without_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _non_json_constant(value):
    raise ValueError(f"non-JSON constant {value}")


def _same(where, actual, expected):
    # Unlike Python equality, compare JSON types (1 is neither true nor 1.0).
    def encoded(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    try:
        equal = encoded(actual) == encoded(expected)
    except (TypeError, ValueError) as e:
        raise EvidenceError(f"{where}: invalid value") from e
    if not equal:
        raise EvidenceError(f"{where}: differs from the named source projection")


def _checked_json(sid, text, expected):
    try:
        obj = json.loads(text, object_pairs_hook=_pairs_without_duplicates,
                         parse_constant=_non_json_constant)
    except ValueError as e:
        raise EvidenceError(f"{sid}: invalid receipt: {e}") from e
    if not isinstance(obj, dict):
        raise EvidenceError(f"{sid}: receipt must be a JSON object")
    _same(f"{sid} keys", sorted(obj), sorted(expected))
    for key, value in expected.items():
        _same(f"{sid}.{key}", obj[key], value)
    return obj


def _pin_passages(sid, lines, blocks):
    for start, block in blocks.items():
        expected = block.splitlines()
        _same(f"{sid}:{start}-{start + len(expected) - 1}",
              lines[start-1:start-1 + len(expected)], expected)


def _route_channels(owners, report_lines):
    # s2 contains caller/site/hart, not channel. Take channels from s4's named
    # callers/sites, never by row alignment with the s3 test inputs.
    owner_section = " ".join(report_lines[43:49])
    rows = re.findall(r"`(0x[0-9a-f]+)` -> channel (\d+) at\s+`(0x[0-9a-f]+)`", owner_section)
    by_site = {(caller, site): int(channel) for caller, channel, site in rows}
    if len(rows) != len(by_site) or by_site != pins.CHANNEL_BY_SITE:
        raise EvidenceError("s4:44-49: unexpected caller/site/channel bindings")
    result = []
    for row in owners["known_root_routes"]:
        last = row["route"][-1]
        key = (row["immediate_caller"], last["call"])
        if key not in by_site:
            raise EvidenceError("s2/s4: no channel binding for a recorded call site")
        result.append({**row, "channel": by_site[key]})
    if {(r["hart"], r["channel"]) for r in result} != set(pins.PAIRS):
        raise EvidenceError("s2/s4 route pairs disagree with s5 guard policy")
    return result


def _device_projection(summary):
    by_ct0_offset = {channel * pins.STRIDE + pins.CT0: channel for _, channel in pins.PAIRS}
    writes = [(int(offset, 16), value) for offset, value in summary["writes"]]
    ct0 = [(by_ct0_offset[offset], word) for offset, word in writes if offset in by_ct0_offset]
    if len(ct0) != summary["launches"] or len(ct0) > 1:
        raise EvidenceError("s3: modeled launch count does not match programmed CT0 writes")
    channel, word = ct0[0] if ct0 else (None, None)
    return {
        "command_programmed_in_model": word is not None,
        "programmed_channel": channel,
        "programmed_ct0": word,
        "programmed_length": int(word, 16) >> 16 if word is not None else None,
        "recorded_enable": summary["enable"],  # Summary value, not a time series or bus observation.
        "pre_control_reads": summary["pre_control_reads"],
        "post_done_reads": summary["post_done_reads"],
        "done_clear_write_count": sum(offset == pins.DONE_OFFSET for offset, _ in writes),
        "modeled_copies": summary["copies"],
        "independent_bus_busy_sample": None,
        "raw_done_bit_history": None,
        "explicit_engine_ticket": None,
    }


_RESULT_MEANING = {
    "BUSY": "No ENABLE-clear observation in prelaunch poll; command not programmed.",
    "STALE_DONE": "Preclear readback did not show DONE clear; command not programmed.",
    "TIMEOUT": "No qualifying post-launch DONE-set then ENABLE-clear pair in the guard budget.",
    "ACK_FAILED": "The guard accepted that pair, but DONE-clear acknowledgement readback failed.",
}


def _guard_projection(guard, routes):
    cases = guard["normal_cases"]
    by_caller = {r["immediate_caller"]: r["channel"] for r in routes}
    if {(c["hart"], c["channel"]) for c in cases} != set(pins.PAIRS):
        raise EvidenceError("s3 normal test inputs disagree with s5 guard policy")
    counter = guard["caller_counterexample"]
    guarded_device = _device_projection(counter["guarded_device"])
    # The caller of this named counterexample comes from s4:65, not an s3 ticket.
    if guarded_device["programmed_channel"] != by_caller["0x8400f0c4"]:
        raise EvidenceError("s3/s4: counterexample's modeled CT0 does not agree with caller channel")
    other = []
    for row in guard["other_native_callers"]:
        d = _device_projection(row["device"])
        if d["programmed_channel"] != by_caller.get(row["caller"]):
            raise EvidenceError("s3/s4: caller's modeled CT0 does not agree with route channel")
        other.append({**{k: v for k, v in row.items() if k != "device"}, "device": d})
    failures = {}
    for scenario, row in guard["failure_retention"].items():
        code = row.get("result")
        name = pins.RESULT[code] if code is not None else None
        failures[scenario] = {
            "guard_result_number": code,
            "guard_result": name,
            "source_level_meaning": _RESULT_MEANING.get(name),
            "retained_after_late_modeled_completion": row["retained_after_late_completion"],
            "device": _device_projection(row["device"]),
        }
    return {
        "source": "s3 (paired with s4's instruction-test descriptions)",
        "scope": guard["scope"],
        "reported_passed": guard["passed"],
        "reported_test_elf_sha256": guard["elf_sha256"],
        "poll_limit_in_receipt": guard["poll_limit"],
        "reported_default_elf_separately_in_s4": {"sha256": pins.GUARD_DEFAULT, "poll_limit": 65536},
        "reported_success_case_count": len(cases),
        "normal_lengths_tested": sorted({c["length"] for c in cases}),
        "rejected_owner_limit_count": len(guard["rejected_owners_and_limits"]),
        "failure_retention": failures,
        "caller_counterexample": {
            "caller_from_s4": "0x8400f0c4",
            "conditional_original_ready_before_copy": counter["conditional_original_ready_before_copy"],
            "original_modeled_metadata": counter["original_sequence"],
            "guarded_modeled_metadata": counter["guarded_sequence"],
            "device": guarded_device,
        },
        "other_native_callers": other,
        "stop_inflight_in_model": guard["stop_inflight"],
        "abi_case_count": len(guard["abi_cases"]),
        "coordinator_fault_observation": guard["coordinator_fault_observation"],
        "rejected_mutation_controls_reported": sorted(guard["mutation_controls"]),
    }


def verify_documents(inputs):
    """Check document content and produce projections; no proof by co-location."""
    _same("catalogue", sorted(inputs), sorted(pins.PATHS))
    try:
        text = {sid: blob.decode("utf-8") for sid, blob in inputs.items()}
    except UnicodeError as e:
        raise EvidenceError("source not UTF-8 text") from e
    _pin_passages("s1", text["s1"].splitlines(), pins.S1_BLOCKS)
    report = text["s4"].splitlines()
    _pin_passages("s4", report, pins.S4_BLOCKS)
    _same("s5 source", text["s5"].splitlines(), pins.GDMA_C.splitlines())
    _same("s6 header", text["s6"].splitlines(), pins.GDMA_H.splitlines())
    owners = _checked_json("s2", text["s2"], pins.owners_pin())
    guard = _checked_json("s3", text["s3"], pins.guard_pin())
    ingress = _checked_json("s7", text["s7"], pins.ingress_pin())
    routes = _route_channels(owners, report)
    graph = ingress["ownership_graph"]
    controls = ingress["control_checks"]
    return {
        "verification": "named text document consistency only; not a rerun or hardware evidence",
        "sources": {sid: {"path": path, "input_text_sha256": hashlib.sha256(inputs[sid]).hexdigest()}
                    for sid, path in pins.PATHS.items()},
        "gdma_source_contract": {
            "sources": ["s5:3-5,26-66", "s6:6-20"],
            "separate_gdma_mmio_base": hex(pins.BASE),
            "channel_stride": pins.STRIDE,
            "src_dst_ct0_offsets_in_channel": [0, 4, pins.CT0],
            "done_offset_in_engine": hex(pins.DONE_OFFSET),
            "done_mask": "1 << channel",
            "ct0_enable_mask": hex(pins.ENABLE),
            "ct0_programming": "(length << 16) | 0x23",
            "allowed_hart_channel_pairs": [list(p) for p in pins.PAIRS],
            "ordered_protocol": [
                "Validate inputs (including nonzero poll_limit and length <= 65535)",
                "Poll CT0 for ENABLE clear before programming",
                "Write channel DONE mask with I/O fences and require clear readback",
                "Write source/destination and program CT0 with I/O fences; no CT1 write",
                "Poll DONE; if the channel bit is set, read CT0 and require ENABLE clear",
                "Write channel DONE mask with I/O fences and require clear readback before OK",
            ],
            "results": {name: i for i, name in enumerate(pins.RESULT)},
            "poll_limit_units": "observations, not elapsed microseconds",
            "serialization": "caller responsibility; owning hart with IRQs gated",
            "scope": "A CPU programming sequence, not a bus-busy monitor, generation ticket, visibility guarantee, or domain drain. Zero length is a programmed control value, not a proven hardware behavior.",
        },
        "known_routes": {
            "sources": ["s2", "s4:40-54"],
            "reported_code_sha256": owners["code_sha256"],
            "reported_export_sha256": owners["export_sha256"],
            "scope": owners["scope"],
            "owner_inventory_closed": False,
            "routes": routes,
        },
        "guard_receipt": _guard_projection(guard, routes),
        "mailbox_stop_receipt": {
            "source": "s7 (no link to a GDMA launch)",
            "scope": ingress["scope"],
            "full_owner": ingress["full_owner"],
            "stop_prefix": ingress["stop_prefix"],
            "mailbox_serial": ingress["mailbox"]["serial"],
            "wire_sha256": ingress["mailbox"]["wire_sha256"],
            "reported_lineage_within_receipt": ingress["lineage"],
            "coverage": ingress["coverage"],
            "control_checks": controls,
            "worker_probe": graph["worker_probe"],
            "mailbox_authorizes_reclaim_or_restart": ingress["mailbox"]["authorizes_reclaim_or_restart"],
        },
        "checked_links": [
            "s1/s2: the labeled retail CODE digest agrees; no boot/session or ELF identity follows",
            "s2/s4: exact static caller and call-site bindings to channel, for the known routes only",
            "s3/s4/s5/s6: tested pairs, recorded CT0/write patterns and result codes agree with the documented guard contract; no build/image match or physical act is inferred",
            "s7: mailbox/STOP lineage is reported within the same-owner receipt; host, PPE and radio observations remain separate",
        ],
        "generation_identity": {
            "engine_generation_observed": None,
            "matching_engine_ticket_established": False,
            "copy_to_mailbox_stop_generation_link_established": False,
            "reason": "No explicit generation/ticket binding in this catalogue. Register words, test metadata sequences, artifact hashes, STOP epoch, and proximity are not engine identities.",
        },
        "drain_protection": {
            "modeled_drain_fields_named_in_s7": sorted({field for row in controls.values()
                                                       for field in row["drain_fields_reached_by_model"]}),
            "five_named_retirement_edges_in_s7": {edge: graph["edge_platform_retirement"][edge]
                                                  for edge in pins.RETIRE_EDGES},
            "all_s7_retirement_edges": graph["edge_platform_retirement"],
            "five_domain_abi_mapping_established": False,
            "all_five_drain_domains_protected_proven": False,
            "platform_retirement_proven": graph["platform_retirement_proven"],
            "reclaimable_proven": graph["reclaimable_proven"],
            "pending_tx_owner": graph["pending_tx_owner"],
            "reason": "s7 names retirement edges, not a five-bit ABI mapping. Worker park/INGRESS, CPU programming, DONE and even a matched per-copy ticket would not establish mapped-memory visibility, producer closure or joint platform retirement.",
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="local project checkout containing s1–s7")
    args = parser.parse_args(argv)
    try:
        projection = verify_documents(read_catalog(args.root))
    except (OSError, EvidenceError) as e:
        print(f"copy-generation: {e}", file=sys.stderr)
        return 2
    print(json.dumps(projection, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
