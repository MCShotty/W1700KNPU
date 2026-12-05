"""Read-only adapter for the recorded W25/W26 images; no project runtime imports."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import sys

import w26_contract as w26

# The PAIR identity cited by SOURCE, LINKED and BOOT (s15/s16/s17).
PAIR_SHA256 = "f61f955d695863bdbdd8d21d1636dc453cf63ed6c41b7f9b9d6b8690ac1a3550"
BOOT_KEYS = ("small", "regular", "zero")
_GETTERS = ((0x8A, 0x84004ECA), (0x12, 0x84004EEE), (0x1D, 0x84004F2C))
_PUBLIC = [["entry", 0, w26.BOOT_ENTRY, 0x84000170], ["returned", 0, 0x84000170, 0]]
_SOURCE_FILES = ("fill.c", "pool.ld", "routes.S")
_JSON_LIMIT = 512 * 1024


@dataclass(frozen=True)
class BootCounts:
    halfwords: tuple[tuple[str, int], ...]
    parent_c_entries: int
    child_c_entries: int
    fixed_stores: int | None  # None: legacy record, not an observed zero
    wait_entries: int
    allocated_ids: int
    descriptors: int


@dataclass(frozen=True)
class ActualInputs:
    elf: bytes = field(repr=False)
    parent_code: bytes = field(repr=False)
    child_code: bytes = field(repr=False)
    report: w26.ActualValidationReport
    boot: BootCounts
    source_file_bytes: tuple[tuple[str, int], ...]
    pair_sha256: str


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise w26.ContractError(message)


def _objects(pairs):
    obj = {}
    for key, val in pairs:
        _require(key not in obj, f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _constant(value):
    raise w26.ContractError(f"invalid JSON constant: {value}")


def _json_record(path: Path, pin: str | None = None) -> tuple[dict, str]:
    blob = w26._read_regular(path, _JSON_LIMIT)
    digest = sha256(blob).hexdigest()
    _require(pin is None or digest == pin, f"{path.name}: digest mismatch")
    try:
        obj = json.loads(blob.decode("utf-8"), object_pairs_hook=_objects, parse_constant=_constant)
    except (ValueError, RecursionError) as exc:
        raise w26.ContractError(f"{path.name}: malformed JSON: {exc}") from None
    _require(type(obj) is dict, f"{path.name}: expected an object")
    return obj, digest


def _fill_hashes(n: int, zero: bool) -> tuple[str, str]:
    # loop_trace.py hashes offset/value <IH records and the final <H table (s10).
    ordered, contents = sha256(), sha256()
    for i in range(n):
        value = 0 if zero else i
        ordered.update(struct.pack("<IH", 2 * i, value))
        contents.update(struct.pack("<H", value))
    return ordered.hexdigest(), contents.hexdigest()


def _chronology(routes, fill_hashes, reads):
    # Fixed store labels/values from pool_boot.py's actual producer (s8).
    return [
        ["store", "secondary-pop-selector", 4, 0x1C],
        ["store", "secondary-pop-companion", 4, 0],
        ["store", "secondary-put-selector", 4, 0x1D],
        ["store", "secondary-put-companion", 4, 0],
        ["store", "regular-pop-selector", 4, 0x13],
        ["store", "regular-pop-companion", 4, 0],
        ["store", "regular-put-selector", 4, 0x14],
        ["store", "regular-put-companion", 4, 0],
        ["getter", *_GETTERS[0]],
        ["store", "secondary-pointer", 4, "8a"],
        ["fill", "small", routes["small"].halfwords, fill_hashes["small"][0]],
        ["store", "secondary-consumer", 2, 0],
        ["store", "secondary-producer", 2, 0],
        ["getter", *_GETTERS[1]],
        ["store", "regular-pointer", 4, "12"],
        ["fill", "regular", routes["regular"].halfwords, fill_hashes["regular"][0]],
        *[event for pc, ready in reads for event in (
            [["resident", pc, ready]] + ([] if ready else [["wait", 100, 0x84004F16]])
        )],
        ["fill", "zero", routes["zero"].halfwords, fill_hashes["zero"][0]],
        ["getter", *_GETTERS[2]],
        ["store", "last-pointer", 4, "1d"],
        ["store", "regular-consumer", 2, 0],
        ["store", "regular-producer", 2, 0],
    ]


def verify_boot(boot: dict, *, pair_sha256: str, report: w26.ActualValidationReport) -> BootCounts:
    """Check the recorded normal cold cohort, not a rerun or a hardware claim."""
    try:
        return _verify_boot(boot, pair_sha256, report)
    except (KeyError, TypeError, AttributeError, IndexError):
        raise w26.ContractError("BOOT.json: missing or malformed record fields") from None


def _verify_boot(boot, pair_sha256, report):
    _require((boot["schema"], boot["scope"], boot["pair"]) == (
        "w26-pool-cold/v1", "two-loader-resets/normal-cold/pre-use-pool-initialization", pair_sha256
    ), "BOOT.json: schema, scope or PAIR binding mismatch")
    _require(all(boot.get(k) is False for k in ("physical", "observer_writes", "forced_ready")),
             "BOOT.json: not the passive, nonphysical cohort")
    routes = {r.key: r for r in report.routes}
    fills = {k: _fill_hashes(routes[k].halfwords, k == "zero") for k in BOOT_KEYS}
    functions = {f.name: f for f in report.functions}
    expected_sources = [dict(loop=k, entry=routes[k].callee_vma, link=routes[k].call_pc + 4,
                             count=routes[k].halfwords) for k in BOOT_KEYS]
    observations = boot["initializer"]
    expanded = "sequence" in observations["child"]
    _require(expanded == ("sequence" in observations["parent"]), "BOOT.json: partial expanded sequence")
    reads = observations["parent"]["resident_reads"]
    _require(type(reads) is list and len(reads) >= 2 and all(
        type(row) is list and len(row) == 2 and type(row[1]) is bool and
        row == [0x84004F16 if i else 0x84004F0A, i == len(reads) - 1]
        for i, row in enumerate(reads)
    ), "BOOT.json: missing native wait and nonzero recheck")
    waits = len(reads) - 1
    sequence = _chronology(routes, fills, reads) if expanded else None
    delta = report.delta
    for side, code_sha in (("parent", delta.parent_code_sha256), ("child", delta.child_code_sha256)):
        row = boot["cohorts"][side]
        _require(row["pre"]["code"] == dict(base=delta.code_base, bytes=delta.code_file_bytes, sha256=code_sha),
                 f"BOOT.json {side}: CODE fingerprint mismatch")
        _require((row["allocated_id_count"], row["descriptor_count"]) == (2048, 8192),
                 f"BOOT.json {side}: cold count mismatch")
        obs = observations[side]
        _require(obs["public"] == _PUBLIC and obs["reinit_public_entries"] == 0,
                 f"BOOT.json {side}: wrong public invocation")
        _require(obs["rejoin_order"] == list(BOOT_KEYS) and obs["resident_reads"] == reads and
                 obs["wait_entries"] == waits, f"BOOT.json {side}: wrong joins or wait count")
        _require(len(obs["getters"]) == len(_GETTERS) and all(
            type(got) is list and len(got) == 3 and got[:2] == list(expected) and
            type(got[2]) is int and 0 < got[2] < (1 << 32) and got[2] % 16 == 0
            for got, expected in zip(obs["getters"], _GETTERS)
        ), f"BOOT.json {side}: wrong getter sequence")
        _require(obs["sources"] == (expected_sources if side == "child" else []),
                 f"BOOT.json {side}: source-entry count/PC/link/arguments mismatch")
        _require(obs.get("pointer_publications_match", not expanded) is True,
                 f"BOOT.json {side}: missing pointer equality")
        _require(type(obs["loops"]) is dict and set(obs["loops"]) == set(BOOT_KEYS),
                 f"BOOT.json {side}: wrong loop set")
        for key in BOOT_KEYS:
            route, loop = routes[key], obs["loops"][key]
            _require((loop["halfwords"], loop["rejoin"], loop["ordered"], loop["contents"]) ==
                     (route.halfwords, route.join, *fills[key]) and loop["all_registers_matched"] is True,
                     f"BOOT.json {side}: wrong {key} count, join, effects or registers")
            pcs = loop["store_pcs"]
            f = functions[route.callee]
            _require(pcs == [route.site] if side == "parent" else (
                type(pcs) is list and bool(pcs) and all(type(pc) is int and pc % 2 == 0 and
                                                       f.vma <= pc < f.vma + f.size for pc in pcs)
                and pcs == sorted(set(pcs))
            ), f"BOOT.json {side}: wrong {key} store provenance")
        if expanded:
            _require(obs["sequence"] == sequence, f"BOOT.json {side}: wrong expanded store/fill chronology")
    stores = sum(row[0] == "store" for row in sequence) if expanded else None
    return BootCounts(tuple((k, routes[k].halfwords) for k in BOOT_KEYS), 0, len(expected_sources),
                      stores, waits, 2048, 8192)


def _paths() -> dict[str, Path]:
    keys = ("W26_ROOT", "W26_HERE", "W25_HERE", "W26_ELF", "W26_PARENT_CODE", "W26_CHILD_CODE")
    missing = [k for k in keys if not os.environ.get(k)]
    _require(not missing, "missing local path variables: " + ", ".join(missing))
    return {k: Path(os.environ[k]) for k in keys}


def actual_inputs() -> ActualInputs:
    """Read and verify just the named local artifacts. Never imports/runs producers."""
    _require(os.environ.get("W26_ACTUAL") == "1", "actual input checks require W26_ACTUAL=1")
    p = _paths()
    pair, pair_sha = _json_record(p["W26_HERE"] / "PAIR.json", PAIR_SHA256)
    build = pair["build"]  # exact file pin checked before accessing the producer fields
    previous, _ = _json_record(p["W25_HERE"] / "PAIR.json", build["parent"])
    pins = w26.ACTUAL_PINS
    _require((previous["build"]["code"], build["parent_code"], build["code"], build["elf"]) ==
             (pins.parent_code_sha256, pins.parent_code_sha256, pins.child_code_sha256, pins.elf_sha256),
             "PAIR.json: ELF/CODE pins disagree")
    elf = w26._read_regular(p["W26_ELF"], w26.MAX_ELF_BYTES)
    parent = w26._read_regular(p["W26_PARENT_CODE"], w26.MAX_CODE_BYTES)
    child = w26._read_regular(p["W26_CHILD_CODE"], w26.MAX_CODE_BYTES)
    report = w26.validate_actual(elf, parent, child)
    delta = report.delta
    _require(delta.code_file_bytes == w26.ACTUAL_CODE_BYTES and
             delta.changed_bytes == build["different_code_bytes"] == 670,
             "PAIR.json: CODE length or unequal-byte count mismatch")
    _require(build["sections"] == {
        s.name: dict(pc=s.vma, bytes=s.section_bytes, sha256=pins.section_sha256[s.name])
        for s in delta.sections
    }, "PAIR.json: linked section extents or pins disagree")
    _require(build["symbols"] == {
        f.name: dict(pc=f.vma, bytes=f.size) for f in report.functions if not f.section.startswith(".hook_")
    }, "PAIR.json: linked function extents disagree")
    _require(build["loops"] == {
        r.key: dict(site=r.site, join=r.join, halfwords=r.halfwords,
                    old_word=parent[r.site - delta.code_base:r.site - delta.code_base + 4].hex())
        for r in report.routes
    }, "PAIR.json: native loop records disagree")
    _require(set(build["source"]) == set(_SOURCE_FILES), "PAIR.json: unexpected source roster")
    sizes = []
    for name in _SOURCE_FILES:
        blob = w26._read_regular(p["W26_ROOT"] / "firmware" / "npu" / "pool-init" / name, 128 * 1024)
        _require(sha256(blob).hexdigest() == build["source"][name], f"source digest mismatch: {name}")
        sizes.append((name, len(blob)))
    boot, _ = _json_record(p["W26_HERE"] / "BOOT.json")  # report format can expand; not an exact file pin
    counts = verify_boot(boot, pair_sha256=pair_sha, report=report)
    return ActualInputs(elf, parent, child, report, counts, tuple(sizes), pair_sha)


def main() -> int:
    try:
        inputs = actual_inputs()
    except (w26.ContractError, OSError) as error:
        print(f"W26 actual inputs rejected: {error}", file=sys.stderr)
        return 2
    report = inputs.report
    delta = report.delta
    print(json.dumps(dict(
        pair_sha256=inputs.pair_sha256, boot=asdict(inputs.boot), source_file_bytes=dict(inputs.source_file_bytes),
        elf_file_bytes=delta.elf_file_bytes, code_base=delta.code_base, code_file_bytes=delta.code_file_bytes,
        linked_section_bytes=delta.linked_section_bytes, changed_bytes=delta.changed_bytes,
        hook_bytes=report.hook_bytes, route_bytes=report.route_bytes, c_body_bytes=report.c_body_bytes,
        sections=[dict(name=s.name, file_offset=s.file_offset, vma=s.vma, code_offset=s.code_offset,
                       section_bytes=s.section_bytes, changed_bytes=s.changed_bytes) for s in delta.sections],
    ), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
