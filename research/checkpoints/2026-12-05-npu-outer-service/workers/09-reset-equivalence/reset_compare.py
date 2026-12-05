"""Offline comparison of the W23 and W24 checked-loader cold BOOT receipts.

Use compare_receipts() with the original JSON *bytes*. The CLI reads those
bytes from disk. Neither entry point imports or invokes a checkpoint producer.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Sequence


W23_SCHEMA = "w23-band-cold/v1"
W24_SCHEMA = "w24-outer-cold/v1"
W23_SCOPE = "three-loader-resets/closed-worker/normal-cpu-only"
W24_SCOPE = "two-loader-resets/normal-cold/no-service-injection"
W23_DIR = "2026-12-05-npu-band-handoff"
W24_DIR = "2026-12-05-npu-outer-service"

_PUBLIC = 0x84009DA4
_DISPATCH = 0x84058800
_BODY = 0x84058814
_LIMIT = 0x84058C00
_FORWARD = 0x84057400
_PUBLISH = 0x84057200
_NEW_SITES = {"outer_dispatch": _DISPATCH, "outer_c": _BODY}
_STARTUP = ("hart2_entry", "worker", "gate_core2_startup_site", "gate_core2_startup")
_OLD_SITES = set(_STARTUP) | {
    "gate_core2_outer", "gate_core2_outer_site", "gate_core2_idle", "gate_core2_idle_site",
    "rx_service", "original_publish", "original_writer", "source_publish", "source_writer",
}
_FLAGS = {"observer_writes": False, "forced_ready": False, "physical": False}
# Projection as written by *both* producers, not a speculative W22 log schema.
_W22_PROJECTION = {
    "allocated_id_count": "views.child.pops",
    "descriptor_count": "views.child.descriptor_event_count",
    "descriptor_events": "views.child.descriptor_events_sha256",
    "gate": "views.child.gate",
    "initializers": "views.child.source_calls",
    "l2": "views.child.footprint.l2_sha256",
    "parked_samples": "views.child.closed_samples",
    "pop_port_trace": "pops.child.normalized",
}
_ROW = set(_W22_PROJECTION) | {"pre", "terminal_pcs", "observed_sites", "first_site_per_hart"}


@dataclass(frozen=True)
class Publication:
    """CODE, raw DATA, and loader-published runtime DATA are distinct identities."""

    code: str
    raw_data: str
    runtime_data: str


@dataclass(frozen=True)
class Pins:
    """Independent evidence anchors; alternate pins are for explicit test fixtures."""

    w23_boot: str
    w24_child: Publication
    loader_binary: str
    loader_kernel_source: str
    build_source_lock: str


# s3: boot reference; s5: build and positively checked candidate/loader row.
CHECKPOINT_PINS = Pins(
    w23_boot="ba440f0dc77ab81641183547d4f3bc70d13e2e8dbad7affd7aa6021fde01819a",
    w24_child=Publication(
        "493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab",
        "0dfb58aed3de4d9e5aeb3bb319a63f26f0baf115cd573b99ba5bea6fef6f7d50",
        "47d0b4887816d3ab0ff1fe851749c667f1dc133ab19f9852b905610182181cbd",
    ),
    loader_binary="eb9044d145371fdc39b5e1d04ae9044a5052d50441028453b2453f66ec832878",
    loader_kernel_source="44a71bbe0bbcc6cd5fbb2c412ef746f53a5475a95b8ab789060045ec425b6f66",
    build_source_lock="fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105",
)


class Mismatch(ValueError):
    """A malformed input or failed equality, with the location of the first failure."""

    def __init__(self, path: str, reason: str):
        super().__init__(f"{path}: {reason}")
        self.path, self.reason = path, reason


def _need(condition: bool, path: str, reason: str) -> None:
    if not condition:
        raise Mismatch(path, reason)


def _object(value: Any, path: str, keys=None) -> dict:
    _need(type(value) is dict, path, "expected an object")
    if keys is not None:
        expected = set(keys)
        if value.keys() != expected:
            missing = sorted(expected - value.keys())
            extra = sorted(value.keys() - expected)
            raise Mismatch(path, f"object keys differ (missing={missing}, extra={extra})")
    return value


def _at(value: Any, path: str, *keys: str) -> Any:
    for key in keys:
        obj = _object(value, path)
        path += "." + key
        _need(key in obj, path, "missing field")
        value = obj[key]
    return value


def _equal(value: Any, expected: Any, path: str) -> None:
    # JSON object order is not semantic; array order and scalar types are exact.
    _need(type(value) is type(expected), path, f"expected {type(expected).__name__}")
    if type(expected) is dict:
        _object(value, path, expected)
        for key, item in expected.items():
            _equal(value[key], item, path + "." + key)
    elif type(expected) is list:
        _need(len(value) == len(expected), path, f"expected {len(expected)} elements")
        for i, (got, want) in enumerate(zip(value, expected)):
            _equal(got, want, f"{path}[{i}]")
    else:
        _need(value == expected, path, "value differs from the required value")


def _unique_object(pairs) -> dict:
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _nonfinite(token: str) -> None:
    raise ValueError(f"non-JSON number {token}")


def _load(raw: bytes, path: str) -> dict:
    _need(type(raw) is bytes, path, "supply original file bytes")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                           parse_constant=_nonfinite)
    except (ValueError, RecursionError) as exc:
        raise Mismatch(path, f"invalid UTF-8 JSON: {exc}") from exc
    return _object(value, path)


def _sha_field(obj: dict, key: str, path: str) -> str:
    value = _at(obj, path, key)
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
          path + "." + key, "expected lowercase SHA-256")
    return value


def _u32(value: Any, path: str) -> None:
    _need(type(value) is int and 0 <= value <= 0xFFFFFFFF, path, "expected a uint32")


def _header(doc: dict, path: str, schema: str, scope: str,
            references: tuple[str, ...], cohorts: tuple[str, ...]) -> None:
    _object(doc, path, {"schema", "scope", "sites", "cohorts", *_FLAGS, *references})
    for key, expected in dict(_FLAGS, schema=schema, scope=scope).items():
        _equal(doc[key], expected, path + "." + key)
    for key in references:
        _sha_field(doc, key, path)
    _object(doc["cohorts"], path + ".cohorts", cohorts)


def _check_pre(pre: Any, path: str) -> None:
    for kind, span in _object(pre, path, ("code", "runtime_data")).items():
        p = path + "." + kind
        _object(span, p, ("base", "bytes", "sha256"))
        _u32(span["base"], p + ".base")
        _u32(span["bytes"], p + ".bytes")
        _need(span["bytes"] > 0 and span["base"] + span["bytes"] <= 0x100000000,
              p, "invalid CPU span")
        _sha_field(span, "sha256", p)


def _body(row: dict) -> dict:
    return {key: value for key, value in row.items() if key != "pre"}


def _check_w23(doc: dict) -> None:
    _header(doc, "w23", W23_SCHEMA, W23_SCOPE, ("publisher_pair", "full_pair", "w22_boot"),
            ("w22", "publisher", "forward"))
    sites = _object(doc["sites"], "w23.sites", _OLD_SITES)
    for name, pc in sites.items():
        _u32(pc, "w23.sites." + name)
    for name, pc in {"rx_service": _PUBLIC, "source_writer": _FORWARD,
                     "source_publish": _PUBLISH}.items():
        _equal(sites[name], pc, "w23.sites." + name)

    for name, row in doc["cohorts"].items():
        path = "w23.cohorts." + name
        _object(row, path, _ROW)
        _check_pre(row["pre"], path + ".pre")
    row = doc["cohorts"]["forward"]
    path = "w23.cohorts.forward"
    for key, value in {
        "allocated_id_count": 2048, "descriptor_count": 8192,
        "parked_samples": [{"admission": 0, "parked": [1] * 8} for _ in range(5)],
        "observed_sites": {site: int(site in _STARTUP) for site in sites},
        "first_site_per_hart": [[2, name, sites[name]] for name in _STARTUP],
    }.items():
        _equal(row[key], value, path + "." + key)
    for key in ("descriptor_events", "l2", "pop_port_trace"):
        _sha_field(row, key, path)
    p = path + ".terminal_pcs"
    for hart, pc in _object(row["terminal_pcs"], p, map(str, range(8))).items():
        _u32(pc, p + "." + hart)
    for field, label, labels in (
        ("gate", "label", ("public", "gate_call", "gate")),
        ("initializers", "role", ("fill", "anchors", "strided", "lookup", "lookup", "ids", "rx")),
    ):
        records = row[field]
        p = path + "." + field
        _need(type(records) is list and len(records) == len(labels), p, "wrong record sequence length")
        regs = ("pc", "ra", "sp") + (("returned",) if field == "initializers" else ())
        for i, (record, name) in enumerate(zip(records, labels)):
            at = f"{p}[{i}]"
            _object(record, at, {*regs, label} | ({"args"} if field == "initializers" else set()))
            _equal(record[label], name, at + "." + label)
            for reg in regs:
                _u32(record[reg], at + "." + reg)
            if field == "initializers":
                _need(type(record["args"]) is list, at + ".args", "expected an array")
                for j, arg in enumerate(record["args"]):
                    _u32(arg, f"{at}.args[{j}]")
    for name in ("w22", "publisher"):
        _equal(_body(doc["cohorts"][name]), _body(row), "w23.cohorts." + name)


def _pre_for(template: dict, publication: Publication) -> dict:
    return {"code": dict(template["code"], sha256=publication.code),
            "runtime_data": dict(template["runtime_data"], sha256=publication.runtime_data)}


def _w23_publication(full_pair: dict) -> Publication:
    # s6 views(): predecessor comes from W23 FULL_PAIR candidate, NOT W24 PAIR parent.
    root = "w23_full_pair"
    build = _at(full_pair, root, "build")
    row = _at(full_pair, root, "loader", "rows", "candidate")
    path = root + ".loader.rows.candidate"
    code = _sha_field(build, "code", root + ".build")
    _equal(_sha_field(row, "copied", path), code, path + ".copied")
    return Publication(code, _sha_field(build, "data", root + ".build"),
                       _sha_field(row, "runtime_data", path))


def _checked_loader_row(row: Any, path: str) -> Publication:
    checks = dict(checked_pair=True, exposed=True, published=True, result=0, copies=2,
                  io_reads=19, io_writes=14, module_pins=1, requests=2, random_calls=1)
    _object(row, path, {*checks, "code", "copied", "data", "runtime_data"})
    for key, expected in checks.items():
        _equal(row[key], expected, path + "." + key)
    code = _sha_field(row, "code", path)
    _equal(_sha_field(row, "copied", path), code, path + ".copied")
    return Publication(code, _sha_field(row, "data", path), _sha_field(row, "runtime_data", path))


def _build_layout(build: dict) -> None:
    """Check the checked PAIR's static claims, not the ELF or instructions themselves."""
    p = "w24_pair.build"
    for name, expected in {
        "caller_links": {"0x8400ed8e": "0x8400ed92", "0x8400edd8": "0x8400eddc"},
        "fallback": "original first instruction then native +4",
        "source_selectors": [0, 1],
    }.items():
        _equal(_at(build, p, name), expected, p + "." + name)
    for name, pc in {"w23_band_forward": _FORWARD, "w23_band_publish": _PUBLISH,
                     "w24_native_after_first": _PUBLIC + 4}.items():
        _equal(_at(build, p, "externals", name), pc, p + ".externals." + name)
    sections = {".outer_entry": (_PUBLIC, 4), ".outer_dispatch": (_DISPATCH, _BODY - _DISPATCH),
                ".outer_text": (_BODY, None)}
    rows = _object(_at(build, p, "sections"), p + ".sections", sections)
    for name, (pc, size) in sections.items():
        at = p + ".sections[" + name + "]"
        row = _object(rows[name], at, ("pc", "bytes", "sha256"))
        _equal(row["pc"], pc, at + ".pc")
        if size is None:
            _need(type(row["bytes"]) is int and 0 < row["bytes"] <= _LIMIT - _BODY,
                  at + ".bytes", "C text does not fit in the checked free range")
        else:
            _equal(row["bytes"], size, at + ".bytes")
        _sha_field(row, "sha256", at)


def _w24_publication(pair: dict, parent: Publication, parent_ref: str, pins: Pins) -> Publication:
    p = "w24_pair"
    _object(pair, p, ("build", "loader", "mixed", "physical", "production_selected"))
    for key in ("physical", "production_selected"):
        _equal(pair[key], False, p + "." + key)
    build, loader = pair["build"], pair["loader"]
    for key, expected in {
        "parent": parent_ref, "parent_code": parent.code, "parent_data": parent.raw_data,
        "code": pins.w24_child.code, "data": pins.w24_child.raw_data,
        "source_lock": pins.build_source_lock,
    }.items():
        _equal(_sha_field(build, key, p + ".build"), expected, p + ".build." + key)
    for key, expected in {"binary": pins.loader_binary, "kernel_source": pins.loader_kernel_source,
                          "production_selected": False}.items():
        _equal(_at(loader, p + ".loader", key), expected, p + ".loader." + key)
    _build_layout(build)
    at = p + ".loader.rows"
    rows = _at(loader, p + ".loader", "rows")
    candidate = _at(rows, at, "candidate")
    child = _checked_loader_row(candidate, at + ".candidate")
    for key, expected in {"code": pins.w24_child.code, "data": pins.w24_child.raw_data,
                          "runtime_data": pins.w24_child.runtime_data}.items():
        _equal(candidate[key], expected, at + ".candidate." + key)
    _equal(_at(rows, at, "repeated"), candidate, at + ".repeated")
    selected = _checked_loader_row(_at(rows, at, "parent"), at + ".parent")
    _need(selected.code not in (parent.code, child.code), at + ".parent.code",
          "the selected input must be distinct from W23 forward and the W24 candidate")
    _need(child.code != parent.code, at + ".candidate.code", "W24 must be a different program")
    return child


@dataclass(frozen=True)
class Baseline:
    w23: dict
    predecessor: Publication
    candidate: Publication
    w23_sha256: str
    w24_pair_sha256: str
    source_lock: str


def validate_baseline(w23_boot: bytes, w23_full_pair: bytes, w24_pair: bytes,
                      *, pins: Pins | None = None) -> Baseline:
    """Validate the anchored W23 receipt and parse the two checked publication identities.

    Useful without a W24 BOOT; this alone is *not* a reset comparison.
    """
    pins = CHECKPOINT_PINS if pins is None else pins
    w23 = _load(w23_boot, "w23")
    w23_ref = sha256(w23_boot).hexdigest()
    _equal(w23_ref, pins.w23_boot, "w23.sha256")
    _check_w23(w23)
    full = _load(w23_full_pair, "w23_full_pair")
    _equal(sha256(w23_full_pair).hexdigest(), w23["full_pair"], "w23.full_pair")
    predecessor = _w23_publication(full)
    pre = w23["cohorts"]["forward"]["pre"]
    _equal(pre, _pre_for(pre, predecessor), "w23.cohorts.forward.pre")
    candidate = _w24_publication(_load(w24_pair, "w24_pair"), predecessor, w23["full_pair"], pins)
    return Baseline(w23, predecessor, candidate, w23_ref, sha256(w24_pair).hexdigest(),
                    pins.build_source_lock)


_COVERAGE = (
    "Cold BOOT receipts only: nonphysical normal loader resets with no reported forced READY "
    "or observer writes. This is record validation, not an independent execution or attestation.",
    "The ID and descriptor counts are exact. The descriptor event, full captured L2 and normalized "
    "pop-trace digests are compared in full. They are not raw ID lists, event streams, L2 bytes "
    "or per-lock histories; no individual lock transition or unobserved access is inferred.",
    "First-site records are actual code-hook entry observations in order of first (hart, site) "
    "occurrence. Counts are for the named PCs, not all execution or per-hart retirement counts.",
    "The five complete closed samples and eight terminal PCs match. Parked words are sampled "
    "state, not evidence of who wrote them or of instruction retirement. Hart 2's terminal PC "
    "is a saved poll context, not an RX/service entry.",
    "Zeros apply to the monitored normal reset window only, not later, pre-window or unmonitored "
    "execution. The separate W23 ADMISSION earlier window is not a cold BOOT substitute: it "
    "excludes pre-wire execution and Python instruction/MMIO hooks during accelerated slices. "
    "Its sampled f8 mode does not establish f9 or fa at a worker read.",
    "No inference of natural post-gate service, an admission transition, permission, hardware grant, "
    "IRQ, DMA, engine retirement, or physical behavior. Static PAIR metadata is not a runtime service test.",
)


def compare_receipts(w23_boot: bytes, w24_boot: bytes, w23_full_pair: bytes, w24_pair: bytes,
                     *, w22_boot: bytes | None = None, w23_publisher_pair: bytes | None = None,
                     pins: Pins | None = None) -> dict:
    """Return a structured exact-match report, or raise Mismatch (fail closed).

    The optional archives verify external references/projections without inventing
    richer W22 schemas. Without them the report explicitly retains references only.
    """
    base = validate_baseline(w23_boot, w23_full_pair, w24_pair, pins=pins)
    w23, w24 = base.w23, _load(w24_boot, "w24")
    _header(w24, "w24", W24_SCHEMA, W24_SCOPE, ("pair", "previous"), ("parent", "child"))
    _equal(w24["previous"], base.w23_sha256, "w24.previous")
    _equal(w24["pair"], base.w24_pair_sha256, "w24.pair")
    _equal(w24["sites"], dict(w23["sites"], **_NEW_SITES), "w24.sites")

    forward = w23["cohorts"]["forward"]
    zeros = dict.fromkeys(_NEW_SITES, 0)
    for label, image in (("parent", base.predecessor), ("child", base.candidate)):
        expected = dict(forward, pre=_pre_for(forward["pre"], image),
                        observed_sites=dict(forward["observed_sites"], **zeros))
        _equal(w24["cohorts"][label], expected, "w24.cohorts." + label)

    if w22_boot is not None:
        old = _load(w22_boot, "w22_boot")
        _equal(sha256(w22_boot).hexdigest(), w23["w22_boot"], "w23.w22_boot")
        for field, source in _W22_PROJECTION.items():
            _equal(_at(old, "w22_boot", *source.split(".")), forward[field], "w22_boot." + source)
    if w23_publisher_pair is not None:
        _load(w23_publisher_pair, "w23_publisher_pair")
        _equal(sha256(w23_publisher_pair).hexdigest(), w23["publisher_pair"], "w23.publisher_pair")

    return {
        "status": "match",
        "schemas": {"w23": W23_SCHEMA, "w24": W24_SCHEMA},
        "scopes": {"w23": W23_SCOPE, "w24": W24_SCOPE},
        "controls": dict(_FLAGS),
        "references": {
            "w23_boot": base.w23_sha256, "w24_boot": sha256(w24_boot).hexdigest(),
            "w24_pair": base.w24_pair_sha256, "w23_full_pair": w23["full_pair"],
            "w23_publisher_pair": w23["publisher_pair"], "w22_boot": w23["w22_boot"],
        },
        "optional_files_verified": {"w23_publisher_pair": w23_publisher_pair is not None,
                                    "w22_boot": w22_boot is not None},
        "publications": {
            "w23.forward": {"pre": forward["pre"], "raw_data_sha256": base.predecessor.raw_data},
            "w24.parent": {"pre": w24["cohorts"]["parent"]["pre"],
                           "raw_data_sha256": base.predecessor.raw_data},
            "w24.child": {"pre": w24["cohorts"]["child"]["pre"], "raw_data_sha256": base.candidate.raw_data},
        },
        "equal_observations": _body(forward),
        "shared_sites": w23["sites"],
        "added_sites": dict(_NEW_SITES),
        "added_entry_counts": {
            label: {site: row["observed_sites"][site] for site in _NEW_SITES}
            for label, row in w24["cohorts"].items()
        },
        "provenance": {
            "build_source_lock_sha256": base.source_lock,
            "w22_projection_paths": dict(_W22_PROJECTION),
            "producer_checks_against_w22": [
                "Complete pop object equals pops.child (not just its normalized digest).",
                "Complete reset row except pre equals views.child except pre "
                "(including the producer's footprint evidence).",
            ],
            "producer_checks_replayed": False,
        },
        "coverage_limits": list(_COVERAGE),
    }


def checkpoint_dirs(root: Path | None = None, w23_here: Path | None = None,
                    w24_here: Path | None = None) -> tuple[Path, Path]:
    """Resolve checkpoint locations without importing the checkpoint scripts."""
    canonical = root if root is not None else Path(os.environ.get("W24_ROOT") or ".")
    checkpoints = canonical / "research" / "checkpoints"
    return (w23_here if w23_here is not None else Path(os.environ.get("W23_HERE") or checkpoints / W23_DIR),
            w24_here if w24_here is not None else Path(os.environ.get("W24_HERE") or checkpoints / W24_DIR))


def _read(path: Path, *, optional: bool = False) -> bytes | None:
    try:
        _need(stat.S_ISREG(path.stat().st_mode), str(path), "expected a regular receipt file")
        return path.read_bytes()
    except OSError as exc:
        if optional and isinstance(exc, FileNotFoundError):
            return None
        raise Mismatch(str(path), f"could not read receipt: {exc.strerror or exc}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, help="canonical checkout (default: W24_ROOT or cwd)")
    parser.add_argument("--w23-here", type=Path, help="W23 checkpoint (default: W23_HERE or under root)")
    parser.add_argument("--w24-here", type=Path, help="W24 checkpoint (default: W24_HERE or under root)")
    parser.add_argument("--w24-boot", type=Path, help="override W24 BOOT.json path")
    parser.add_argument("--w24-pair", type=Path, help="override trusted W24 PAIR.json path")
    parser.add_argument("--w22-boot", type=Path, help="historical BOOT.json to verify and cross-link, if available")
    parser.add_argument("--w23-publisher-pair", type=Path, help="override optional W23 publisher PAIR.json path")
    args = parser.parse_args(argv)
    w23, w24 = checkpoint_dirs(args.root, args.w23_here, args.w24_here)
    try:
        publisher_path = args.w23_publisher_pair or w23 / "PAIR.json"
        report = compare_receipts(
            _read(w23 / "BOOT.json"), _read(args.w24_boot or w24 / "BOOT.json"),
            _read(w23 / "FULL_PAIR.json"), _read(args.w24_pair or w24 / "PAIR.json"),
            w22_boot=_read(args.w22_boot) if args.w22_boot is not None else None,
            w23_publisher_pair=_read(publisher_path) if args.w23_publisher_pair is not None
            or publisher_path.is_file() else None,
        )
    except Mismatch as exc:
        print(json.dumps({"status": "mismatch", "path": exc.path, "reason": exc.reason}, sort_keys=True),
              file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
