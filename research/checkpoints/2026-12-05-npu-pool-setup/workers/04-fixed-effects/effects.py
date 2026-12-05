"""Read-only W26 BOOT and normalized W28 cold-effect checks (stdlib only)."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from typing import NamedTuple


class EffectsError(ValueError):
    """The input does not satisfy the cold-effect contract."""


W26_SCHEMA = "w26-pool-cold/v1"
W28_SCHEMA = "w28-cold-effects/v1"
MAX_REPORT_BYTES = 1 << 20
_SRAM = 0x3E901000
_SP = 0x84021DC0  # W26 recorded frame, not imposed on W28.
_PASSIVE = {"forced_ready": False, "observer_writes": False, "physical": False}


class Fill(NamedTuple):
    halfwords: int
    ordered: str
    contents: str
    parent_pc: int
    child_pc: int
    rejoin: int
    ra: int
    source_entry: int
    source_link: int


# Pin the reported digests; the W26 ordered-hash byte encoding is not supplied.
# s2: initializer loops and source calls; s3: matching cohorts and width 2.
_FILL = {
    "small": Fill(
        16384, "9c1ee6936d8100f8e31a62dfb164ab48b476f792f55332bfdebd3390cf3b3470",
        "139bab194f43b3569309d8192131d6ce7e6a8ae863607603999f9590c640b2a5",
        0x84004ED2, 0x8405928C, 0x84004EDE, 0x84004ECA, 0x84059284, 0x8405904C,
    ),
    "regular": Fill(
        28672, "1122136cb4039dc6a09c4a6c3f5d0687cff41b60119d3a7a89bca2db0508f7fc",
        "8c978811e6e08c2acec48b8e4b67f8673f0d17437e3c6adc9503265ac18241e3",
        0x84004EF6, 0x8405928C, 0x84004F02, 0x84004EEE, 0x84059284, 0x840590EC,
    ),
    "zero": Fill(
        28672, "922080143d22a2c80fa2b6acf715a71f8a7e0c17bf5306f24493612001647cb5",
        "4f81904a9b06c58572a0e5769b3b4ffb99e7bd4be88ee8c2b64a804f483d9dc6",
        0x84004F1E, 0x840592AC, 0x84004F28, 0x84004F16, 0x840592A0, 0x84059194,
    ),
}
_FILL_WIDTH = 2

# s1 gives the cells; s2 gives the complete order and the exact role labels.
# Store spec: tag, role, width, literal or getter-selector token, region, offset.
_COLD = (
    ("store", "secondary-pop-selector",   4, 28,   b"S", 0xB9C),
    ("store", "secondary-pop-companion",  4, 0,    b"S", 0xBA0),
    ("store", "secondary-put-selector",  4, 29,   b"S", 0xBA8),
    ("store", "secondary-put-companion",  4, 0,    b"S", 0xBAC),
    ("store", "regular-pop-selector",    4, 19,   b"S", 0xBB8),
    ("store", "regular-pop-companion",   4, 0,    b"S", 0xBBC),
    ("store", "regular-put-selector",    4, 20,   b"S", 0xBC4),
    ("store", "regular-put-companion",   4, 0,    b"S", 0xBC8),
    ("getter", 0x8A, 0x84004ECA),
    ("store", "secondary-pointer",       4, "8a", b"G", 0x7E0),
    ("fill", "small"),
    ("store", "secondary-consumer",      2, 0,    b"S", 0xBA4),
    ("store", "secondary-producer",      2, 0,    b"G", 0x7D8),
    ("getter", 0x12, 0x84004EEE),
    ("store", "regular-pointer",         4, "12", b"G", 0x7DC),
    ("fill", "regular"),
    ("resident", 0x84004F0A, False),
    ("wait", 100, 0x84004F16),
    ("resident", 0x84004F16, True),
    ("fill", "zero"),
    ("getter", 0x1D, 0x84004F2C),
    ("store", "last-pointer",            4, "1d", b"S", 0xBC0),
    ("store", "regular-consumer",        2, 0,    b"S", 0xBB4),
    ("store", "regular-producer",        2, 0,    b"G", 0x7EC),
)


def _bad(where, reason):
    raise EffectsError(f"{where}: {reason}")


def _list(got, size, where):
    if type(got) is not list or len(got) != size:
        _bad(where, f"expected an array of {size} elements")


def _keys(got, required, where, optional=()):
    if type(got) is not dict or not set(required) <= got.keys() <= (set(required) | set(optional)):
        _bad(where, "missing or unexpected object members (or not an object)")


def _same(got, want, where):
    # Do not let Python equate False with 0, True with 1, or 4.0 with 4.
    if type(want) is dict:
        _keys(got, want, where)
        for key in want:
            _same(got[key], want[key], f"{where}.{key}")
    elif type(want) is list:
        _list(got, len(want), where)
        for i, value in enumerate(want):
            _same(got[i], value, f"{where}[{i}]")
    elif type(got) is not type(want) or got != want:
        _bad(where, f"expected {want!r}")


def _u32(got, where):
    if type(got) is not int or not 0 <= got < 1 << 32:
        _bad(where, "expected an unsigned 32-bit integer")
    return got


def _legacy(spec):
    if spec[0] == "fill":
        fill = _FILL[spec[1]]
        return ["fill", spec[1], fill.halfwords, fill.ordered]
    return list(spec[:4])


def _summary(schema, **checks):
    fixed = sum(spec[0] == "store" for spec in _COLD)
    table = sum(fill.halfwords for fill in _FILL.values())
    return dict(schema=schema, sequence=[_legacy(spec) for spec in _COLD],
                fixed_field_stores=fixed, table_stores=table, combined_stores=fixed + table,
                wait_calls=1, external_use="not_established", **checks)


def _w26_initializer(child):
    return {
        "sequence": [_legacy(spec) for spec in _COLD],
        "getters": [[spec[1], spec[2], _SP] for spec in _COLD if spec[0] == "getter"],
        "resident_reads": [list(spec[1:]) for spec in _COLD if spec[0] == "resident"],
        "wait_entries": 1,
        "pointer_publications_match": True,
        "public": [["entry", 0, 0x84004E76, 0x84000170], ["returned", 0, 0x84000170, 0]],
        "reinit_public_entries": 0,
        "rejoin_order": list(_FILL),
        "loops": {
            name: dict(all_registers_matched=True, contents=f.contents, halfwords=f.halfwords,
                       ordered=f.ordered, ra=f.ra, rejoin=f.rejoin, sp=_SP,
                       store_pcs=[f.child_pc if child else f.parent_pc])
            for name, f in _FILL.items()
        },
        "sources": [dict(count=f.halfwords, entry=f.source_entry, link=f.source_link, loop=name)
                    for name, f in _FILL.items()] if child else [],
    }


def verify_w26(report):
    """Check both W26 initializer cohorts against the pinned contract, not each other."""
    if type(report) is not dict:
        _bad("BOOT", "expected an object")
    for key, value in dict(
        schema=W26_SCHEMA, scope="two-loader-resets/normal-cold/pre-use-pool-initialization",
        pair="f61f955d695863bdbdd8d21d1636dc453cf63ed6c41b7f9b9d6b8690ac1a3550", **_PASSIVE,
    ).items():
        _same(report.get(key), value, f"BOOT.{key}")
    cohorts = report.get("initializer")
    _keys(cohorts, ("parent", "child"), "BOOT.initializer")
    for name in ("parent", "child"):
        _same(cohorts[name], _w26_initializer(name == "child"), f"BOOT.initializer.{name}")
    return _summary(W26_SCHEMA, cohorts=["parent", "child"], pointer_check="reported_match")


def verify_w28(report):
    """Check one normalized W28 observed chronology; schema is specified in README.md."""
    _keys(report, ("schema", "gp", "sequence", *_PASSIVE), "W28", ("fixed_ordered_sha256",))
    for key, value in dict(schema=W28_SCHEMA, **_PASSIVE).items():
        _same(report[key], value, f"W28.{key}")
    gp = _u32(report["gp"], "W28.gp")
    sequence = report["sequence"]
    _list(sequence, len(_COLD), "W28.sequence")
    returns, used_bytes = {}, set()
    ordered = hashlib.sha256(b"w28-fixed-relative/v1\x00")
    for i, (row, spec) in enumerate(zip(sequence, _COLD)):
        where = f"W28.sequence[{i}]"
        kind = spec[0]
        expected = _legacy(spec)
        if kind == "getter":
            _list(row, 5, where)
            _same(row[:3], expected, where)
            _same(row[3], spec[2], f"{where}[3]")  # observed return PC, not only entry RA
            returns[spec[1]] = _u32(row[4], f"{where}[4]")
        elif kind == "store":
            _, role, width, literal, region, offset = spec
            _list(row, 5, where)
            _same(row[:3], expected[:3], where)
            origin = gp if region == b"G" else _SRAM
            address = origin + offset
            if address % width or address + width > 1 << 32:
                _bad(where, f"{role} has an unaligned or wrapping address")
            _same(row[3], address, f"{where}[3]")
            value = returns[int(literal, 16)] if type(literal) is str else literal
            _same(row[4], value, f"{where}[4]")
            span = range(address, address + width)
            if used_bytes.intersection(span):
                _bad(where, f"{role} aliases another fixed field")
            used_bytes.update(span)
            ordered.update(struct.pack("<cIBI", region, row[3] - origin, row[2], row[4]))
        elif kind == "fill":
            fill = _FILL[spec[1]]
            _same(row, expected + [fill.contents, _FILL_WIDTH, fill.child_pc], where)
        else:
            _same(row, expected, where)
    digest = ordered.hexdigest()
    if "fixed_ordered_sha256" in report:
        _same(report["fixed_ordered_sha256"], digest, "W28.fixed_ordered_sha256")
    return _summary(W28_SCHEMA, pointer_check="observed_return_to_store", fixed_ordered_sha256=digest)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _bad("JSON", "duplicate object member")
        result[key] = value
    return result


def _json_int(text):
    if len(text.lstrip("-")) > 20:
        _bad("JSON", "integer too large")
    return int(text)


def _invalid_constant(_):
    _bad("JSON", "non-finite number")


def read_report(path):
    """Read a bounded local JSON report, rejecting ambiguous duplicate keys."""
    path = Path(path)
    if not path.is_file():
        _bad("input", "expected a local regular JSON file")
    with path.open("rb") as handle:
        data = handle.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        _bad("input", "report exceeds size limit")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs,
                      parse_int=_json_int, parse_constant=_invalid_constant)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("w26", "w28"))
    parser.add_argument("report", type=Path, nargs="?")
    args = parser.parse_args(argv)
    path = args.report
    if path is None:
        if args.mode != "w26" or not os.environ.get("W26_HERE"):
            parser.error("provide a report path (or W26_HERE for w26)")
        path = Path(os.environ["W26_HERE"]) / "BOOT.json"
    try:
        verify = verify_w26 if args.mode == "w26" else verify_w28
        print(json.dumps(verify(read_report(path)), separators=(",", ":")))
    except (OSError, ValueError, RecursionError) as exc:
        print(f"effects: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
