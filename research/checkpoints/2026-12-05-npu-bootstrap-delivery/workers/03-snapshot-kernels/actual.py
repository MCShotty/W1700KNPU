"""Compare the two hosted W29 value readers using only local memory."""

import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import struct

_SIZE = 12
_OFFSET = 8
_SIDES = ("parent", "child")
_WRAPPERS = (
    ("band0", 18, 1),
    ("txcheck", 32, 4),
    ("pkt", 8, 4),
    ("txpkt", 23, 4),
    ("ba", 7, 4),
    ("force", 12, 1),
)
_SYMBOLS = {1: "w29_read_byte", 4: "w29_read_word"}
_PARTS = (("provider", "request"), ("local", "snapshot"), ("reply", "reply"))


class _Snapshot(C.Structure):
    _fields_ = [("header", C.c_uint32), ("operation", C.c_uint32), ("value", C.c_uint32)]


def _require(condition, message):
    if not condition:
        raise AssertionError(message)


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _captured_snapshots():
    delivery = json.loads((Path(os.environ["W29_HERE"]) / "DELIVERY.json").read_bytes())
    capture_bytes = Path(os.environ["W29_PACKETS"]).read_bytes()
    _require(delivery["schema"] == "w29-provider/v1", "unexpected DELIVERY schema")
    _require(_sha256(capture_bytes) == delivery["packet_capture"],
             "private capture digest disagrees with DELIVERY")
    capture = json.loads(capture_bytes)
    cohorts = delivery["cohorts"]
    _require(set(capture) == set(cohorts) == set(_SIDES), "unexpected capture cohorts")
    names = {name for name, _, _ in _WRAPPERS}
    for side in _SIDES:
        rows = cohorts[side]["requests"]
        _require(len(rows) == len(_WRAPPERS) and set(capture[side]) == names,
                 f"{side}: expected exactly the six normal snapshots")
        for serial, ((name, api, width), row) in enumerate(zip(_WRAPPERS, rows), start=2):
            label = f"{side}/{name}"
            _require((row["name"], row["api"], row["bytes"], row["serial"])
                     == (name, api, _SIZE, serial), f"{label}: unexpected capture row")
            parts = {}
            for field, report_field in _PARTS:
                octets = capture[side][name][field]
                _require(isinstance(octets, str) and len(octets) == 2 * _SIZE,
                         f"{label}: invalid {field} encoding")
                data = bytes.fromhex(octets)
                _require(len(data) == _SIZE and _sha256(data) == row[report_field],
                         f"{label}: {field} bytes disagree with DELIVERY")
                parts[field] = data
            local = parts["local"]
            loads = row["loads"]
            _require(len(loads) == 1, f"{label}: expected one observed value load")
            load = loads[0]
            _require((load["offset"], load["width"]) == (_OFFSET, width),
                     f"{label}: observed value load has wrong offset or width")
            _require(_sha256(local[_OFFSET:_OFFSET + width]) == load["value_sha256"],
                     f"{label}: local bytes disagree with observed value load")
            yield side, name, local


def _value_corpus():
    # Only initialized scalar fields for the hosted reader ABI, not requests.
    values = {0x01234567, 0x89ABCDEF, 0xFFFFFFFE, 0xFFFFFFFF}
    for bit in range(32):
        edge = 1 << bit
        values.update((edge - 1, edge, edge + 1))
    values.update(range(256))
    values.update(0xA5C17E00 | low for low in range(256))
    for shift in (8, 16, 24):
        background = 0x91C26DA7 & ~(0xFF << shift)
        values.update(background | (byte << shift) for byte in (0, 0x7F, 0x80, 0xFF))
    ordered = sorted(values)
    # Vary each ignored word independently with the same set of payloads.
    for header, operation in ((0, 0), (0x01234567, 0), (0, 0x89ABCDEF),
                              (0xFFFFFFFF, 0xFFFFFFFF)):
        for value in ordered:
            yield struct.pack("<III", header, operation, value)


def _bind(library):
    readers = {}
    for width, symbol in _SYMBOLS.items():
        reader = getattr(library, symbol)
        reader.argtypes = (C.POINTER(_Snapshot),)
        reader.restype = C.c_uint32
        readers[width] = reader
    return readers


def _call_unchanged(reader, raw, label):
    # A private, aligned copy per call; compare the whole object immediately.
    arg = _Snapshot.from_buffer_copy(raw)
    addr = C.addressof(arg)
    _require(addr % max(4, C.alignment(_Snapshot)) == 0, f"{label}: misaligned input")
    result = reader(C.pointer(arg))
    _require(C.string_at(addr, _SIZE) == raw, f"{label}: input bytes changed")
    return result


def _compare(raw, width, proposal, firmware, label):
    label = f"{label}/{_SYMBOLS[width]}"
    _require(len(raw) == _SIZE, f"{label}: expected a 12-byte value structure")
    proposed = _call_unchanged(proposal, raw, f"{label}/proposal")
    actual = _call_unchanged(firmware, raw, f"{label}/firmware")
    _require(proposed == actual, f"{label}: proposal and firmware differ")
    expected = int.from_bytes(raw[_OFFSET:_OFFSET + width], "little", signed=False)
    _require(actual == expected, f"{label}: unsigned value mismatch")


def check():
    """Require agreement on every capture and synthetic value; return only counts."""
    captured = tuple(_captured_snapshots())
    _require(C.sizeof(_Snapshot) == _SIZE and _Snapshot.value.offset == _OFFSET,
             "incompatible hosted snapshot layout")
    paths = [Path(os.environ[name]).resolve(strict=True)
             for name in ("W29_PROPOSAL_LIB", "W29_FIRMWARE_LIB")]
    _require(all(path.is_file() for path in paths) and not paths[0].samefile(paths[1]),
             "proposal and firmware must be distinct shared library files")
    proposal_lib, firmware_lib = (C.CDLL(str(path), mode=C.RTLD_LOCAL) for path in paths)
    proposal, firmware = _bind(proposal_lib), _bind(firmware_lib)

    def exercise(raw, label):
        for width in _SYMBOLS:
            _compare(raw, width, proposal[width], firmware[width], label)

    by_side = dict.fromkeys(_SIDES, 0)
    for side, name, raw in captured:
        exercise(raw, f"{side}/{name}")
        by_side[side] += 1
    corpus_size = 0
    for corpus_size, raw in enumerate(_value_corpus(), start=1):
        exercise(raw, f"value/{corpus_size}")
    return {"captured": by_side, "value_structures": corpus_size,
            "reader_pairs": len(_SYMBOLS) * (len(captured) + corpus_size)}


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True, separators=(",", ":")))
