"""Read the W24 loader_replay.py export and verify it without invoking the loader."""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from loader_result import CheckError, ReplayReport, decode_json, verify


_CASES = ("candidate", "previous", "repeated", "mixed-code", "mixed-data",
          "corrupt-data-payload", "new-code-parent-data", "parent-code-new-data")
_SNAPSHOTS = {"code": "CODE.bin", "data": "DATA.bin",
              "copied": "CODE-copied.bin", "runtime_data": "DATA-published.bin"}
_RAW_KEYS = ("code", "data")
_OBSERVER_KEYS = ("binary", "kernel_source")
_DESCRIPTOR_OFFSET = 25600  # s8:153, the checked W24 layout; not a capture claim.
_PAYLOAD_BYTE = 0x124       # s7:26; XOR 1, without rewriting the descriptor.


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _read(path: Path, *, direct: bool = False) -> bytes:
    if (direct and path.is_symlink()) or not path.is_file():
        raise CheckError(f"{path}: expected a regular file" + (" (not a symlink)" if direct else ""))
    return path.read_bytes()


def _json_object(raw: bytes, path: Path) -> dict:
    try:
        parsed = decode_json(raw.decode("utf-8"))
    except (CheckError, UnicodeError) as exc:
        raise CheckError(f"{path}: {exc}") from exc
    if type(parsed) is not dict:
        raise CheckError(f"{path}: expected a JSON object")
    return parsed


def _generation(receipt: dict, path: Path) -> dict:
    build = receipt["build"]
    published = receipt["loader"]["rows"]["candidate"]
    raw_pins = {key: build[key] for key in _RAW_KEYS}
    if any(published[key] != pin for key, pin in raw_pins.items()):
        raise CheckError(f"{path}: candidate build and publication raw pins disagree")
    return dict(raw_pins, runtime_data=published["runtime_data"])


def policy_from_receipts(w24_here: Path, w23_here: Path) -> dict:
    """Extract policy from separate, trusted PAIR.json and FULL_PAIR.json receipts."""
    current_path, previous_path = w24_here / "PAIR.json", w23_here / "FULL_PAIR.json"
    current_bytes, previous_bytes = _read(current_path), _read(previous_path)
    current = _json_object(current_bytes, current_path)
    previous = _json_object(previous_bytes, previous_path)
    try:
        for doc, path in ((current, current_path), (previous, previous_path)):
            if (doc["physical"] is not False or doc["production_selected"] is not False
                    or doc["loader"]["production_selected"] is not False):
                raise CheckError(f"{path}: expected offline, non-selected receipt")
        candidate = _generation(current, current_path)
        predecessor = _generation(previous, previous_path)
        build = current["build"]
        if (build["parent"] != _sha(previous_bytes)
                or any(build["parent_" + key] != predecessor[key] for key in _RAW_KEYS)):
            raise CheckError(f"{current_path}: wrong direct W23 FULL_PAIR.json predecessor")

        new_loader, old_loader = current["loader"], previous["loader"]
        observer = {key: old_loader[key] for key in _OBSERVER_KEYS}
        if any(new_loader[key] != pin for key, pin in observer.items()):
            raise CheckError(f"{current_path}: observer pins disagree with W23")
        # 'parent' inside loader.rows is the comparison, not the build predecessor.
        reference = {key: old_loader["rows"]["parent"][key] for key in _RAW_KEYS}
        if any(new_loader["rows"]["parent"][key] != pin for key, pin in reference.items()):
            raise CheckError(f"{current_path}: comparison raw pins disagree with W23")
        corruption = new_loader["rows"]["corrupt-data-payload"]
        if corruption["code"] != candidate["code"]:
            raise CheckError(f"{current_path}: corrupt-data-payload does not use candidate CODE")
        return dict(format="loader-policy-v1", **observer, candidate=candidate,
                    previous=predecessor, reference=reference,
                    descriptor_offset=_DESCRIPTOR_OFFSET, corrupt_data=corruption["data"])
    except (KeyError, TypeError) as exc:
        raise CheckError(f"{current_path} / {previous_path}: missing or malformed receipt field: {exc}") from exc


def read_capture(root: Path, binary: Path, source: Path) -> dict:
    """Normalize only captured bytes and measurements; call verify to validate the packet."""
    if not root.is_dir():
        raise CheckError(f"{root}: expected the capture root directory")
    expected = set(_CASES)
    found = {entry.name for entry in root.iterdir()}
    if expected != found:
        raise CheckError(f"{root}: missing {sorted(expected - found)}, unexpected {sorted(found - expected)}")

    blobs: dict[str, str] = {}

    def add(raw: bytes) -> str:
        pin = _sha(raw)
        if pin not in blobs:
            blobs[pin] = base64.b64encode(raw).decode("ascii")
        return pin

    observer = dict(binary=add(_read(binary)), kernel_source=add(_read(source)))
    rows = {}
    for label in _CASES:
        case = root / label
        if case.is_symlink() or not case.is_dir():
            raise CheckError(f"{case}: expected a case directory (not a symlink)")
        path = case / "row.json"
        measurements = _json_object(_read(path, direct=True), path)
        # The harness has no run ID field; the case path identifies this capture slot.
        derived = dict(run_id="loader-replay:" + label, **observer)
        derived.update({key: add(_read(case / filename, direct=True))
                        for key, filename in _SNAPSHOTS.items()})
        overlap = measurements.keys() & derived.keys()
        if overlap:
            raise CheckError(f"{path}: reserved measurement fields {sorted(overlap)}")
        rows[label] = dict(measurements, **derived)
    return dict(format="loader-evidence-v1", physical=False, production_selected=False,
                loader=dict(**observer, production_selected=False, rows=rows), blobs=blobs)


def _check_payload_bit(packet: dict) -> None:
    # Called after verify has checked the independent pins and these byte objects.
    rows, blobs = packet["loader"]["rows"], packet["blobs"]
    raw = base64.b64decode(blobs[rows["candidate"]["data"]])
    damaged = base64.b64decode(blobs[rows["corrupt-data-payload"]["data"]])
    i = _PAYLOAD_BYTE
    if not (i < len(raw) == len(damaged) and damaged[i] == (raw[i] ^ 1)
            and raw[:i] == damaged[:i] and raw[i + 1:] == damaged[i + 1:]):
        raise CheckError("corrupt-data-payload: expected only bit 0 at raw DATA byte 0x124 to differ")


def _env_path(name: str) -> Path:
    value = os.environ.get(name)
    if not value:
        raise CheckError(f"{name}: must name a local capture or receipt input")
    return Path(value)


def actual_inputs() -> ReplayReport:
    """Check the eight fresh local captures named by the host and return the W24 report."""
    root = _env_path("W24_LOADER_CAPTURE")
    binary = _env_path("W24_LOADER_BINARY")
    source = _env_path("W24_LOADER_SOURCE")
    policy = policy_from_receipts(_env_path("W24_HERE"), _env_path("W23_HERE"))
    packet = read_capture(root, binary, source)
    report = verify(policy, packet, profile="w24")
    _check_payload_bit(packet)
    return report
