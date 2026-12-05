"""Read-only replay of an offline loader observation packet. No loader is invoked."""
from __future__ import annotations

import argparse
import base64
import binascii
from collections.abc import Iterable
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import sys


class CheckError(ValueError):
    """The policy or the captured evidence violates the replay contract."""


@dataclass(frozen=True)
class PairPins:
    code: str
    data: str


@dataclass(frozen=True)
class GenerationPins:
    code: str
    data: str
    runtime_data: str

    @property
    def raw(self) -> PairPins:
        return PairPins(self.code, self.data)


@dataclass(frozen=True)
class Policy:
    binary: str
    kernel_source: str
    candidate: GenerationPins
    previous: GenerationPins
    reference: PairPins
    descriptor_offset: int
    corrupt_data: str


@dataclass(frozen=True)
class ReplayReport:
    profile: str
    accepted: tuple[str, ...]
    refused_without_side_effects: tuple[str, ...]


PROFILES = ("w24", "w23-full", "synthetic")
_ACCEPTED = ("candidate", "previous", "repeated")
_REFUSED = ("mixed-code", "mixed-data", "corrupt-data-payload",
            "new-code-parent-data", "parent-code-new-data")
_ACCEPT = dict(result=0, requests=2, checked_pair=True, copies=2, io_reads=19,
               io_writes=14, module_pins=1, random_calls=1, exposed=True, published=True)
_REFUSE = dict(result=-22, requests=2, checked_pair=False, copies=0, io_reads=0,
               io_writes=0, module_pins=0, random_calls=0, exposed=False, published=False)
_ROW_FIELDS = (*_ACCEPT, "run_id", "binary", "kernel_source", "code", "data", "copied", "runtime_data")
_SHA = re.compile(r"[0-9a-f]{64}")
_RUN_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_FILL = b"\xa5"
_CODE_HASH_IN_DESCRIPTOR = 64  # s3:64–66; the descriptor's absolute offset is a policy input.

# Pins from the supplied catalogue, not from the replay packet. In particular,
# loader.rows.parent is a comparison control, not build.parent_code/parent_data.
_OBSERVER = (
    "eb9044d145371fdc39b5e1d04ae9044a5052d50441028453b2453f66ec832878",
    "44a71bbe0bbcc6cd5fbb2c412ef746f53a5475a95b8ab789060045ec425b6f66",
)  # s1:79–82, s2:53–56
_BAND = GenerationPins(
    "58deefd74ad32a6773f271649ba55783431b2a318dd6fe264c464e0419706360",
    "04f5b19f05e4681ed90f0dc77ab4fe615a24082541d74bbaff1b908f5a8b68e0",
    "eb51e9fb15c8cd455bed824b305bbca950e288cc0470681bae9628a4464bf264",
)  # s1:17–18,84–98; s2:10–11
_FULL = GenerationPins(
    "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac",
    "b7306eda09ed97eeeeaa40b52bc6790bf682e5595d87e6c7521a85df2a467125",
    "a8ef028d1b41ed7a722d2bc8eaf95f5646c0fccc38904dd60503c2d45cf1ed15",
)  # s2:3–4,58–72
_REFERENCE = PairPins(
    "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
)  # s2:90–136 (also s1:116–162)
_REFERENCE_RUNTIME = "63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6"
_BAND_CORRUPT = "24b056d31b4ba050186c12ed4b0ee3fe151febe061c9c418e7a22f59ce599583"  # s1:105
_FULL_CORRUPT = "0a80051995a9c815b9b94931cd516a07c7d1b62db4d60698455b5e64ffa4d73e"  # s2:79


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise CheckError(message)


def _same(actual: object, expected: object, path: str) -> None:
    # In Python, False == 0, True == 1 and 2.0 == 2. None is not a missing zero.
    _need(type(actual) is type(expected) and actual == expected,
          f"{path}: expected {expected!r} with type {type(expected).__name__}")


def _fields(value: object, keys: Iterable[str], path: str) -> dict:
    _need(type(value) is dict, f"{path}: expected object")
    _need(all(type(key) is str for key in value), f"{path}: expected string keys")
    expected = set(keys)
    if value.keys() != expected:
        raise CheckError(f"{path}: missing {sorted(expected - value.keys())}, "
                         f"unexpected {sorted(value.keys() - expected)}")
    return value


def _digest(value: object, path: str) -> str:
    _need(type(value) is str and _SHA.fullmatch(value) is not None,
          f"{path}: expected a lowercase SHA-256 hex digest")
    return value


def _pins(value: object, path: str, *, generation: bool) -> GenerationPins | PairPins:
    fields = ("code", "data", "runtime_data") if generation else ("code", "data")
    obj = _fields(value, fields, path)
    cls = GenerationPins if generation else PairPins
    return cls(**{k: _digest(obj[k], f"{path}.{k}") for k in fields})


def validate_policy(document: object, *, profile: str = "w24") -> Policy:
    """Check shape and catalogue anchors. Trusting the supplied W24 pins is external."""
    _need(type(profile) is str and profile in PROFILES, "profile: unsupported replay profile")
    obj = _fields(document, ("format", "binary", "kernel_source", "candidate", "previous",
                             "reference", "descriptor_offset", "corrupt_data"), "policy")
    _same(obj["format"], "loader-policy-v1", "policy.format")
    offset = obj["descriptor_offset"]
    _need(type(offset) is int and offset > 0, "policy.descriptor_offset: expected positive integer")
    p = Policy(binary=_digest(obj["binary"], "policy.binary"),
               kernel_source=_digest(obj["kernel_source"], "policy.kernel_source"),
               candidate=_pins(obj["candidate"], "policy.candidate", generation=True),
               previous=_pins(obj["previous"], "policy.previous", generation=True),
               reference=_pins(obj["reference"], "policy.reference", generation=False),
               descriptor_offset=offset,
               corrupt_data=_digest(obj["corrupt_data"], "policy.corrupt_data"))
    if profile != "synthetic":
        _same(p.binary, _OBSERVER[0], "policy.binary")
        _same(p.kernel_source, _OBSERVER[1], "policy.kernel_source")
        _need(p.reference == _REFERENCE, "policy.reference: must pin the comparison control")
    if profile == "w23-full":
        _need(p.candidate == _FULL, "policy.candidate: expected s2 build and candidate publication")
        _need(p.previous == _BAND, "policy.previous: expected s1 build and candidate publication")
        _same(p.corrupt_data, _FULL_CORRUPT, "policy.corrupt_data")
    if profile == "w24":
        _need(p.previous == _FULL, "policy.previous: expected s2 build and candidate publication")
        for field in ("code", "data", "runtime_data"):
            _need(getattr(p.candidate, field) not in {getattr(g, field) for g in (_BAND, _FULL)},
                  f"policy.candidate.{field}: inherited a historical generation pin")
        _need(p.candidate.runtime_data != _REFERENCE_RUNTIME,
              "policy.candidate.runtime_data: inherited the comparison publication pin")
        _need(p.corrupt_data not in {_BAND_CORRUPT, _FULL_CORRUPT},
              "policy.corrupt_data: inherited a historical corruption pin")

    roles = (p.candidate.raw, p.previous.raw, p.reference)
    _need(len({raw.code for raw in roles}) == 3, "policy: raw CODE roles must be distinct")
    raw_data = {raw.data for raw in roles}
    _need(len(raw_data) == 3, "policy: raw DATA roles must be distinct")
    runtime = {p.candidate.runtime_data, p.previous.runtime_data}
    _need(len(runtime) == 2 and runtime.isdisjoint(raw_data),
          "policy: deterministic runtime DATA pins must be distinct from each other and raw DATA")
    _need(p.corrupt_data not in raw_data, "policy.corrupt_data: not a distinct corrupted input")
    return p


class _Blobs:
    def __init__(self, value: object):
        _need(type(value) is dict, "blobs: expected a digest-to-base64 object")
        self.encoded = value
        self.checked: dict[str, bytes] = {}

    def get(self, value: object, path: str) -> bytes:
        pin = _digest(value, path)
        if pin not in self.checked:
            _need(pin in self.encoded, f"{path}: missing byte object {pin}")
            blob = self.encoded[pin]
            label = f"blobs[{pin}]"
            _need(type(blob) is str, f"{label}: expected base64 string")
            try:
                raw = base64.b64decode(blob, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise CheckError(f"{label}: invalid base64") from exc
            _need(bool(raw) and base64.b64encode(raw).decode("ascii") == blob,
                  f"{label}: expected nonempty bytes in canonical base64")
            _need(hashlib.sha256(raw).hexdigest() == pin, f"{label}: SHA-256 mismatch")
            self.checked[pin] = raw
        return self.checked[pin]

    def finish(self) -> None:
        _need(self.checked.keys() == self.encoded.keys(), "blobs: unused byte objects")


def _check_raw_inputs(p: Policy, blobs: _Blobs) -> None:
    start = p.descriptor_offset + _CODE_HASH_IN_DESCRIPTOR
    for name, pins in (("candidate", p.candidate), ("previous", p.previous)):
        # Use the actual hashed CODE object, never a copied or a relocated view.
        code = blobs.get(pins.code, f"policy.{name}.code")
        data = blobs.get(pins.data, f"policy.{name}.data")
        _need(start + 32 <= len(data) and data[start:start + 32] == hashlib.sha256(code).digest(),
              f"{name}: raw DATA descriptor does not bind raw CODE")
    data = blobs.get(p.candidate.data, "policy.candidate.data")
    corrupt = blobs.get(p.corrupt_data, "policy.corrupt_data")
    offset = p.descriptor_offset
    _need(len(corrupt) == len(data) and corrupt[offset:] == data[offset:]
          and corrupt[:offset] != data[:offset],
          "corrupt-data-payload: expected a same-length change confined to the raw DATA payload")


def verify(policy: object, evidence: object, *, profile: str = "w24") -> ReplayReport:
    """Validate all eight named runs and their bytes; neither input is modified."""
    p = validate_policy(policy, profile=profile)
    packet = _fields(evidence, ("format", "physical", "production_selected", "loader", "blobs"), "evidence")
    _same(packet["format"], "loader-evidence-v1", "evidence.format")
    _same(packet["physical"], False, "evidence.physical")
    _same(packet["production_selected"], False, "evidence.production_selected")
    loader = _fields(packet["loader"], ("binary", "kernel_source", "production_selected", "rows"), "loader")
    _same(loader["production_selected"], False, "loader.production_selected")
    rows = _fields(loader["rows"], (*_ACCEPTED, *_REFUSED), "loader.rows")
    blobs = _Blobs(packet["blobs"])
    for name in ("binary", "kernel_source"):
        _same(loader[name], getattr(p, name), f"loader.{name}")
        blobs.get(loader[name], f"loader.{name}")
    _check_raw_inputs(p, blobs)

    c, v, r = p.candidate.raw, p.previous.raw, p.reference
    cases = {
        "candidate": (c, p.candidate.runtime_data),
        "previous": (v, p.previous.runtime_data),
        "repeated": (c, p.candidate.runtime_data),
        "mixed-code": (PairPins(c.code, r.data), None),
        "mixed-data": (PairPins(r.code, c.data), None),
        "corrupt-data-payload": (PairPins(c.code, p.corrupt_data), None),
        "new-code-parent-data": (PairPins(c.code, v.data), None),
        "parent-code-new-data": (PairPins(v.code, c.data), None),
    }
    seen = set()
    for name, (raw, published_pin) in cases.items():
        path = f"loader.rows.{name}"
        row = _fields(rows[name], _ROW_FIELDS, path)
        run_id = row["run_id"]
        _need(type(run_id) is str and _RUN_ID.fullmatch(run_id) is not None, f"{path}.run_id: invalid ID")
        _need(run_id not in seen, f"{path}.run_id: reused capture ID")
        seen.add(run_id)
        for key in ("binary", "kernel_source"):
            _same(row[key], getattr(p, key), f"{path}.{key}")
        for key, expected in (_REFUSE if published_pin is None else _ACCEPT).items():
            _same(row[key], expected, f"{path}.{key}")
        _same(row["code"], raw.code, f"{path}.code")
        _same(row["data"], raw.data, f"{path}.data")
        code = blobs.get(row["code"], f"{path}.code")
        data = blobs.get(row["data"], f"{path}.data")
        if published_pin is not None:
            _same(row["runtime_data"], published_pin, f"{path}.runtime_data")
        copied = blobs.get(row["copied"], f"{path}.copied")
        published = blobs.get(row["runtime_data"], f"{path}.runtime_data")
        _need(len(copied) == len(code), f"{path}.copied: wrong buffer extent")
        _need(len(published) == len(data), f"{path}.runtime_data: wrong buffer extent")
        if published_pin is None:
            _need(copied.count(_FILL) == len(copied), f"{path}.copied: sentinel changed")
            _need(published.count(_FILL) == len(published), f"{path}.runtime_data: sentinel changed")
        else:
            _need(copied == code, f"{path}.copied: not byte-identical to input CODE")
            _need(published.count(_FILL) != len(published), f"{path}.runtime_data: still the sentinel")
        # The candidate and repeat have the same constraints for *every* field
        # except run_id, including exact runtime bytes via the common pinned hash.
    blobs.finish()
    return ReplayReport(profile, _ACCEPTED, _REFUSED)


def decode_json(text: str) -> object:
    """Load JSON without accepting last-key-wins objects or non-JSON constants."""
    def unique(pairs: list[tuple[str, object]]) -> dict:
        result = {}
        for key, value in pairs:
            _need(key not in result, f"JSON: duplicate key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise CheckError(f"JSON: non-JSON constant {value!r}")

    try:
        return json.loads(text, object_pairs_hook=unique, parse_constant=reject_constant)
    except CheckError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CheckError(f"JSON: {exc}") from exc


def _read_document(path: Path) -> object:
    _need(path.is_file(), f"{path}: expected a local regular file")
    return decode_json(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="w24")
    parser.add_argument("policy", type=Path, help="independently supplied policy JSON")
    parser.add_argument("evidence", type=Path, help="captured evidence JSON with inline byte objects")
    args = parser.parse_args(argv)
    try:
        report = verify(_read_document(args.policy), _read_document(args.evidence), profile=args.profile)
    except (CheckError, OSError, UnicodeError) as exc:
        print(f"replay rejected: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(asdict(report), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
