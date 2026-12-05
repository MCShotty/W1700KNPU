"""Passive evidence checks for txcheck, pkt, txpkt and ba in one nominal capture.

The types below are verifier inputs, NOT a measured receipt schema. A future
trusted adapter must qualify executed implementation entries and returns (not
loader, dispatch or mailbox edges), associate the measured incoming digest with
that invocation, and supply the complete projection of resource publications,
including repeats and unexpected fields. This is not a census of stack writes.
Ordinals are unique event positions in that capture, not PCs or timestamps.
Capture, invocation and field labels are opaque tokens, never endpoint values.

Provide independent nominal references, including published digests, and full
like-for-like implementation byte slices from the checked source and the code
captured for the trace. The adapter must establish those extents and provenance;
choosing matching substrings or copying the receipt into its own reference is
not evidence. Byte equality does not prove execution. Run once per measured
cohort. No receipt generation, firmware execution, device I/O or value decoding.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from hashlib import sha256
import re

OPERATIONS = ("txcheck", "pkt", "txpkt", "ba")
_HEX_DIGEST = re.compile(r"[0-9a-f]{64}")
# The delivery identifier in the two assigned legacy archives (s2 and s3).
_DELIVERY = "631c418038164c6c7c827d1caa0baace0ec9e25ab2f8045aad653adb15993961"


class EvidenceError(ValueError):
    """Required positive evidence is absent or inconsistent."""


@dataclass(frozen=True)
class NominalReference:
    field: str
    incoming_digest: str
    published_digest: str
    source_sha256: str


@dataclass(frozen=True)
class CodeSlices:
    capture: str
    source: bytes
    captured: bytes


@dataclass(frozen=True)
class Position:
    capture: str
    operation: str
    invocation: str
    ordinal: int


@dataclass(frozen=True)
class ImplementationEntry:
    at: Position
    incoming_digest: str


@dataclass(frozen=True)
class FieldPublication:
    at: Position
    field: str
    published_digest: str
    cpu_local: bool


@dataclass(frozen=True)
class ImplementationReturn:
    at: Position


_ROLES = (ImplementationEntry, FieldPublication, ImplementationReturn)


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise EvidenceError(reason)


def _token(value: object) -> bool:
    return type(value) is str and bool(value.strip())


def _digest(value: object, label: str) -> str:
    if type(value) is not str or _HEX_DIGEST.fullmatch(value) is None:
        raise EvidenceError(f"{label}: expected a canonical 64-hex digest")
    return value


def check(
    *,
    capture: str,
    reference: Mapping[str, NominalReference],
    code: Mapping[str, CodeSlices],
    receipts: Iterable[ImplementationEntry | FieldPublication | ImplementationReturn],
) -> dict[str, object]:
    """Require all four complete observations, or raise EvidenceError.

    Incoming and published digests are checked against separate per-operation
    pins in a common digest representation. There is no default identity or
    transformation rule. The report contains no tokens, bytes or trace sites.
    """
    _require(_token(capture), "missing capture token")
    for table in (reference, code):
        _require(isinstance(table, Mapping) and set(table) == set(OPERATIONS),
                 "reference and code must cover exactly the four resource operations")
    _require(isinstance(receipts, Iterable), "missing normalized receipts")
    grouped = {op: {role: [] for role in _ROLES} for op in OPERATIONS}
    ordinals = set()
    for event in receipts:
        role = type(event)
        _require(role in _ROLES, "not a normalized implementation or publication receipt")
        p = event.at
        _require(type(p) is Position, "missing normalized event position")
        _require(type(p.capture) is str and p.capture == capture, "receipt from another capture")
        _require(type(p.operation) is str and p.operation in grouped,
                 "receipt for an out-of-scope operation")
        _require(_token(p.invocation), "missing invocation token")
        _require(type(p.ordinal) is int and p.ordinal >= 0, "invalid event ordinal")
        _require(p.ordinal not in ordinals, "receipts must have distinct event ordinals")
        ordinals.add(p.ordinal)
        grouped[p.operation][role].append(event)

    report = {}
    invocations = set()
    for op, group in grouped.items():
        entries = group[ImplementationEntry]
        publications = group[FieldPublication]
        returns = group[ImplementationReturn]
        _require(len(entries) == len(returns) == 1, f"{op}: need one implementation entry and return")
        _require(len(publications) == 1, f"{op}: need exactly one resource publication")
        entry, pub, ret = entries[0], publications[0], returns[0]
        call = entry.at.invocation
        _require(call == pub.at.invocation == ret.at.invocation,
                 f"{op}: receipts belong to different invocations")
        _require(call not in invocations, f"{op}: invocation token reused across operations")
        invocations.add(call)
        _require(entry.at.ordinal < pub.at.ordinal < ret.at.ordinal,
                 f"{op}: publication not strictly between implementation entry and return")

        pin, slices = reference[op], code[op]
        _require(type(pin) is NominalReference and _token(pin.field), f"{op}: missing nominal reference")
        _require(pub.cpu_local is True, f"{op}: publication not positively classified as CPU-local")
        _require(_token(pub.field) and pub.field == pin.field, f"{op}: wrong field token")
        incoming = _digest(entry.incoming_digest, f"{op} incoming")
        published = _digest(pub.published_digest, f"{op} published")
        _require(incoming == _digest(pin.incoming_digest, f"{op} reference incoming"),
                 f"{op}: incoming digest mismatch")
        _require(published == _digest(pin.published_digest, f"{op} reference published"),
                 f"{op}: published digest mismatch")

        _require(type(slices) is CodeSlices and type(slices.capture) is str and slices.capture == capture,
                 f"{op}: missing code slices for this capture")
        _require(type(slices.source) is bytes and type(slices.captured) is bytes
                 and bool(slices.source) and bool(slices.captured), f"{op}: need nonempty code bytes")
        source_hash = sha256(slices.source).hexdigest()
        _require(source_hash == _digest(pin.source_sha256, f"{op} pinned source"),
                 f"{op}: source code hash mismatch")
        _require(slices.captured == slices.source, f"{op}: implementation bytes changed")
        report[op] = {
            "source_sha256": source_hash,
            "captured_sha256": sha256(slices.captured).hexdigest(),
            "bytes_preserved": True,
            "publication_count": len(publications),
            "cpu_local": True,
            "inside_implementation": True,
            "incoming_digest": incoming,
            "published_digest": published,
        }
    return {"scope": "offline nominal resource publications", "operations": report}


def delivery_anchors(*, wire: Mapping, wait: Mapping) -> dict[str, dict[str, str]]:
    """Read only the historical s2/s3 digest anchors from decoded JSON.

    WIRE value_digest is incoming, not a publication digest. WAIT contributes
    the separately reported TXcheck resident digest for this legacy delivery.
    These archives give neither the other three publication pins nor real
    implementation boundaries. This helper never produces an effects pass.
    """
    for doc in (wire, wait):
        _require(isinstance(doc, Mapping) and doc.get("delivery") == _DELIVERY
                 and doc.get("physical") is False, "not the assigned offline delivery archive")
    _require(wire.get("one_guest_per_side") is True, "not the nominal single-guest delivery")
    anchors = {}
    try:
        w, t = wire["cohorts"], wait["cohorts"]
        _require(isinstance(w, Mapping) and isinstance(t, Mapping)
                 and set(w) == set(t) == {"parent", "child"}, "missing archived cohorts")
        for side in ("parent", "child"):
            per_op = {op: {"incoming_digest": _digest(w[side][op]["value_digest"], f"{op} WIRE value")}
                      for op in OPERATIONS}
            setter = _digest(t[side]["setter_input"], "WAIT setter input")
            resident = _digest(t[side]["resident_value"], "WAIT resident value")
            _require(setter == per_op["txcheck"]["incoming_digest"], "TXcheck WIRE/WAIT input mismatch")
            _require(setter != resident, "archived TXcheck input and resident should differ")
            per_op["txcheck"]["resident_digest"] = resident
            anchors[side] = per_op
    except (KeyError, TypeError):
        raise EvidenceError("missing or malformed historical digest metadata") from None
    _require(anchors["parent"] == anchors["child"], "archived cohort digest anchors disagree")
    return anchors["parent"]
