"""Offline W26 evidence classifier. No execution, address resolution, or I/O.

Inputs are bounded, normalized observations, not proofs of their own provenance.
See README.md for the source catalogue, field meanings and receipt scope.
"""
from __future__ import annotations

from dataclasses import dataclass, fields

REGULAR = "regular_w25"
SECONDARY = "secondary_native"
W20 = "w20_106"
ORIGINAL = "original"
UNKNOWN = "unknown"
SELECTED_REDIRECT = "selected_redirect"
MAX_OBSERVATIONS = 64
MAX_RECEIPT_STORAGE_BYTES = 1 << 20  # input policy, not a memory/queue limit

# s1:7 specifies these original SH sites and rejoins, not any observed adapter.
W26_SH_REJOINS = (
    (0x84004ED2, 0x84004EDE), (0x84004EF6, 0x84004F02),
    (0x84004F1E, 0x84004F28), (0x84004E42, 0x84004E4E),
)


@dataclass(frozen=True)
class SiteFacts:
    entry: int | str
    anchor: int | None
    operation: str
    slot: str
    cursors: tuple[str, ...] = ()
    sync: tuple[tuple[str, str], ...] = ()
    halfwords: int | None = None
    getter: tuple[int, int] | None = None  # (entry, selector)
    wrap_operand: int | str | None = None  # literal or named u32 load


@dataclass(frozen=True)
class Observation:
    path: str
    facts: SiteFacts | None = None


@dataclass(frozen=True)
class ReferenceSite:
    name: str
    family: str | None
    facts: SiteFacts
    evidence: tuple[str, ...]


_SEC_SLOT, _REG_SLOT = "gp+0x7e0", "gp+0x7dc"
_SEC_CUR = ("0x3e901ba4", "gp+0x7d8")
_REG_CUR = ("0x3e901bb4", "gp+0x7ec")
_SEC_POP, _SEC_PUT = "0x3e901b9c", "0x3e901ba8"
_REG_POP, _REG_PUT = "0x3e901bb8", "0x3e901bc4"
_REG_OPERAND = "gp-0x7e8"
_GETTER = 0x84005200

REFERENCE_SITES = (
    ReferenceSite("boot.secondary", SECONDARY, SiteFacts(
        0x84004E76, 0x84004ED2, "index-fill", _SEC_SLOT, _SEC_CUR,
        (("setup", _SEC_POP), ("setup", _SEC_PUT)), 0x4000, (_GETTER, 0x8A),
    ), ("s2:57-92", "s6:29-67", "s7:37-89")),
    ReferenceSite("boot.regular", REGULAR, SiteFacts(
        0x84004E76, 0x84004EF6, "index-fill", _REG_SLOT, _REG_CUR,
        (("setup", _REG_POP), ("setup", _REG_PUT)), 0x7000, (_GETTER, 0x12),
    ), ("s2:67-79,89-100,114-125", "s4:29-70", "s5:41-103")),
    ReferenceSite("boot.scratch", None, SiteFacts(
        0x84004E76, 0x84004F1E, "zero-fill", "0x3e90469c", halfwords=0x7000,
    ), ("s2:38-47,101-113",)),
    ReferenceSite("boot.1d", None, SiteFacts(
        0x84004E76, 0x84004F34, "publish", "0x3e901bc0", getter=(_GETTER, 0x1D),
    ), ("s2:48-52,114-125",)),
    ReferenceSite("reinit.secondary", SECONDARY, SiteFacts(
        0x84004E1C, 0x84004E42, "index-fill", _SEC_SLOT, _SEC_CUR,
        (("acquire", _SEC_PUT), ("acquire", _SEC_POP),
         ("release", _SEC_PUT), ("tail-release", _SEC_POP)), 0x4000,
    ), ("s3:10-23,28-54",)),
    ReferenceSite("regular.put", REGULAR, SiteFacts(
        0x84004B96, 0x84004BE8, "put", _REG_SLOT, (_REG_CUR[1],),
        (("acquire", _REG_PUT), ("tail-release", _REG_PUT)),
        wrap_operand=_REG_OPERAND,
    ), ("s4:12-24,29-70",)),
    ReferenceSite("regular.pop", REGULAR, SiteFacts(
        0x84004C16, 0x84004C9A, "pop", _REG_SLOT, _REG_CUR,
        (("inline-acquire", _REG_POP), ("inline-release", _REG_POP)),
        wrap_operand=_REG_OPERAND,
    ), ("s5:14-36,41-103",)),
    ReferenceSite("secondary.put", SECONDARY, SiteFacts(
        0x84004D0E, 0x84004D44, "put", _SEC_SLOT, (_SEC_CUR[1],),
        (("acquire", _SEC_PUT), ("tail-release", _SEC_PUT)), wrap_operand=0x4000,
    ), ("s6:12-24,29-67",)),
    ReferenceSite("secondary.pop", SECONDARY, SiteFacts(
        0x84004D80, 0x84004DEA, "pop", _SEC_SLOT, _SEC_CUR,
        (("acquire", _SEC_POP), ("release", _SEC_POP)), wrap_operand=0x4000,
    ), ("s7:11-30,37-89",)),
    ReferenceSite("w20.startup", W20, SiteFacts(
        "w19_id_ring_init", None, "index-fill", "0x3e904634",
        ("0x3e903950", "0x3e901f40"), halfwords=0x2000, getter=(_GETTER, 0x106),
    ), ("s1:3", "s8:4-18")),
)

_BY_NAME = {r.name: r for r in REFERENCE_SITES}
_BY_ANCHOR = {r.facts.anchor if r.facts.anchor is not None else r.facts.entry: r
              for r in REFERENCE_SITES}
_FACT_FIELDS = tuple(f.name for f in fields(SiteFacts))
_FAMILY_SITES = {family: tuple(r.name for r in REFERENCE_SITES if r.family == family)
                 for family in (REGULAR, SECONDARY, W20)}
_INITIAL = {REGULAR: "boot.regular", SECONDARY: "boot.secondary", W20: "w20.startup"}
_WRAP = {REGULAR: ("regular.put", "regular.pop"),
         SECONDARY: ("secondary.put", "secondary.pop")}


def _text(x: object, limit: int = 64) -> bool:
    return type(x) is str and 0 < len(x) <= limit and x.isascii() and x.isprintable()


def _u32(x: object) -> bool:
    return type(x) is int and 0 <= x <= 0xFFFFFFFF


def _tuple(x: object, limit: int) -> bool:
    return type(x) is tuple and len(x) <= limit


def _well_shaped(f: object) -> bool:
    # Bound sizes and types before comparisons; in particular bools/floats
    # cannot stand in for integer addresses, counts or selectors.
    return (type(f) is SiteFacts
            and (_u32(f.entry) or _text(f.entry))
            and (f.anchor is None or _u32(f.anchor))
            and _text(f.operation) and _text(f.slot)
            and _tuple(f.cursors, 2) and all(_text(c) for c in f.cursors)
            and _tuple(f.sync, 4)
            and all(_tuple(step, 2) and len(step) == 2 and all(_text(v) for v in step)
                    for step in f.sync)
            and (f.halfwords is None or _u32(f.halfwords))
            and (f.getter is None or (_tuple(f.getter, 2) and len(f.getter) == 2
                                      and all(_u32(v) for v in f.getter)))
            and (f.wrap_operand is None or _u32(f.wrap_operand) or _text(f.wrap_operand)))


def _selected(obs: object) -> bool:
    return (type(obs) is Observation and _text(obs.path)
            and obs.path == SELECTED_REDIRECT)


@dataclass(frozen=True)
class SiteFinding:
    status: str
    site: str | None = None  # only a candidate when status is 'contradicted'
    differences: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()


def classify_site(observation: object) -> SiteFinding:
    """Check an original instruction/entry observation against all its anchors."""
    if _selected(observation):
        return SiteFinding("quarantined")
    if type(observation) is not Observation or not _text(observation.path):
        return SiteFinding("invalid")
    if observation.path == UNKNOWN:
        return SiteFinding("unresolved")
    if observation.path != ORIGINAL or not _well_shaped(observation.facts):
        return SiteFinding("invalid")
    f = observation.facts
    ref = _BY_ANCHOR.get(f.anchor if f.anchor is not None else f.entry)
    if ref is None:
        return SiteFinding("unresolved")
    diff = tuple(name for name in _FACT_FIELDS
                 if getattr(f, name) != getattr(ref.facts, name))
    return SiteFinding("contradicted" if diff else "matched", ref.name, diff, ref.evidence)


@dataclass(frozen=True)
class FamilyJoin:
    family: str
    matched: tuple[str, ...]
    missing: tuple[str, ...]

    @property
    def complete(self) -> bool:
        return not self.missing


@dataclass(frozen=True)
class CodeReport:
    findings: tuple[SiteFinding, ...]
    accepted_sites: tuple[str, ...]
    conflicts: tuple[str, ...]  # known sites with contradictory original facts
    families: tuple[FamilyJoin, ...]


def join_code(observations: list[Observation] | tuple[Observation, ...]) -> CodeReport:
    """Join exact site matches by logical family; no matching by count alone."""
    if type(observations) not in (list, tuple) or len(observations) > MAX_OBSERVATIONS:
        raise ValueError("observations must be a list/tuple of at most 64 records")
    findings = tuple(classify_site(o) for o in observations)
    conflicts = {m.site for m in findings if m.status == "contradicted"}
    good = {m.site for m in findings if m.status == "matched"} - conflicts
    families = tuple(FamilyJoin(family, tuple(n for n in names if n in good),
                                tuple(n for n in names if n not in good))
                     for family, names in _FAMILY_SITES.items())
    return CodeReport(findings, tuple(n for n in _BY_NAME if n in good),
                      tuple(n for n in _BY_NAME if n in conflicts), families)


@dataclass(frozen=True)
class ClaimFinding:
    status: str
    reason: str
    proved_value: int | str | None = None
    evidence: tuple[str, ...] = ()


def classify_claim(observations: list[Observation] | tuple[Observation, ...],
                   family: str, kind: str, asserted: object) -> ClaimFinding:
    """Separate static fill/operand statements from claims about live rings."""
    report = join_code(observations)
    if not _text(family) or family not in _FAMILY_SITES or not _text(kind):
        return ClaimFinding("invalid", "unknown family or malformed claim kind")
    # These statements (including their negatives) are not established here.
    limits = {
        "runtime_capacity": "neither a fill nor a successor rule proves capacity",
        "live_configuration": "no live configuration was observed",
        "alias": "pointer-slot identities do not resolve pointees or aliases",
        "physical_ring": "no physical ring binding or exclusion was observed",
    }
    if kind in limits:
        return ClaimFinding("unresolved", limits[kind])
    if kind == "initial_fill":
        sites, attr = (_INITIAL[family],), "halfwords"
    elif kind == "reinit_fill":
        sites = ("reinit.secondary",) if family == SECONDARY else ()
        attr = "halfwords"
    elif kind == "wrap_operand":
        sites, attr = _WRAP.get(family, ()), "wrap_operand"
    else:
        return ClaimFinding("unresolved", "no rule for this claim kind")
    if not (_u32(asserted) or (kind == "wrap_operand" and _text(asserted))):
        return ClaimFinding("invalid", "expected an unsigned integer or a wrap-operand name")
    if not sites or not all(s in report.accepted_sites for s in sites):
        return ClaimFinding("unresolved", "missing or conflicting original code anchors")
    refs = tuple(_BY_NAME[s] for s in sites)
    values = {getattr(r.facts, attr) for r in refs}
    if len(values) != 1 or None in values:
        return ClaimFinding("unresolved", "no common observed value at the required sites")
    expected, = values
    evidence = tuple(dict.fromkeys(e for ref in refs for e in ref.evidence))
    if asserted == expected:
        return ClaimFinding("supported", "matched original code anchors", expected, evidence)
    return ClaimFinding("contradicted", "different value at matched code anchors", expected, evidence)


S9_SCOPE = ("Pre-owned fixture matching the native initializer's first table extent, "
            "not a live device mapping.")
_S9_ENTRIES = 0x4000
_S9_KEYS = frozenset(("pair", "cases", "primary_table_entries", "physical", "scope"))
_S9_ROW_KEYS = frozenset(("old_slot", "next", "id", "total", "stats", "stats_present",
                          "consumer", "ordered", "whole_table", "table_storage_bytes"))
_S9_CASES = {f"h{h}:{'last' if last else 'penultimate'}:{int(stats)}": (last, stats)
             for h in (0, 7) for last in (False, True) for stats in (False, True)}


def _keys(value: object, expected) -> bool:
    return (type(value) is dict and len(value) == len(expected)
            and all(_text(k) and k in expected for k in value))


def _s9_error(receipt: object) -> str | None:
    if not _keys(receipt, _S9_KEYS):
        return "not the s9 receipt shape"
    n = receipt["primary_table_entries"]
    if not _u32(n) or n != _S9_ENTRIES or receipt["physical"] is not False:
        return "wrong s9 fixture extent or non-physical scope flag"
    scope = receipt["scope"]
    if not _text(scope, 128) or scope != S9_SCOPE or not _text(receipt["pair"], 128):
        return "wrong pre-owned scope or invalid pair token"
    rows = receipt["cases"]
    if not _keys(rows, _S9_CASES):
        return "expected the eight s9 case keys"
    for key, (last, stats) in _S9_CASES.items():
        row = rows[key]
        if not _keys(row, _S9_ROW_KEYS):
            return f"wrong row shape at {key}"
        old = n - (1 if last else 2)
        expected = {"old_slot": old, "next": 0 if last else old + 1, "id": 0x3FFF,
                    "total": 0, "stats": 0 if stats else 0xFFFFFFFF}
        if any(not _u32(row[k]) or row[k] != v for k, v in expected.items()):
            return f"wrong slot, token or counter projection at {key}"
        consumer, size = row["consumer"], row["table_storage_bytes"]
        if (row["stats_present"] is not stats or not _u32(consumer) or consumer >= n
                or not _u32(size) or not 2 <= size <= MAX_RECEIPT_STORAGE_BYTES
                or not all(_text(row[k], 128) for k in ("ordered", "whole_table"))):
            return f"invalid bounded fixture metadata at {key}"
    return None


@dataclass(frozen=True)
class FixtureBinding:
    """Caller-supplied code observations for the same healthy CPU-only fixture."""
    put: Observation
    pop: Observation  # static counterpart for the consumer anchor; not a pop trace


@dataclass(frozen=True)
class ReceiptFinding:
    status: str
    reason: str
    fixture_entries: int | None = None
    case_count: int = 0
    family: str | None = None


def classify_receipt(receipt: object, *, path: str = UNKNOWN,
                     binding: FixtureBinding | None = None) -> ReceiptFinding:
    """Validate an s9-shaped projection; only explicit original anchors can bind it."""
    if ((_text(path) and path == SELECTED_REDIRECT)
            or (type(binding) is FixtureBinding and (_selected(binding.put) or _selected(binding.pop)))):
        return ReceiptFinding("quarantined", "selected redirect is not original code/receipt evidence")
    if not _text(path) or path not in (ORIGINAL, UNKNOWN):
        return ReceiptFinding("invalid", "invalid receipt path")
    if binding is not None and type(binding) is not FixtureBinding:
        return ReceiptFinding("invalid", "invalid fixture binding")
    error = _s9_error(receipt)
    if error is not None:
        return ReceiptFinding("invalid", error)
    if path == ORIGINAL and binding is not None:
        put, pop = classify_site(binding.put), classify_site(binding.pop)
        if (put.status, put.site, pop.status, pop.site) == (
                "matched", "regular.put", "matched", "regular.pop"):
            return ReceiptFinding("joined_fixture", "matched the explicit regular put/pop anchors",
                                  _S9_ENTRIES, len(_S9_CASES), REGULAR)
    return ReceiptFinding("fixture_only", "s9 projection lacks a matched original regular binding",
                          _S9_ENTRIES, len(_S9_CASES))
