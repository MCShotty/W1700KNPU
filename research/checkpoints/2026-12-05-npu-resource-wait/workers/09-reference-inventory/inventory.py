"""Passive inventory of named original references and scoped RV32 PC evidence.

This is an in-memory projection API, not a receipt parser. Supply original
function bodies as half-open instruction-byte ranges (split at holes), and
only Ghidra references actually present in the reduced catalogue. A Reference
can omit its site if the export identifies only the owner. Entries identify
functions; display names need not be unique.

Project instruction PCs and watched-access PCs separately. The latter must
come from actual completed CPU-local field observations, with the instruction
PC and observed direction, not static xref kinds, access intent, or payloads.
PC sets intentionally discard repetition. A complete Execution covers all
executed instruction PCs in the window; a complete access PCSet covers just
its field/direction. An omitted stream is missing, not a complete empty set.
Scope qualification, range completeness and image identities are assertions
from the caller's evidence, not things this module can authenticate.

Use a common normalized PC coordinate space for this CPU. Distinct code
images, even at the same base, require caller-verified positional slices to
join. Omit changed/unverified ranges. A negative is about the complete
original body's corresponding spans in this window, not runtime-only code,
a different generation, or a different window. Site hits are positional PC
hits, not proof of access. No status or path inference is made.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass

FIELDS = ("ba", "pkt", "txcheck", "txpkt")
_DIRECTIONS = ("read", "write")
_TAGS = ("reference", "executed", "read", "write", "read_or_write",
         "unexecuted", "unknown_execution")
_LIMIT = 1 << 32


class EvidenceError(ValueError):
    """Malformed, conflicting, or out-of-scope reduced evidence."""


@dataclass(frozen=True)
class Code:
    image: str  # Caller-pinned exact image identity; not just a lineage name.
    space: str  # Caller-pinned CPU / normalized PC coordinate-space identity.


@dataclass(frozen=True)
class Scope:
    code: Code
    generation: str
    window: str
    ordinary: bool  # Explicit qualification by the caller, not inferred.


@dataclass(frozen=True)
class Span:
    lo: int
    hi: int


@dataclass(frozen=True)
class Function:
    entry: int
    name: str
    spans: Iterable[Span]
    body_complete: bool = False


@dataclass(frozen=True)
class Reference:
    entry: int
    site: int | None = None


@dataclass(frozen=True)
class Catalogue:
    references: Iterable[Reference]
    complete: bool = False


@dataclass(frozen=True)
class PCSet:
    pcs: Iterable[int]
    complete: bool = False


@dataclass(frozen=True)
class Execution:
    scope: Scope
    pc_set: PCSet


@dataclass(frozen=True)
class Accesses:
    scope: Scope
    by_kind: Mapping[tuple[str, str], PCSet]  # (field, observed direction)


@dataclass(frozen=True)
class Slice:
    entry: int
    original: Span
    runtime_lo: int  # Preserves offsets within this original slice.


@dataclass(frozen=True)
class Alignment:
    original: Code
    runtime: Code
    slices: Iterable[Slice]


def _need(condition, message):
    if not condition:
        raise EvidenceError(message)


def _rows(value, label):
    _need(not isinstance(value, (str, bytes, bytearray, Mapping)),
          f"{label}: expected a collection of records")
    try:
        return iter(value)
    except TypeError as exc:
        raise EvidenceError(f"{label}: expected a collection of records") from exc


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _code(code):
    _need(isinstance(code, Code) and _text(code.image) and _text(code.space),
          "expected a pinned image and PC space")


def _scope(scope):
    _need(isinstance(scope, Scope) and _text(scope.generation) and _text(scope.window),
          "expected a generation and window")
    _code(scope.code)
    _need(scope.ordinary is True, "ordinary scope must be explicitly qualified")
    return scope


def _pc(value):
    _need(type(value) is int and 0 <= value < _LIMIT and value % 2 == 0,
          "expected an integer halfword-aligned RV32 PC")
    return value


def _span(span):
    _need(isinstance(span, Span), "expected a half-open Span")
    lo = _pc(span.lo)
    hi = span.hi
    _need(type(hi) is int and lo < hi <= _LIMIT and hi % 2 == 0,
          "invalid half-open RV32 span end")
    return lo, hi


def _coverage(complete):
    _need(type(complete) is bool, "completeness must be a bool")
    return "complete" if complete else "partial"


class _Index:
    # Rows: (indexed lo, indexed hi, function entry, original lo).
    def __init__(self, rows, label):
        self.rows = sorted(rows)
        for prev, row in zip(self.rows, self.rows[1:]):
            _need(prev[1] <= row[0], f"overlapping {label} spans")
        self.starts = [row[0] for row in self.rows]

    def at(self, pc):
        i = bisect_right(self.starts, pc) - 1
        if i >= 0 and pc < self.rows[i][1]:
            return self.rows[i]
        return None


def _static(functions, catalogues):
    entries, sizes, spans = {}, {}, []
    for fn in _rows(functions, "functions"):
        _need(isinstance(fn, Function) and _text(fn.name), "expected a named Function")
        entry = _pc(fn.entry)
        _coverage(fn.body_complete)
        _need(entry not in entries, "duplicate original function entry")
        ranges = [_span(s) for s in _rows(fn.spans, "function spans")]
        _need(any(lo <= entry < hi for lo, hi in ranges), "entry outside its function body")
        spans.extend((lo, hi, entry, lo) for lo, hi in ranges)
        entries[entry] = fn
        sizes[entry] = sum(hi - lo for lo, hi in ranges)
    index = _Index(spans, "original function")

    _need(isinstance(catalogues, Mapping), "expected catalogues keyed by field")
    static = {}
    for field, catalogue in catalogues.items():
        _need(field in FIELDS and isinstance(catalogue, Catalogue),
              "unknown field or invalid Catalogue")
        coverage = _coverage(catalogue.complete)
        sites = {}
        for ref in _rows(catalogue.references, "references"):
            _need(isinstance(ref, Reference), "expected a Reference")
            entry = _pc(ref.entry)
            _need(entry in entries, "reference names an unknown original function entry")
            pcs = sites.setdefault(entry, set())
            if ref.site is not None:
                pc = _pc(ref.site)
                row = index.at(pc)
                _need(row is not None and row[2] == entry,
                      "reference site outside its declared function body")
                pcs.add(pc)
        static[field] = (sites, coverage)
    return entries, sizes, index, static


def _pc_set(batch):
    _need(isinstance(batch, PCSet), "expected a PCSet")
    return {_pc(pc) for pc in _rows(batch.pcs, "observed PCs")}, _coverage(batch.complete)


def _observations(execution, accesses):
    scope, traced, watched = None, None, {}
    if execution is not None:
        _need(isinstance(execution, Execution), "expected Execution evidence")
        scope, traced = _scope(execution.scope), _pc_set(execution.pc_set)
    if accesses is not None:
        _need(isinstance(accesses, Accesses), "expected Accesses evidence")
        other = _scope(accesses.scope)
        _need(scope is None or scope == other, "observation scope mismatch")
        scope = other
        _need(isinstance(accesses.by_kind, Mapping), "expected field/direction PC sets")
        for key, batch in accesses.by_kind.items():
            _need(isinstance(key, tuple) and len(key) == 2 and key[0] in FIELDS
                  and key[1] in _DIRECTIONS, "unknown watched field or direction")
            watched[key] = _pc_set(batch)
    return scope, traced, watched


def _placement(original, scope, alignment, index, sizes):
    if scope is None:
        _need(alignment is None, "alignment supplied without an observation scope")
        return _Index((), "runtime"), {}, "no_observations"
    runtime = scope.code
    _need(original.space == runtime.space, "PC space mismatch; normalize before joining")
    if original == runtime:
        _need(alignment is None, "identical code already has identity correspondence")
        return index, sizes, "identity"
    if alignment is None:
        return _Index((), "runtime"), {}, "missing"
    _need(isinstance(alignment, Alignment) and alignment.original == original
          and alignment.runtime == runtime, "alignment image or space mismatch")
    source, dest, lengths = [], [], defaultdict(int)
    for piece in _rows(alignment.slices, "alignment slices"):
        _need(isinstance(piece, Slice), "expected a Slice")
        entry, (lo, hi), run_lo = _pc(piece.entry), _span(piece.original), _pc(piece.runtime_lo)
        owner = index.at(lo)
        _need(owner is not None and owner[2] == entry and hi <= owner[1],
              "alignment slice outside its declared original span")
        length = hi - lo
        _need(run_lo + length <= _LIMIT, "alignment slice exceeds RV32 space")
        source.append((lo, hi, entry, lo))
        dest.append((run_lo, run_lo + length, entry, lo))
        lengths[entry] += length
    _Index(source, "alignment source")
    return _Index(dest, "alignment runtime"), lengths, "explicit"


def _members(entries):
    return {"entries": sorted(entries), "known_count": len(entries)}


def _actual(batch, placed):
    if batch is None:
        return dict(coverage="missing", distinct_pc_count=None,
                    by_function=None, unmapped_pcs=None), set()
    pcs, coverage = batch
    by_fn, unmapped = defaultdict(list), []
    for pc in sorted(pcs):
        row = placed.at(pc)
        if row is None:
            unmapped.append(pc)
        else:
            by_fn[row[2]].append(pc)
    return dict(coverage=coverage, distinct_pc_count=len(pcs), unmapped_pcs=unmapped,
                by_function=[dict(entry=e, pcs=by_fn[e]) for e in sorted(by_fn)]), set(by_fn)


def check_inventory(*, original: Code, functions: Iterable[Function],
                    catalogues: Mapping[str, Catalogue], execution: Execution | None = None,
                    accesses: Accesses | None = None, alignment: Alignment | None = None) -> dict:
    """Join one ordinary observation window; return a deterministic JSON-safe report.

    Per-field ``sets`` are restricted to the listed original references. In
    contrast, ``actual`` preserves all observed field/direction PCs including
    those with a mapped owner not listed for the field and unmapped PCs. A
    ``None`` set has a missing input. A present set (even if empty) counts
    only known members, not a negative for an incomplete input. In ``totals``
    the unique count is a union by original entry; memberships may overlap.
    """
    _code(original)
    entries, sizes, index, static = _static(functions, catalogues)
    scope, traced, watched = _observations(execution, accesses)
    placed, lengths, mapping = _placement(original, scope, alignment, index, sizes)

    access_pcs = set().union(*(batch[0] for batch in watched.values()))
    exec_pcs, exec_coverage = traced if traced is not None else (set(), "missing")
    if exec_coverage == "complete":
        _need(access_pcs <= exec_pcs, "actual access PC absent from complete execution evidence")

    # Actual CPU accesses also witness execution, but never the reverse.
    sites_of_interest = {pc for sites, _ in static.values() for pcs in sites.values() for pc in pcs}
    site_hits, witnesses, exec_unmapped = set(), {}, 0
    for pc in exec_pcs | access_pcs:
        row = placed.at(pc)
        if row is None:
            exec_unmapped += pc in exec_pcs
            continue
        lo, _, entry, original_lo = row
        site = original_lo + (pc - lo)
        if site in sites_of_interest:
            site_hits.add(site)
        if entry not in witnesses or pc < witnesses[entry]["pc"]:
            witnesses[entry] = dict(pc=pc, original_pc=site,
                                    in_execution=pc in exec_pcs, in_access=pc in access_pcs)

    function_rows, states = [], defaultdict(set)
    for entry, fn in sorted(entries.items()):
        mapped = lengths.get(entry, 0) == sizes[entry]
        witness = witnesses.get(entry)
        state = "unknown"
        if witness is not None:
            state = "executed"
        elif exec_coverage == "complete" and mapped and fn.body_complete:
            state = "unexecuted"
        states[state].add(entry)
        function_rows.append(dict(entry=entry, name=fn.name, body_complete=fn.body_complete,
                                  all_listed_bytes_mapped=mapped, execution=state, witness=witness))

    fields = {}
    for field in FIELDS:
        sites, coverage = static.get(field, ({}, "missing"))
        refs = set(sites)
        ref_rows = None if coverage == "missing" else [
            dict(entry=e, site_pcs=sorted(sites[e]), observed_site_pcs=sorted(sites[e] & site_hits))
            for e in sorted(refs)
        ]
        actual, joined = {}, {}
        for kind in _DIRECTIONS:
            actual[kind], joined[kind] = _actual(watched.get((field, kind)), placed)
        sets = dict.fromkeys(_TAGS)
        if coverage != "missing":
            sets["reference"] = _members(refs)
            for tag, state in (("executed", "executed"), ("unexecuted", "unexecuted"),
                               ("unknown_execution", "unknown")):
                sets[tag] = _members(refs & states[state])
            for kind in _DIRECTIONS:
                if (field, kind) in watched:
                    sets[kind] = _members(refs & joined[kind])
            if sets["read"] is not None or sets["write"] is not None:
                sets["read_or_write"] = _members(refs & (joined["read"] | joined["write"]))
        fields[field] = dict(catalogue_coverage=coverage, references=ref_rows,
                             sets=sets, actual=actual)

    totals = {}
    for tag in _TAGS:
        present = {field: row["sets"][tag] for field, row in fields.items()
                   if row["sets"][tag] is not None}
        union = {entry for group in present.values() for entry in group["entries"]}
        totals[tag] = dict(entries=sorted(union), known_unique_functions=len(union),
                           known_field_memberships=sum(g["known_count"] for g in present.values()),
                           fields_with_sets=list(present))
    return dict(original=asdict(original), scope=asdict(scope) if scope is not None else None,
                alignment=mapping, functions=function_rows, fields=fields, totals=totals,
                execution=dict(coverage=exec_coverage,
                               distinct_pc_count=len(exec_pcs) if traced is not None else None,
                               unmapped_pc_count=exec_unmapped if traced is not None else None))
