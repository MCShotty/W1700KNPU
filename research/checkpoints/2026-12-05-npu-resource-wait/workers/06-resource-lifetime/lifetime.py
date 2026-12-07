"""Passive verifier for the pkt, ba, txpkt and txcheck CPU-local declarations.

verify_lifetime takes *in-process* observations, not a W31 receipt format. The
caller must obtain them from a single reset generation of the scoped normal run.
Do not turn a different case, static xref, snapshot, debugger read, register
sample or a W30 EFFECTS row into an executed access. No address discovery,
firmware execution or device/payload access is performed here.

Stage.rank is optional evidence of non-overlapping, ordered windows. It is not
inferred from stage names, iteration order or API numbers. An ordinal is a
measured event order within (stage, hart); only set shared_ordinal if all those
harts use the same measured event order in that stage. Report arrays are sorted
for presentation, not as a cross-hart execution order. A window count is an
observed count (possibly a lower bound), null if empty and not covered. A
coverage assertion means the observer covered that exact whole window, not all
harts or stages. Digest comparisons refer only to the recorded bytes; they do
not prove a reads-from edge, backing, allocation, ownership or traffic.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from hashlib import sha256
import re
from types import MappingProxyType


# s2, corroborated by s3 resources rows. The third column describes the W30
# sample, not a value or transform to predict in a new generation.
NATIVE = MappingProxyType({
    "pkt": (8, 2214648786, True),
    "ba": (7, 2214648866, True),
    "txpkt": (23, 2214650576, True),
    "txcheck": (32, 2214650656, False),
})
CELLS = tuple(NATIVE)
_AT_STORE_PC = {pc: cell for cell, (_, pc, _) in NATIVE.items()}
_ZERO = {n: sha256(bytes(n)).hexdigest() for n in (1, 2, 4)}

# s1 original decision entries and unchanged continuations. These are rules
# for *checking* a witnessed W31 decision, not sites that we claim executed.
FIRST_PC, RETRY_PC = 0x84004F0A, 0x84004F16
WAIT_PC, SPAN_PC = 0x84004F0E, 0x84004F1A
_LIMITS = {
    "physical_backing_known": False,
    "physical_ownership": "not_established",
    "data_plane_load": "not_assessed",
}


@dataclass(frozen=True)
class Stage:
    name: str
    rank: int | None = None
    shared_ordinal: bool = False


@dataclass(frozen=True)
class Point:
    generation: str
    stage: str
    hart: int
    ordinal: int


@dataclass(frozen=True)
class Access:
    """One executed access projected onto a known cell, never a payload access.

    digest/prior_digest are SHA-256 of the accessed byte span, not of its
    textual value or address. None means missing. input_digest denotes the
    correlated incoming four bytes, if observed; operation is optional observed
    context, not a substitute for observing the store. Set reset only with
    evidence of initial CPU reset provenance, never because a value is zero.
    Smaller spans are retained and not promoted to full-word accesses.
    """
    at: Point
    cell: str
    op: str
    pc: int
    width: int = 4
    offset: int = 0
    digest: str | None = None
    prior_digest: str | None = None
    input_digest: str | None = None
    operation: int | None = None
    reset: bool = False


@dataclass(frozen=True)
class Coverage:
    generation: str
    stage: str
    hart: int
    cell: str
    reads: bool = False
    writes: bool = False


@dataclass(frozen=True)
class WaitDecision:
    """W31 register/continuation observation, not a memory observation.

    entry_pc identifies the witnessed first or retry decision. a5_digest is of
    the four result bytes. next_pc is the observed continuation, not a predicted
    one. read_at is an optional *measured* link to the same-hart full-word load,
    never guessed from a nearby PC or a matching value. A common Point is OK
    when the observer correlates both observations to the same measured event.
    """
    at: Point
    entry_pc: int
    a5_digest: str | None = None
    next_pc: int | None = None
    read_at: Point | None = None


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _natural(x):
    return type(x) is int and x >= 0


def _name(x):
    return isinstance(x, str) and bool(x.strip())


def _pc(x):
    return _natural(x) and x <= 0xFFFFFFFF and x % 2 == 0


def _check_digest(x, *, required=False):
    _require((x is None and not required) or
             (isinstance(x, str) and re.fullmatch(r"[0-9a-f]{64}", x)),
             "expected a lowercase byte-span SHA-256 digest")


def _equal(a, b):
    return None if a is None or b is None else a == b


def _where(p):
    return {"stage": p.stage, "hart": p.hart, "ordinal": p.ordinal}


def _key(p):
    return p.stage, p.hart, p.ordinal


def _cmp(a, b):
    return (a > b) - (a < b)


def _order(a, b, stages):
    if a.stage == b.stage:
        if a.hart == b.hart or stages[a.stage].shared_ordinal:
            return _cmp(a.ordinal, b.ordinal)
    else:
        ar, br = stages[a.stage].rank, stages[b.stage].rank
        if ar is not None and br is not None:
            return _cmp(ar, br)
    return None


def _last_observed_write(read, writes, order):
    """Find a greatest known-before overlapping write, if unambiguous.

    Unordered potential writers block the result. Even a result says nothing
    about unobserved writes. A partial overlap is not a full-value match.
    """
    candidates = []
    last = None
    for w in writes:
        if (w.offset >= read.offset + read.width or
                read.offset >= w.offset + w.width):
            continue
        relation = order(w.at, read.at)
        if relation == 1:
            continue
        candidates.append(w)
        if relation == -1 and (last is None or order(last.at, w.at) == -1):
            last = w
    if last is not None and all(w is last or order(w.at, last.at) == -1
                                for w in candidates):
        return last
    return None


def _same_span(a, b):
    return _equal(a.digest, b.digest) if (a.offset, a.width) == (b.offset, b.width) else None


def verify_lifetime(generation: str, *, stages: Iterable[Stage] = (),
                    accesses: Iterable[Access] = (), coverage: Iterable[Coverage] = (),
                    decisions: Iterable[WaitDecision] = ()) -> dict:
    """Return a redacted, JSON-ready summary; malformed normalized inputs raise.

    Missing observations are not input errors. A publication anchor requires
    an executed, correctly shaped store at the known native site. 'Before' or
    'after' compares to one such *observed* store for that cell; it doesn't
    claim that this was the only store that could have executed.
    """
    _require(_name(generation), "generation label required")
    stage_map, ranks = {}, set()
    for s in stages:
        _require(isinstance(s, Stage) and _name(s.name) and s.name not in stage_map,
                 "invalid or duplicate stage")
        _require(type(s.shared_ordinal) is bool, "invalid stage clock flag")
        if s.rank is not None:
            _require(_natural(s.rank) and s.rank not in ranks, "invalid or duplicate stage rank")
            ranks.add(s.rank)
        stage_map[s.name] = s

    scopes, shared, covers = set(), {}, {}

    def check_scope(gen, stage, hart):
        _require(gen == generation, "mixed reset generations")
        _require(_name(stage) and stage in stage_map and _natural(hart),
                 "undeclared stage or invalid hart")

    def check_point(p, *, observed=False):
        _require(isinstance(p, Point), "expected an observation point")
        check_scope(p.generation, p.stage, p.hart)
        _require(_natural(p.ordinal), "invalid ordinal")
        if observed:
            scopes.add((p.stage, p.hart))
            if stage_map[p.stage].shared_ordinal:
                _require(shared.setdefault((p.stage, p.ordinal), p.hart) == p.hart,
                         "shared ordinal reused by two harts")

    for c in coverage:
        _require(isinstance(c, Coverage), "expected coverage evidence")
        check_scope(c.generation, c.stage, c.hart)
        _require(c.cell in CELLS and type(c.reads) is bool and type(c.writes) is bool,
                 "invalid coverage evidence")
        key = c.stage, c.hart, c.cell
        _require(key not in covers, "duplicate coverage evidence")
        covers[key] = c
        scopes.add((c.stage, c.hart))

    subjects = {}
    for a in accesses:
        _require(isinstance(a, Access), "expected an executed access")
        check_point(a.at, observed=True)
        _require(a.at not in subjects, "duplicate access point")
        _require(a.cell in CELLS and a.op in ("read", "write") and _pc(a.pc),
                 "invalid cell, access direction or PC")
        _require(type(a.width) is int and a.width in _ZERO and _natural(a.offset)
                 and a.offset + a.width <= 4, "access is not a span within a cell")
        _require(type(a.reset) is bool and (a.operation is None or _natural(a.operation)),
                 "invalid write context")
        _require(a.op == "write" or (not a.reset and a.operation is None and
                 a.input_digest is None and a.prior_digest is None), "write context on a read")
        for digest in (a.digest, a.prior_digest, a.input_digest):
            _check_digest(digest)
        subjects[a.at] = a

    def order(a, b):
        return _order(a, b, stage_map)

    issues = []

    def issue(code, at, cell=None):
        row = {"code": code, "at": _where(at)}
        if cell is not None:
            row["cell"] = cell
        issues.append(row)

    events = sorted(subjects.values(), key=lambda a: _key(a.at))
    pubs = {cell: [] for cell in CELLS}
    writes = defaultdict(list)
    reset_writes = []
    buckets = {}
    bad_publication = False
    for a in events:
        if a.op == "read":
            buckets[a.at] = "reads"
            continue
        writes[a.cell].append(a)
        bucket = "other_writes"
        native_cell = _AT_STORE_PC.get(a.pc)
        if native_cell is not None:
            if (a.cell == native_cell and a.width == 4 and not a.reset and
                    (a.operation is None or a.operation == NATIVE[native_cell][0])):
                pubs[a.cell].append(a)
                bucket = "publications"
            else:
                issue("publication_site_mismatch", a.at, a.cell)
                bad_publication = True
        elif a.reset:
            reset_writes.append(a)
            bucket = "reset_writes"
        buckets[a.at] = bucket

    for cell, group in pubs.items():
        for extra in group[1:]:
            issue("multiple_publications", extra.at, cell)
            bad_publication = True
    all_publications = [p for group in pubs.values() for p in group]
    for r in reset_writes:
        if any(order(p.at, r.at) == -1 for p in all_publications):
            issue("initial_reset_after_publication", r.at, r.cell)
    publication_status = ("contradictory" if bad_publication else
                          "four_observed" if all(pubs.values()) else "incomplete")

    histories = {cell: {bucket: [] for bucket in
                 ("reset_writes", "publications", "other_writes", "reads")} for cell in CELLS}
    windows = defaultdict(list)
    for a in events:
        group = pubs[a.cell]
        anchor = group[0] if len(group) == 1 else None
        relation = ("publication_missing" if not group else "publication_ambiguous")
        if anchor is not None:
            relation = {-1: "before", 0: "at_publication", 1: "after",
                        None: "unordered"}[order(a.at, anchor.at)]
        row = {"at": _where(a.at), "pc": a.pc, "offset": a.offset, "width": a.width,
               "value_is_zero": _equal(a.digest, _ZERO[a.width]),
               "relative_to_publication": relation}
        if a.op == "write":
            row.update(prior_is_zero=_equal(a.prior_digest, _ZERO[a.width]),
                       operation_observed=a.operation,
                       same_word_as_input=_equal(a.digest, a.input_digest) if a.width == 4 else None)
        else:
            last = _last_observed_write(a, writes[a.cell], order)
            row.update(last_observed_write=_where(last.at) if last is not None else None,
                       matches_last_observed_write=_same_span(a, last) if last is not None else None,
                       matches_publication_word=_same_span(a, anchor) if relation == "after" else None)
            if publication_status == "four_observed":
                directions = {order(a.at, p.at) for p in all_publications}
                if directions == {-1}:
                    batch = "before_all"
                elif directions == {1}:
                    batch = "after_all"
                elif -1 in directions and 1 in directions:
                    batch = "between"
                else:
                    batch = "unordered"
            else:
                batch = None
            row["relative_to_all_publications"] = batch
        bucket = buckets[a.at]
        histories[a.cell][bucket].append(row)
        windows[a.at.stage, a.at.hart, a.cell].append((bucket, row))

    wait_rows = []
    seen_decisions = set()
    for d in decisions:
        _require(isinstance(d, WaitDecision), "expected a W31 decision observation")
        check_point(d.at, observed=True)
        _require(d.at not in seen_decisions, "duplicate decision point")
        seen_decisions.add(d.at)
        _require(_pc(d.entry_pc) and d.entry_pc in (FIRST_PC, RETRY_PC), "unknown W31 decision site")
        _require(d.next_pc is None or _pc(d.next_pc), "invalid observed continuation PC")
        _check_digest(d.a5_digest)
        zero = _equal(d.a5_digest, _ZERO[4])
        expected = None if zero is None else (WAIT_PC if zero else SPAN_PC)
        matches_route = _equal(expected, d.next_pc)
        if matches_route is False:
            issue("wait_continuation_mismatch", d.at)
        link, match = "not_supplied", None
        if d.read_at is not None:
            check_point(d.read_at)
            read = subjects.get(d.read_at)
            link = "missing"
            if read is not None:
                load_order = order(read.at, d.at)
                if read.op != "read" or read.width != 4 or read.at.hart != d.at.hart or load_order == 1:
                    link = "invalid"
                    issue("invalid_decision_read_link", d.at, read.cell)
                elif load_order is None:
                    link = "unordered"
                else:
                    link = "observed"
                    match = _equal(d.a5_digest, read.digest)
                    if match is False:
                        issue("a5_read_disagreement", d.at, read.cell)
        wait_rows.append({"at": _where(d.at), "entry_pc": d.entry_pc, "a5_is_zero": zero,
                          "observed_next_pc": d.next_pc, "expected_next_pc": expected,
                          "route_matches": matches_route, "read_link": link,
                          "read_at": _where(d.read_at) if d.read_at is not None else None,
                          "a5_matches_read": match})

    window_rows = []
    for stage, hart in sorted(scopes):
        for cell in CELLS:
            key = stage, hart, cell
            records = windows[key]
            c = covers.get(key)
            reads_complete, writes_complete = (c.reads, c.writes) if c else (False, False)
            reads = [r for bucket, r in records if bucket == "reads"]
            nwrite = len(records) - len(reads)
            read_count = len(reads) if reads or reads_complete else None
            window_rows.append({
                "stage": stage, "hart": hart, "cell": cell,
                "reads_complete": reads_complete, "writes_complete": writes_complete,
                "read_count": read_count,
                "read_status": ("observed" if reads else
                                "no_reader_observed" if reads_complete else "unmeasured"),
                "zero_value_reads": (sum(r["value_is_zero"] is True for r in reads)
                                     if read_count is not None else None),
                "unknown_value_reads": (sum(r["value_is_zero"] is None for r in reads)
                                        if read_count is not None else None),
                "write_count": nwrite if nwrite or writes_complete else None,
            })
    return {"generation": generation, "scope": "CPU-local declaration access observations",
            "publication_status": publication_status, "cells": histories, "windows": window_rows,
            "wait_decisions": sorted(wait_rows, key=lambda r: tuple(r["at"].values())),
            "issues": issues, **_LIMITS}


def _object(x):
    _require(isinstance(x, Mapping), "expected a checkpoint JSON object")
    return x


def check_bootstrap(resources: Mapping | None, effects: Mapping | None) -> dict:
    """Check consistency of s2/s3 W30 fields, not authenticity or W31 receipts.

    Reports reference publications and measured input/store relations only.
    There is no stage/hart/ordinal evidence in these resource rows. In
    particular a zero prior is not a reset write, and a wire row isn't a store
    or a successful lifecycle. Absent checkpoint fields/rows are missing;
    contradictory checkpoint data raises ValueError.
    """
    result = {"reference": "w30-effects/v1", "dynamic_timeline": False, **_LIMITS}
    if resources is None or effects is None:
        return dict(result, status="missing", missing=[name for name, doc in
                    (("RESOURCES", resources), ("EFFECTS", effects)) if doc is None])
    try:
        r, e = _object(resources), _object(effects)
        _require(e["schema"] == "w30-effects/v1" and e["scope"] ==
                 "checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET",
                 "not the observed bootstrap EFFECTS checkpoint shape")
        _check_digest(r["pair"], required=True)
        _require(r["pair"] == e["pair"], "checkpoint pair labels disagree")
        _require(r["physical"] is False and r["physical_backing_known"] is False
                 and e["physical"] is False, "outside software-only bootstrap evidence")
        names = ("parent", "child")
        exercised = r["exercised"]
        _require(isinstance(exercised, list) and len(exercised) == len(names)
                 and all(n in exercised for n in names), "unexpected exercised bootstrap cohorts")
        cohorts = _object(e["cohorts"])
        native = _object(r["native"])
        summaries = {n: {} for n in names}
        for cell, (op, pc, same) in NATIVE.items():
            ref = _object(native[cell])
            incoming, stored = ref["incoming"], ref["stored"]
            for digest in (incoming, stored):
                _check_digest(digest, required=True)
            _require(type(ref["operation"]) is int and ref["operation"] == op
                     and _pc(ref["store_pc"]) and ref["store_pc"] == pc
                     and ref["same_word"] is same and (incoming == stored) is same,
                     f"native bootstrap store summary disagreement: {cell}")
            for n in names:
                rows = _object(_object(cohorts[n])["resources"])[cell]
                _require(isinstance(rows, list), "bootstrap resource rows must be a list")
                if not rows:
                    raise KeyError(f"{n}.resources.{cell} row")
                _require(len(rows) == 1, f"multiple bootstrap stores for {n}.{cell}")
                row = _object(rows[0])
                _require(_pc(row["pc"]) and row["pc"] == pc and type(row["width"]) is int
                         and row["width"] == 4 and row["in_implementation"] is True
                         and row["input"] == incoming and row["stored"] == stored
                         and row["prior"] == _ZERO[4], f"bootstrap effect disagreement: {n}.{cell}")
                summaries[n][cell] = {"operation": op, "store_pc": pc, "width": 4,
                                      "same_word_as_input": same, "prior_is_zero": True}
        return dict(result, status="reference_checked", cohorts=summaries)
    except KeyError as missing:
        return dict(result, status="missing", missing=[str(missing.args[0])])
