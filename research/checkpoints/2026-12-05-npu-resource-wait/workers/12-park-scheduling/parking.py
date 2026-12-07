"""Read-only evidence checks for the offline, eight-hart parking experiment.

verify() and compare() take semantic observations, NOT a public receipt format.
An adapter for an actual capture must identify native instructions, transaction
identities, the reset/PCI session and the covered audit interval. It must not
translate a delay count into a sleep/resume, a scheduler budget into executed
instructions, a parked flag into a PC, a status read into a payload read, or an
intended stop into a native return. Marks must have a common, recorded order
within a run. If order or provenance can't be recovered, leave the corresponding
evidence absent. Qualification is conditional on trustworthy instrumentation;
this is not authentication of the recorder.

The CLI accepts only the historical formats visible in s2-s4. None can qualify
a scheduled run. The module does not run either CPU, generate messages, or set
any state in an observer, guest, or device.
"""

import argparse
import json
import re
from bisect import bisect_right
from dataclasses import dataclass

HARTS = tuple(range(8))
FULL_MASK = (1 << len(HARTS)) - 1
# Observed SET order in s3 (frames) and s4 (host completions); not a control API.
SET_APIS = (18, 32, 8, 23, 7, 12)


class EvidenceError(ValueError):
    """Malformed, contradictory, or out-of-scope evidence."""


def _require(ok, why):
    if not ok:
        raise EvidenceError(why)


def _uint(x, limit=None):
    return type(x) is int and x >= 0 and (limit is None or x < limit)


def _rc(x):
    return type(x) is int and -(1 << 31) <= x < (1 << 31)


def _address(x, alignment, bits):
    return _uint(x, 1 << bits) and x != 0 and x % alignment == 0


def _text(x):
    return isinstance(x, str) and bool(x.strip())


def _digest(x):
    return isinstance(x, str) and re.fullmatch(r"[0-9a-f]{64}", x) is not None


def _ordered(*ns):
    return all(a < b for a, b in zip(ns, ns[1:]))


def classify_mask(mask):
    """Classify a decoded *firmware reply* mask, not a vector of flags."""
    if mask is None:
        return "not-observed"
    _require(_uint(mask, FULL_MASK + 1), "reply mask outside eight-hart domain")
    return "empty" if mask == 0 else "full" if mask == FULL_MASK else "partial"


@dataclass(frozen=True)
class Generation:
    capture: str
    reset: str
    session: str


@dataclass(frozen=True)
class Mark:
    run: Generation
    seq: int


@dataclass(frozen=True)
class Audit:
    first: Mark
    through: Mark
    # None means the audit did not establish the fact. ordinary_pci attests
    # normal emissions only, fresh PCI objects, and verified unmodified Linux
    # module pins (no manual requests, authorization changes or bypasses).
    # synthetic_success covers fabricated wake/return/status/reply/flags, etc.
    observer_writes: int | None = None
    intervening_resets: int | None = None
    forced_ready: bool | None = None
    synthetic_success: bool | None = None
    fixture_producer: bool | None = None
    physical: bool | None = None
    endpoint_entered: bool | None = None
    ordinary_pci: bool | None = None


@dataclass(frozen=True)
class Call:
    # Executed AArch64 call, identified by the adapter on the pinned native path.
    at: Mark
    task: str
    pc: int
    link: int
    caller_sp: int


@dataclass(frozen=True)
class HostPC:
    at: Mark
    task: str
    pc: int
    sp: int


@dataclass(frozen=True)
class Sleep:
    call: Call  # actual entry to ordinary Linux sleep, not just a delay callsite
    resume: HostPC | None = None  # first actual instruction at the saved link
    held_through: Mark | None = None  # observed blocked through this inclusive point


@dataclass(frozen=True)
class ReturnEdge:
    call: Call
    ret: HostPC  # executed native RET in the identified callee
    target: int
    result: int
    resume: HostPC | None = None  # actual caller continuation, not the target alone


@dataclass(frozen=True)
class Tag:
    at: Mark
    serial: int  # measured same-run transaction identity, not a digest


@dataclass(frozen=True)
class SetCompletion:
    api: int
    request: Tag
    callback: Tag  # actual RV32 SET callback/reply
    command: ReturnEdge  # real native Linux command return and caller resume


@dataclass(frozen=True)
class HartSample:
    at: Mark
    hart: int
    pc: int
    instructions: int  # measured cumulative executed/retired CPU instructions
    admission_closed: bool | None = None  # observed at this sample, not inferred


@dataclass(frozen=True)
class HartSlice:
    wait: Mark  # identifies the Linux sleep that permitted this work
    before: HartSample
    after: HartSample


@dataclass(frozen=True)
class ParkSites:
    # Independently identified PCs *inside closed parking* for this image,
    # indexed by hart. Empty entry means no qualified map for that hart. A PC
    # from the terminal snapshot of a separate reset is not such a map.
    image: str
    inside: tuple[tuple[int, ...], ...]


@dataclass(frozen=True)
class MaskReply:
    event: Tag  # actual firmware emission, distinct from host delivery
    mask: int | None  # decoded from that reply, if observed


@dataclass(frozen=True)
class NativeRead:
    event: Tag
    task: str
    pc: int  # executed read site in pinned Linux, not a probe's read
    kind: str  # semantic meaning established by the adapter: 'status' or 'mask'
    value: int


@dataclass(frozen=True)
class Query:
    operation: str  # semantic operation/inputs for cross-cohort alignment
    request: Tag  # native Linux emission of an ordinary status query
    firmware: MaskReply | None = None
    delivery: Tag | None = None  # observed Linux bus return for the transaction
    reads: tuple[NativeRead, ...] | None = None  # None != monitored with zero reads


@dataclass(frozen=True)
class RunEvidence:
    cohort: str
    begin: Mark  # observed generation start
    cut: Mark  # inclusive last observed point, not the logging timestamp
    task: str  # native provider task for host instructions in this view
    image: str | None = None
    module_pins: tuple[tuple[str, str], ...] | None = None
    workload: str | None = None  # independently matched workload/inputs (not masks)
    policy: str | None = None    # recorded scheduling policy label
    audit: Audit | None = None
    sets: tuple[SetCompletion, ...] | None = None  # complete observed prefix, or None if unavailable
    waits: tuple[Sleep, ...] | None = None
    slices: tuple[HartSlice, ...] | None = None
    sites: ParkSites | None = None
    queries: tuple[Query, ...] | None = None
    inner_return: ReturnEdge | None = None     # init-memory back to provider
    provider_return: ReturnEdge | None = None  # public provider back to mt76


def verify(run: RunEvidence) -> dict:
    """Check one capture. Report scoped observations, never device completion.

    Explicit disallowed evidence raises even if other evidence is missing. An
    incomplete scope audit withholds qualification. Gaps remain gaps, not
    zero/false observations. Numerical instruction deltas are CPU execution,
    never a proxy for jobs or resources retired.
    """
    g = run.begin.run
    _require(all(map(_text, (g.capture, g.reset, g.session, run.cohort, run.task))),
             "missing run/session/task identity")
    lo, hi = run.begin.seq, run.cut.seq
    _require(_uint(lo) and _uint(hi) and lo <= hi and run.cut.run == g,
             "cut must be in the reset-started session")
    missing = set()
    host_activity = []

    def point(m):
        _require(m.run == g, "evidence from another capture/reset/session")
        _require(_uint(m.seq) and lo <= m.seq <= hi, "event outside observed cut")
        return m.seq

    def host(m):
        n = point(m)
        host_activity.append(n)
        return n

    def call(c):
        _require(c.task == run.task and _address(c.pc, 4, 64)
                 and _address(c.link, 4, 64) and c.link == c.pc + 4
                 and _address(c.caller_sp, 16, 64), "invalid native call frame")
        return host(c.at)

    def position(p):
        _require(p.task == run.task and _address(p.pc, 4, 64)
                 and _address(p.sp, 16, 64), "invalid native continuation frame")
        return host(p.at)

    def resumed(c, p, later_than):
        if p is None:
            return None
        n = position(p)
        _require(n > later_than and p.pc == c.link and p.sp == c.caller_sp,
                 "native continuation did not resume saved link/stack in order")
        return n

    def ret(e):
        if e is None:
            return None
        start, end = call(e.call), position(e.ret)
        _require(start < end and _rc(e.result) and _address(e.target, 4, 64)
                 and e.target == e.call.link and e.ret.sp == e.call.caller_sp,
                 "invalid native RET witness")
        return resumed(e.call, e.resume, end)

    def tag(t, expected=None, native=False):
        _require(_uint(t.serial) and (expected is None or t.serial == expected),
                 "wrong transaction identity")
        return (host if native else point)(t.at)

    # Absence of a scope field cannot be turned into a negative attestation.
    if run.audit is None:
        missing.add("audit")
    else:
        a = run.audit
        first, through = point(a.first), point(a.through)
        _require(first <= through, "reversed scope audit")
        if (first, through) != (lo, hi):
            missing.add("audit.coverage")
        for name in ("observer_writes", "intervening_resets"):
            value = getattr(a, name)
            if value is None:
                missing.add("audit." + name)
            else:
                _require(_uint(value) and value == 0, "disallowed audit: " + name)
        for name in ("forced_ready", "synthetic_success", "fixture_producer",
                     "physical", "endpoint_entered", "ordinary_pci"):
            value = getattr(a, name)
            if value is None:
                missing.add("audit." + name)
            else:
                expected = name == "ordinary_pci"
                _require(value is expected, "disallowed audit: " + name)
    if run.image is None:
        missing.add("firmware-pin")
    else:
        _require(_digest(run.image), "invalid firmware pin")
    if not run.module_pins:
        missing.add("module-pins")
    else:
        pins = dict(run.module_pins)
        _require(len(pins) == len(run.module_pins)
                 and all(_text(k) and _digest(v) for k, v in pins.items()),
                 "invalid Linux module pins")
    qualified = not missing  # qualification of scope only, not of any outcome

    seen = set()

    def emit(t):
        n = tag(t, native=True)
        _require(t.serial not in seen, "reused transaction identity")
        seen.add(t.serial)
        return n

    set_end = lo - 1
    six = False
    if run.sets is None:
        missing.add("same-run SET completions")
    else:
        _require(all(_uint(s.api) for s in run.sets)
                 and tuple(s.api for s in run.sets) == SET_APIS[:len(run.sets)],
                 "SET completions not the ordinary ordered prefix")
        for s in run.sets:
            e = s.command
            end = ret(e)
            _require(end is not None and _ordered(set_end, e.call.at.seq, emit(s.request),
                     tag(s.callback, s.request.serial), e.ret.at.seq, end),
                     "invalid SET completion or missing executed command resume")
            set_end = end
        six = len(run.sets) == len(SET_APIS) and all(s.command.result == 0 for s in run.sets)

    waits = {}  # start -> (first native resume, positive blocked-through witness)
    held_at_cut = False
    if run.waits is None:
        missing.add("native sleep/resume trace")
    else:
        previous = lo - 1
        for w in run.waits:
            start = call(w.call)
            end = resumed(w.call, w.resume, start)
            held = None if w.held_through is None else point(w.held_through)
            _require(previous < start and (held is None or (start <= held and (end is None or held < end))),
                     "overlapping or reversed Linux sleep evidence")
            waits[start] = (end, held)
            previous = end if end is not None else held if held is not None else start
            if end is None:
                held_at_cut |= held == hi
                if held != hi:
                    missing.add("native resume or still-blocked witness at cut")

    sites = None
    if run.sites is None or run.image is None:
        missing.add("image-bound closed parking sites")
    if run.sites is not None:
        _require(_digest(run.sites.image) and (run.image is None or run.sites.image == run.image)
                 and len(run.sites.inside) == len(HARTS)
                 and all(_address(pc, 2, 32) for group in run.sites.inside for pc in group),
                 "invalid closed parking map for this image")
        if run.image is not None:
            sites = tuple(map(frozenset, run.sites.inside))

    def sample(s):
        _require(_uint(s.hart, len(HARTS)) and _address(s.pc, 2, 32) and _uint(s.instructions)
                 and (s.admission_closed is None or type(s.admission_closed) is bool),
                 "invalid RV32 sample")
        return point(s.at)

    deltas, entered, last = {}, {}, {}
    unbound = None if run.slices is None else 0
    if run.slices is None:
        missing.add("RV32 counter/PC brackets")
    else:
        spans = sorted(run.slices, key=lambda span: point(span.before.at))
        for span in spans:
            w, b, a = point(span.wait), span.before, span.after
            bn, an = sample(b), sample(a)
            h = b.hart
            _require(_ordered(w, bn, an) and h == a.hart and a.instructions >= b.instructions,
                     "invalid same-hart instruction bracket")
            if h in last:
                p = last[h]
                _require(p.at.seq <= bn and p.instructions <= b.instructions
                         and (p.at.seq != bn or p == b), "overlapping or decreasing hart samples")
            last[h] = a
            if run.waits is not None:
                _require(w in waits, "RV32 slice references an unknown Linux sleep")
                end, held = waits[w]
                _require(end is None or an < end, "RV32 slice outside its observed Linux sleep")
                if end is None and (held is None or held < an):
                    unbound += 1
                    missing.add("observed wait coverage for RV32 slices")
                    continue
            else:
                unbound += 1
                continue
            delta = a.instructions - b.instructions
            deltas[h] = deltas.get(h, 0) + delta
            if delta and (sites is None or not sites[h]):
                missing.add(f"closed parking sites for hart {h}")
            if delta and sites and b.pc not in sites[h] and a.pc in sites[h]:
                if a.admission_closed is None:
                    missing.add(f"closed admission sample for hart {h}")
                elif a.admission_closed:
                    entered.setdefault(h, an)

    covered_slices = run.slices is not None and run.waits is not None and (
        not run.slices or unbound < len(run.slices))
    rows = None if run.queries is None else []
    if run.queries is None:
        missing.add("ordinary control query trace")
    else:
        prev = lo - 1
        for i, q in enumerate(run.queries, 1):
            start = emit(q.request)
            serial = q.request.serial
            _require(_text(q.operation) and start > prev, "invalid control query order")
            prev = start
            if run.sets is None:
                missing.add("SET prefix for control queries")
            else:
                _require(six and set_end < start, "control query before six completed SETs")
            reply, mask = None, None
            if q.firmware is not None:
                reply, mask = tag(q.firmware.event, serial), q.firmware.mask
                _require(reply > start, "firmware reply before request")
                if mask is None:
                    missing.add(f"decoded firmware mask for query {i}")
            kind = "no-reply-observed" if q.firmware is None else classify_mask(mask)
            delivery = None if q.delivery is None else tag(q.delivery, serial)
            if delivery is not None:
                _require(delivery > start and (reply is None or delivery > reply),
                         "delivery before request/firmware reply")
            post = None if q.reads is None or reply is None or delivery is None else []
            unlinked_status = None if q.reads is None else []
            mask_read = None if post is None or mask is None else []
            if q.reads is None:
                missing.add(f"native read trace for query {i}")
            else:
                prior_read = start
                for rd in q.reads:
                    n = tag(rd.event, serial, native=True)
                    _require(n > prior_read and rd.task == run.task and _address(rd.pc, 4, 64)
                             and rd.kind in ("status", "mask") and _uint(rd.value, 1 << 32),
                             "invalid native status/read witness")
                    prior_read = n
                    if post is None or n <= delivery:
                        if rd.kind == "status":
                            unlinked_status.append(rd.value)
                    elif rd.kind == "status":
                        post.append(rd.value)
                    elif mask_read is not None:
                        _require(rd.value == mask, "native mask read disagrees with linked reply")
                        mask_read.append(rd.value)
            # This is an accumulated set of earlier entry witnesses, NOT a
            # simultaneous parked snapshot and NOT evidence of retirement.
            earlier = None if reply is None or not covered_slices or sites is None else (
                sorted(h for h, n in entered.items() if n < reply))
            indicated = None if mask is None else [h for h in HARTS if (mask >> h) & 1]
            comparable = earlier is not None and indicated is not None
            rows.append({"operation": q.operation, "firmware_mask": mask, "reply_class": kind,
                         "delivery_observed": delivery is not None,
                         "native_status_after_delivery": post,
                         "native_status_without_linked_delivery": unlinked_status,
                         "native_mask_reads": mask_read, "closed_entries_before_reply": earlier,
                         "indicated_without_entry_witness": [h for h in indicated if h not in earlier]
                         if comparable else None,
                         "entries_not_indicated_in_reply": [h for h in earlier if h not in indicated]
                         if comparable else None})

    inner = ret(run.inner_return)
    outer = ret(run.provider_return)
    if run.inner_return is not None and run.sets:
        e = run.inner_return
        _require(e.call.at.seq < run.sets[0].command.call.at.seq and set_end < e.ret.at.seq,
                 "SET command observations outside native init-memory invocation")
    if run.provider_return is not None:
        e = run.provider_return
        _require(all(e.call.at.seq <= n and (n <= e.ret.at.seq or n == outer)
                     for n in host_activity), "observed provider activity outside its native frame")
    activity = sorted(host_activity)
    for start, (end, held) in waits.items():
        first_inside = bisect_right(activity, start)
        if first_inside < len(activity):
            n = activity[first_inside]
            _require((end is None or n >= end) and (held is None or n > held),
                     "native task advanced inside its observed blocked interval")

    provider_result = None
    if outer is not None:
        _require(outer == hi, "capture did not stop at the public provider continuation")
        stop, provider_result = "provider-return-to-mt76", run.provider_return.result
    elif run.provider_return is not None and run.provider_return.ret.at.seq == hi:
        stop = "provider-ret-without-caller-resume"
    elif inner is not None and inner == hi:
        stop = "init-memory-return-to-provider"
    elif held_at_cut:
        stop = "linux-wait-at-cut"
    else:
        stop = "unclassified-prefix-cut"

    return {"cohort": run.cohort, "scope_qualified": qualified, "missing": sorted(missing),
            "stop": stop if qualified else "unqualified",
            "device_completion": "not-established", "device_retirement": "not-established",
            "observations": None if not qualified else {
                "six_set_prefix": None if run.sets is None else six,
                "sleep_calls": None if run.waits is None else len(waits),
                "native_resumes": None if run.waits is None else sum(end is not None for end, _ in waits.values()),
                "scheduled_instruction_deltas": deltas if covered_slices else None,
                "slices_without_observed_wait_coverage": unbound,
                "entered_closed_harts": sorted(entered) if covered_slices and sites is not None else None,
                "queries": rows if six or rows == [] else None,
                "provider_result": provider_result,
            }}


def compare(left: RunEvidence, right: RunEvidence) -> dict:
    """Report differences, aligning only the common ordered control prefix.

    This is observational, not a causal claim about firmware or scheduling.
    Never use one cohort to fill missing evidence in the other.
    """
    l, r = verify(left), verify(right)
    g1, g2 = left.begin.run, right.begin.run
    independent = (g1.capture, g1.reset) != (g2.capture, g2.reset)
    same_policy = None if not (_text(left.policy) and _text(right.policy)) else left.policy == right.policy
    matched = bool(l["scope_qualified"] and r["scope_qualified"] and independent
                   and _text(left.workload) and left.workload == right.workload
                   and dict(left.module_pins) == dict(right.module_pins) and same_policy is not None)
    pairs, unmatched = None, None
    if matched:
        a, b = l["observations"]["queries"], r["observations"]["queries"]
        if a is not None and b is not None:
            pairs = []
            for x, y in zip(a, b):
                if x["operation"] != y["operation"]:
                    break
                pairs.append({"left": x, "right": y})
            unmatched = [len(a) - len(pairs), len(b) - len(pairs)]
    uncontrolled_stops = {"unqualified", "unclassified-prefix-cut"}
    known_stops = l["stop"] not in uncontrolled_stops and r["stop"] not in uncontrolled_stops
    return {"left": l, "right": r, "independent_reset_observations": independent,
            "matched_experiment_context": matched,
            "same_firmware_pin": None if left.image is None or right.image is None else left.image == right.image,
            "scheduling_policies": [left.policy, right.policy], "same_scheduling_policy": same_policy,
            "same_stop_class": l["stop"] == r["stop"] if known_stops else None,
            "aligned_query_prefix": pairs, "unmatched_query_counts": unmatched}


# Historical context only. The schemas and fields below are observed in s2-s4.
_BOOT = "w30-nominal-cold/v1"
_PCI = "w30-pci/v1"
_HOST = "w29-host-completion/v1"
_HOST_EVENTS = ["bus-return", "regmap-status", "command-ret", "caller-resume"]


def _old_frame(entry, ret, link, resume, sp, rc):
    _require(all(_address(pc, 4, 64) for pc in (entry, ret, link, resume))
             and entry <= ret and resume == link and _address(sp, 16, 64) and _rc(rc) and rc == 0,
             "invalid historical native command return")


def _old_status(row, column):
    values = row[column]
    _require(isinstance(values, list) and values and all(_uint(x, 1 << 32) for x in values),
             "historical native status read missing or invalid")
    return list(values)


def _historical(d):
    schema = d["schema"]
    _require(schema in (_BOOT, _PCI, _HOST), "unsupported public receipt schema")
    _require(d["physical"] is False, "historical receipt is not offline")
    cohorts = d["cohorts"]
    _require(set(cohorts) == {"parent", "child"}, "missing historical cohort")
    summaries = {}
    if schema == _BOOT:
        _require(d["fixture_producer"] is True and d["forced_ready"] is False,
                 "not the separate nominal-reset fixture")
        for k, c in cohorts.items():
            counts, admission = [], []
            _require(c["samples"], "missing nominal flag samples")
            for s in c["samples"]:
                flags = s["parked"]
                _require(len(flags) == len(HARTS) and all(_uint(f, 2) for f in flags)
                         and _uint(s["admission"]), "invalid nominal flag sample")
                counts.append(sum(flags))
                admission.append(s["admission"])
            summaries[k] = {"indicated_parked_counts": counts, "admission_samples": admission}
        stop = "separate-nominal-reset-only"
    elif schema == _PCI:
        for k, c in cohorts.items():
            _require(c["physical"] is False and c["endpoint_entered"] is False
                     and c["primary_returned"] is False and c["companion_returned"] is True
                     and c["zero_radio_before_pci"] is True, "out-of-scope historical PCI stop")
            calls = [e for e in c["calls"] if e["to"] == "airoha_npu_wlan_init_memory"]
            _require(len(calls) == 1, "missing historical init-memory call")
            call = calls[0]
            ret = c["inner_return"]
            _require(c["events"][-1] == ["inner-resume", "airoha_npu_wlan_init_session"]
                     and call["caller"] == "airoha_npu_wlan_init_session"
                     and call["kind"] == "BL" and call["target_matches"] is True
                     and call["link"] == call["call_pc"] + 4 == ret["link"]
                     and _rc(ret["result"]) and ret["result"] == 0
                     and _address(ret["pc"], 4, 64), "no observed historical init-memory return")
            frames, commands = c["frames"], c["commands"]
            _require(tuple(f["api"] for f in frames) == SET_APIS
                     and len(commands) == len(frames), "missing historical SETs")
            for f, command in zip(frames, commands):
                _require(command["replied"] is True and _digest(f["reply"])
                         and f["reply"] == command["reply"], "unlinked historical SET reply")
                _old_frame(*(command[p] for p in ("entry", "ret", "link", "resume", "sp", "result")))
                _old_status(command, "status")
            summaries[k] = {"normal_sets": len(commands), "endpoint_entered": False}
        stop = "historical-init-memory-return-not-public-provider-return"
    else:
        _require(d["new_messages"] is False and d["includes_modeled_kernel_memcpy"] is False,
                 "not the historical host observation scope")
        for k, rows in cohorts.items():
            _require(tuple(r["api"] for r in rows) == SET_APIS, "missing historical host SET rows")
            status, source_read_counts = [], []
            for r in rows:
                _require(r["phase"] == "replied" and r["events"] == _HOST_EVENTS
                         and _digest(r["bus_reply"]), "missing historical bus/read/return sequence")
                pc, target, sp, rc = r["real_return"]
                _require(target == r["link"] and sp == r["sp"], "historical return frame mismatch")
                _old_frame(r["entry"], pc, r["link"], r["resume"], sp, rc)
                status.append(_old_status(r, "post_reply_flag_reads"))
                reads = r["post_reply_source_reads"]
                _require(isinstance(reads, list), "missing historical source read interval")
                source_read_counts.append(len(reads))
            summaries[k] = {"native_status_reads": status, "post_reply_source_read_counts": source_read_counts}
        stop = "historical-command-caller-resumes-only"
    return {"schema": schema, "boundary": stop, "cohorts": summaries}


def historical_context(*receipts) -> dict:
    """Summarize supplied s2-s4 documents without promoting them to live evidence."""
    by_schema, summaries = {}, {}
    try:
        for d in receipts:
            summary = _historical(d)
            schema = summary["schema"]
            _require(schema not in by_schema, "duplicate historical receipt kind")
            by_schema[schema], summaries[schema] = d, summary
        linked = None
        if _PCI in by_schema and _HOST in by_schema:
            p, h = by_schema[_PCI], by_schema[_HOST]
            linked = (all(_digest(h[k]) for k in ("provider", "delivery"))
                      and p["previous"] == h["provider"] and p["guest_previous"] == h["delivery"])
            _require(linked, "historical predecessor references disagree")
            for k in ("parent", "child"):
                for f, c, row in zip(p["cohorts"][k]["frames"], p["cohorts"][k]["commands"], h["cohorts"][k]):
                    _require((f["api"], c["reply"], c["entry"], c["link"], c["ret"], c["status"]) ==
                             (row["api"], row["bus_reply"], row["entry"], row["link"],
                              row["real_return"][0], row["post_reply_flag_reads"]),
                             "historical PCI/host command observations disagree")
    except EvidenceError:
        raise
    except (KeyError, TypeError, ValueError, IndexError, AttributeError) as exc:
        raise EvidenceError("missing or malformed historical receipt field") from exc
    # Matching digests/shape describe lineage, not same-generation scheduling.
    return {"historical": summaries, "historical_lineage_matches": linked,
            "scheduled_run_evidence": "missing", "device_completion": "not-established",
            "device_retirement": "not-established"}


def _unique_keys(pairs):
    d = {}
    for k, v in pairs:
        _require(k not in d, "duplicate JSON key")
        d[k] = v
    return d


def _invalid_constant(_):
    raise EvidenceError("non-JSON numeric constant")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Review historical receipt context, not a scheduled run.")
    parser.add_argument("receipt", nargs="*", help="known historical JSON document(s): BOOT, PCI, HOST_COMPLETION")
    args = parser.parse_args(argv)
    try:
        documents = []
        for path in args.receipt:
            with open(path, "rb") as f:
                documents.append(json.load(f, object_pairs_hook=_unique_keys, parse_constant=_invalid_constant))
        result = historical_context(*documents)
    except (OSError, ValueError, RecursionError) as exc:
        print(json.dumps({"error": str(exc), "scheduled_run_evidence": "missing"}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
