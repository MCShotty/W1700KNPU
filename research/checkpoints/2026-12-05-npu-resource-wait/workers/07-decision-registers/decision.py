"""Offline W31 checks; the Python types are not a receipt file format.

Pass observed cutpoints and ordinals from the same ordinary run per cohort.
The layout parameters come from independently checked code, not that run's
reported PCs. The verifier does not emit registers, resident words, or paths.
"""
from dataclasses import dataclass
from typing import Optional

FIRST = 0x84004F0A
WAIT = 0x84004F0E
DELAY_CALL = 0x84004F12
RETRY = 0x84004F16
SPAN = 0x84004F1A
ROUTE = 0x8405D000
RA, A0, A5 = 1, 10, 15


class VerificationError(ValueError):
    """Contradictory or invalid evidence, with a value-free message."""


class MissingEvidence(VerificationError):
    """An observation needed for a check was not supplied."""


@dataclass(frozen=True, repr=False)
class Position:
    pc: int
    ordinal: int


@dataclass(frozen=True, repr=False)
class Cutpoint:
    pc: int
    gpr: tuple
    ordinal: Optional[int] = None


@dataclass(frozen=True, repr=False)
class RouteObservation:
    entry: Position
    c_return: Cutpoint
    resumed: Position


@dataclass(frozen=True, repr=False)
class DecisionObservation:
    entry: Cutpoint
    read_ordinal: int
    word: int
    rejoin: Cutpoint
    route: Optional[RouteObservation] = None


@dataclass(frozen=True, repr=False)
class DelayObservation:
    call: Cutpoint
    callee: Cutpoint
    resumed: Position


@dataclass(frozen=True, repr=False)
class WaitObservation:
    first: DecisionObservation
    delay: DelayObservation
    retry: DecisionObservation


@dataclass(frozen=True)
class CheckedLayout:
    delay_entry_pc: int
    c_return_pc: int
    c_resume_pc: int


def _need(value, code):
    if value is None:
        raise MissingEvidence(code)
    return value


def _require(condition, code):
    if not condition:
        raise VerificationError(code)


def _typed(value, cls, code):
    _need(value, code)
    _require(isinstance(value, cls), code)
    return value


def _u32(value, code):
    _need(value, code)
    _require(type(value) is int and 0 <= value < 1 << 32, code)
    return value


def _pc(value, code):
    value = _u32(value, code)
    _require(value % 2 == 0, code)
    return value


def _cut(point):
    _typed(point, Cutpoint, "cutpoint")
    pc = _pc(point.pc, "cutpoint-pc")
    registers = _need(point.gpr, "registers-missing")
    _require(type(registers) in (tuple, list) and len(registers) == 32,
             "register-count")
    registers = tuple(_u32(reg, "register-value") for reg in registers)
    _require(registers[0] == 0, "x0-nonzero")
    return pc, registers


def verify_cutpoint_pair(parent, child):
    """Compare every register and PC at one homologous cutpoint."""
    parent_pc, p = _cut(parent)
    child_pc, c = _cut(child)
    _require(parent_pc == child_pc, "cohort-cutpoint-pc")
    _require(p == c, "cohort-cutpoint-registers")


def verify_decision(site, entry, rejoin, loaded_word):
    """Check the native decision contract for one parent or child traversal."""
    site = _pc(site, "decision-site")
    _require(site in (FIRST, RETRY), "decision-site")
    entry_pc, before = _cut(entry)
    rejoin_pc, after = _cut(rejoin)
    word = _u32(loaded_word, "resident-word")
    _require(entry_pc == site, "decision-entry-pc")

    # First: c.bnez target=SPAN, fallthrough=WAIT.
    # Retry: c.beqz target=WAIT, fallthrough=SPAN.
    taken = (word != 0) if site == FIRST else (word == 0)
    target, fallthrough = (SPAN, WAIT) if site == FIRST else (WAIT, SPAN)
    _require(rejoin_pc == (target if taken else fallthrough), "decision-rejoin-pc")
    _require(after[A5] == word, "loaded-a5")
    _require(before[:A5] == after[:A5] and before[A5+1:] == after[A5+1:],
             "decision-register-preservation")
    return "wait" if rejoin_pc == WAIT else "span"


def verify_joined_site(site, parent_entry, parent_rejoin, parent_word,
                       child_entry, child_rejoin, child_word):
    """Compare actual loaded words, continuations and full joined cutpoints."""
    p = verify_decision(site, parent_entry, parent_rejoin, parent_word)
    c = verify_decision(site, child_entry, child_rejoin, child_word)
    _require(p == c, "cohort-continuation")
    verify_cutpoint_pair(parent_entry, child_entry)
    verify_cutpoint_pair(parent_rejoin, child_rejoin)
    return p


def verify_delay(call_pc, argument, entry_link, resumed_pc):
    """Check the link observed at the callee, not a computed or stale link."""
    _require(_pc(call_pc, "delay-call-pc") == DELAY_CALL, "delay-call-pc")
    _require(_u32(argument, "delay-argument") == 100, "delay-argument")
    _require(_u32(entry_link, "delay-link") == RETRY, "delay-link")
    _require(_pc(resumed_pc, "delay-resume-pc") == RETRY, "delay-resume-pc")


def verify_c_return(observed_link, observed_pc, resumed_pc, *,
                    expected_return_pc, expected_resume_pc):
    """Check the C return instruction and the actual continuation separately."""
    ret = _pc(expected_return_pc, "expected-c-return-pc")
    resume = _pc(expected_resume_pc, "expected-c-resume-pc")
    _require(ret != resume, "c-return-layout")
    _require(_u32(observed_link, "c-return-link") == resume, "c-return-link")
    _require(_pc(observed_pc, "c-return-pc") == ret, "c-return-pc")
    _require(_pc(resumed_pc, "c-resume-pc") == resume, "c-resume-pc")


def verify_order(*ordinals):
    """Require independently captured events in strictly increasing local order."""
    _require(len(ordinals) >= 2, "event-order-length")
    for value in ordinals:
        _need(value, "event-order-missing")
        _require(type(value) is int and value >= 0, "event-order-value")
    _require(all(a < b for a, b in zip(ordinals, ordinals[1:])), "event-order")


def _check_timing(observation, layout, *, child):
    if not child:
        _require(observation.route is None, "parent-island-route")
        verify_order(observation.entry.ordinal, observation.read_ordinal,
                     observation.rejoin.ordinal)
        return
    route = _typed(observation.route, RouteObservation, "child-route")
    entry = _typed(route.entry, Position, "child-route-entry")
    resumed = _typed(route.resumed, Position, "child-c-resume")
    _require(_pc(entry.pc, "child-route-pc") == ROUTE, "child-route-pc")
    ret_pc, ret_regs = _cut(route.c_return)
    verify_c_return(ret_regs[RA], ret_pc, resumed.pc,
                    expected_return_pc=layout.c_return_pc,
                    expected_resume_pc=layout.c_resume_pc)
    _require(ret_regs[A0] == observation.word, "child-c-result")
    verify_order(observation.entry.ordinal, entry.ordinal, observation.read_ordinal,
                 route.c_return.ordinal, resumed.ordinal, observation.rejoin.ordinal)


def _check_delay(run, layout):
    delay = _typed(run.delay, DelayObservation, "native-delay")
    resumed = _typed(delay.resumed, Position, "delay-resume")
    call_pc, call_regs = _cut(delay.call)
    callee_pc, callee_regs = _cut(delay.callee)
    _require(callee_pc == _pc(layout.delay_entry_pc, "expected-delay-entry-pc"),
             "delay-entry-pc")
    verify_delay(call_pc, call_regs[A0], callee_regs[RA], resumed.pc)
    _require(callee_regs[A0] == 100, "delay-callee-argument")
    verify_order(run.first.rejoin.ordinal, delay.call.ordinal, delay.callee.ordinal,
                 resumed.ordinal)
    _need(run.retry.entry.ordinal, "retry-entry-order")
    _require(type(run.retry.entry.ordinal) is int and
             resumed.ordinal == run.retry.entry.ordinal and
             resumed.pc == run.retry.entry.pc, "delay-retry-join")


def verify_pair(parent, child, layout):
    """Verify the joined first -> native delay -> retry slice of both runs.

    Ordinals denote event positions, including before/after-instruction
    distinctions; they are local to each run. Delay resume and retry entry
    are two views of one event. The retry may select either continuation.
    This checks supplied observations, not their provenance or trace coverage.
    """
    _typed(layout, CheckedLayout, "checked-layout")
    _typed(parent, WaitObservation, "parent-observation")
    _typed(child, WaitObservation, "child-observation")
    outcomes = {}
    for name, site in (("first", FIRST), ("retry", RETRY)):
        p = _typed(getattr(parent, name), DecisionObservation, "parent-decision")
        c = _typed(getattr(child, name), DecisionObservation, "child-decision")
        outcomes[name] = verify_joined_site(site, p.entry, p.rejoin, p.word,
                                            c.entry, c.rejoin, c.word)
        _check_timing(p, layout, child=False)
        _check_timing(c, layout, child=True)
    _require(outcomes["first"] == "wait", "unreachable-joined-retry")
    for run in (parent, child):
        _check_delay(run, layout)
    for name in ("call", "callee"):
        verify_cutpoint_pair(getattr(parent.delay, name), getattr(child.delay, name))
    return {"status": "verified", "decisions": outcomes, "gprs_per_cutpoint": 32,
            "matched_cutpoints": 6, "native_delays_checked": 2, "child_c_returns_checked": 2}
