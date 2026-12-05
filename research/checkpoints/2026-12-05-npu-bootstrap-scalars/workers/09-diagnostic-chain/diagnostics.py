"""Local metadata checks for W30's already-approved band0 and zero-force callbacks.

The types below are an in-process adapter interface, not a receipt or a file
schema. Supply both callback projections from one nominal capture, separately
for each image being checked. The adapter must attribute events to the actual
invocations, include every native diagnostic and fixed-byte access in them,
and provide observed control-flow edges and ordered cuts, not events filled
in from the disassembly. Order is strict within each projection; s4 does not
establish an order between the two callbacks.

String identity here is exact native argument-pointer identity in the approved
image, not verification of mutable string contents or emitted console text.
This module neither collects nor authenticates a capture, reads firmware,
executes callbacks, nor checks the other callbacks or the outer host return.
"""

from dataclasses import dataclass
from typing import Optional, Sequence


class DiagnosticMismatch(ValueError):
    """The supplied observations do not establish the scoped native chain."""


@dataclass(frozen=True)
class Observation:
    order: int  # nonnegative observed trace ordinal; gaps are allowed


@dataclass(frozen=True)
class ImplementationEntry(Observation):
    pc: int
    ra: int
    a0: Optional[int] = None  # needed only at the nominal force entry


@dataclass(frozen=True)
class NativeLogEntry(Observation):
    """Observed incoming edge to the logger and registers at its destination."""

    source_pc: int
    target_pc: int
    ra: int
    a0: int
    a1: int
    a2: Optional[int] = None  # used only by band0's format


@dataclass(frozen=True)
class NativeLogReturn(Observation):
    resume_pc: int  # observed return from this logger invocation, not its entry RA


@dataclass(frozen=True)
class FlagAccess(Observation):
    """Actual access correlated to the native scalar site (s1:5-8).

    In a routed image site_pc identifies the replaced operation; it is NOT
    the execution PC of the helper's memory instruction. Attribute the access
    using observed route evidence, not by enumerating the expected accesses.
    """

    site_pc: int
    operation: str  # "store" or "load"
    address: int    # CPU-local byte; not a physical resource address
    width_bytes: int
    value: int


@dataclass(frozen=True)
class ImplementationReturn(Observation):
    source_pc: int
    resume_pc: int


@dataclass(frozen=True)
class CallbackComplete(Observation):
    resume_pc: int  # attributable dispatcher/binding-link cut, not any visit to this PC


def _pcrel(pc: int, upper: int, lower: int) -> int:
    return (pc + (upper << 12) + lower) & 0xFFFFFFFF


# Static expectations from the native instructions (s2:14-20, s3:30-60).
_LOGGER = 0x840048F4
_BAND_JUMP = 0x8400DCD6                         # j, no link
_BAND_LINE = (0x2 << 12) + 0x32B
_BAND_NAME = _pcrel(0x8400DCC6, 0xE, 0x492)
_BAND_FORMAT = _pcrel(0x8400DCCE, 0xF, -0x246)
_FORCE_JAL = 0x8400DB06                         # jal ra, a 4-byte instruction
_FORCE_LOG_LINK = _FORCE_JAL + 4                # also the second logical load site
_FORCE_FORMAT = _pcrel(0x8400DAFE, 0xF, -0x142)
_FORCE_FALSE = _pcrel(0x8400DAEC, 0xF, -0x138)  # zero branches over the true selection
_FLAG_BYTE = _pcrel(0x8400DAD0, 0xBA8F5, -0x58)
_FORCE_RET = 0x8400DB1E                         # not the out-of-scope error tail

# s4:21-54,125-158: the same caller links in both delivery cohorts. These
# are reference anchors for the unchanged wrappers, not live W30 observations.
_BAND_CALLER = 0x8400FF94
_FORCE_CALLER = 0x8400FF18
_BINDING_LINK = 0x84044AB0


def _expect(actual: object, expected: object, label: str) -> None:
    # In particular False must not pass as an observed zero register/byte.
    if type(actual) is not type(expected) or actual != expected:
        raise DiagnosticMismatch(label)


def _chronology(events: Sequence[Observation], role: str, *shape: type) -> None:
    if not isinstance(events, (list, tuple)) or tuple(map(type, events)) != shape:
        raise DiagnosticMismatch(f"{role}: missing, extra, or misplaced observation")
    last = -1
    for event in events:
        if type(event.order) is not int or event.order <= last:
            raise DiagnosticMismatch(f"{role}: expected strictly increasing observed order")
        last = event.order


def _log(log: NativeLogEntry, role: str, source: int, ra: int, fmt: int, arg: int) -> None:
    _expect(log.source_pc, source, f"{role}: native diagnostic transfer site")
    _expect(log.target_pc, _LOGGER, f"{role}: native logger entry")
    _expect(log.ra, ra, f"{role}: RA at native logger entry")
    _expect(log.a0, fmt, f"{role}: native format pointer")
    _expect(log.a1, arg, f"{role}: native string argument pointer")


def _access(access: FlagAccess, site: int, op: str, role: str) -> None:
    _expect(access.site_pc, site, f"force: {role} scalar site")
    _expect(access.operation, op, f"force: {role} scalar operation")
    _expect(access.address, _FLAG_BYTE, f"force: {role} fixed-byte identity")
    _expect(access.width_bytes, 1, f"force: {role} byte width")
    _expect(access.value, 0, f"force: {role} nominal zero byte")


def _band0(events: Sequence[Observation]) -> dict:
    _chronology(events, "band0", ImplementationEntry, NativeLogEntry,
                NativeLogReturn, CallbackComplete)
    entry, log, returned, complete = events
    _expect(entry.pc, 0x8400DCC0, "band0: implementation entry")
    _expect(entry.ra, _BAND_CALLER, "band0: original implementation caller RA")
    _log(log, "band0", _BAND_JUMP, entry.ra, _BAND_FORMAT, _BAND_NAME)
    _expect(log.a2, _BAND_LINE, "band0: diagnostic line argument")
    # No return into band0 itself: the logger returns directly to the wrapper.
    _expect(returned.resume_pc, entry.ra, "band0: logger return to original caller")
    _expect(complete.resume_pc, _BINDING_LINK, "band0: callback completion link")
    return {"transfer": "tail", "logger_return": "original_caller_ra",
            "line": log.a2, "callback_completed": True}


def _force(events: Sequence[Observation]) -> dict:
    _chronology(events, "force", ImplementationEntry, FlagAccess, FlagAccess,
                NativeLogEntry, NativeLogReturn, FlagAccess, FlagAccess,
                ImplementationReturn, CallbackComplete)
    entry, store, first, log, returned, second, third, ret, complete = events
    _expect(entry.pc, 0x8400DACE, "force: implementation entry")
    _expect(entry.ra, _FORCE_CALLER, "force: original implementation caller RA")
    _expect(entry.a0, 0, "force: nominal callback argument")
    _access(store, 0x8400DAD4, "store", "store")
    _access(first, 0x8400DAE0, "load", "first read")
    _log(log, "force", _FORCE_JAL, _FORCE_LOG_LINK, _FORCE_FORMAT, _FORCE_FALSE)
    # Returning to the second load's site is not evidence of that load itself.
    _expect(returned.resume_pc, _FORCE_LOG_LINK, "force: logger return to native continuation")
    _access(second, 0x8400DB0A, "load", "second read")
    _access(third, 0x8400DB0E, "load", "third read")
    _expect(ret.source_pc, _FORCE_RET, "force: normal implementation ret site")
    _expect(ret.resume_pc, entry.ra, "force: implementation return to original caller")
    _expect(complete.resume_pc, _BINDING_LINK, "force: callback completion link")
    return {"transfer": "returning_call", "logger_return": "native_log_link",
            "implementation_return": "original_caller_ra", "boolean_string": "false",
            "callback_completed": True}


def check(band0: Sequence[Observation], force: Sequence[Observation]) -> dict:
    """Validate list/tuple projections; return only a semantic, JSON-safe summary.

    Missing measurements fail rather than falling back to static evidence.
    Neither the report nor mismatch messages echo measured addresses.
    """
    return {"band0": _band0(band0), "force": _force(force)}
