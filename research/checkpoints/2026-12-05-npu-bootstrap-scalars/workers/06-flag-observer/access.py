"""Ordered observations of the one normal offline force callback (W29/W30).

The types below are a normalization API, not receipt fields. A measured adapter
must supply one complete, invocation-scoped projection per generation, from the
force dispatch through its wrapper return. Use event positions from a common
ordered capture (gaps are fine). Do not merge unrelated summaries by assuming an
order, or fill in events from disassembly or expected values.

Include every executed access overlapping the flag byte, even if it is extra,
mis-sized, or from an unexpected PC, and the actual wrapper payload reads. A
FlagAccess denotes a memory operation correlated to a retired program instruction;
observer peeks, register snapshots and final memory are not such operations.
Include the original scalar branches and returns, the executed W30 route edges
and continuations, and logger calls, in-model diagnostic output and returns.
Diagnostic must come from the indicated dynamic logger call, not predicted from
its PC or arguments. Retain unexpected relevant events. Ordinary instructions
(e.g. stack spills and reloads) aren't part of this projection.

The caller supplies the verified W30 linked C symbol spans and route entries.
This checks observed access behavior for nominal zero, not C qualifiers, full
register/byte identity, capture completeness, or any device behavior. No I/O.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import TypeVar


class AccessError(ValueError):
    """The observation projection does not establish the nominal behavior."""


@dataclass(frozen=True)
class Observation:
    order: int


@dataclass(frozen=True)
class Transfer(Observation):
    pc: int
    next_pc: int  # actual taken transfer, including returns


@dataclass(frozen=True)
class PayloadRead(Observation):
    pc: int
    offset: int  # relative to the measured callback payload snapshot
    width: int
    digest: str  # SHA-256 of the bytes read


@dataclass(frozen=True)
class ScalarEntry(Observation):
    pc: int
    a0: int
    ra: int


@dataclass(frozen=True)
class FlagAccess(Observation):
    pc: int  # executing memory instruction, NOT the W30 replacement site
    kind: str  # 'store' or 'load', from the operation observed
    address: int
    width: int
    value: int  # byte stored / actually read, not a later sample


@dataclass(frozen=True)
class Branch(Observation):
    pc: int
    opcode: str
    lhs: int
    rhs: int  # use zero for the implicit x0 of c.beqz
    next_pc: int


@dataclass(frozen=True)
class Diagnostic(Observation):
    call_order: int  # identity of the actual Transfer invoking the logger
    text: str


@dataclass(frozen=True)
class Span:
    pc: int
    size: int  # linked symbol size in bytes


@dataclass(frozen=True)
class CLayout:
    flag_store: Span  # w30_flag_store
    flag_read: Span  # w30_flag_read
    store_route: int  # w30_store_route entry
    first_route: int
    second_route: int
    third_route: int


# s1/s2: scalar instruction sites and the original fixed CPU-local byte.
_FLAG = 0x3E902A78
_STORE, _FIRST, _SECOND, _THIRD = 0x8400DAD4, 0x8400DAE0, 0x8400DB0A, 0x8400DB0E
_INJECT_START, _INJECT_END = 0x8405C800, 0x8405D000
# s3: W29 child (not its native-reader ancestor) is the W30 parent here.
_DISPATCH, _DISPATCH_LINK = 0x84044AAE, 0x84044AB0
_WRAPPER, _IMPLEMENTATION_LINK, _WRAPPER_RET = 0x8400FF0C, 0x8400FF18, 0x8400FF1E
_PAYLOAD_PC = 0x8405C088
_ZERO_SHA = sha256(b"\x00").hexdigest()


def _valid_pc(pc: object) -> bool:
    return type(pc) is int and 0 < pc < (1 << 32) and pc % 2 == 0


def _injected(pc: object) -> bool:
    return _valid_pc(pc) and _INJECT_START <= pc < _INJECT_END


def _check_layout(layout: CLayout) -> None:
    if type(layout) is not CLayout:
        raise AccessError("w30: verified C layout required")
    store, read = layout.flag_store, layout.flag_read
    for span in (store, read):
        if (type(span) is not Span or not _injected(span.pc)
                or type(span.size) is not int or span.size < 4 or span.size % 2
                or span.pc + span.size > _INJECT_END):
            raise AccessError("w30: invalid linked C span")
    if max(store.pc, read.pc) < min(store.pc + store.size, read.pc + read.size):
        raise AccessError("w30: overlapping C symbols")
    routes = layout.store_route, layout.first_route, layout.second_route, layout.third_route
    if not all(_injected(pc) for pc in routes) or len(set(routes)) != 4:
        raise AccessError("w30: invalid or aliased route entries")
    if any(span.pc <= pc < span.pc + span.size for pc in routes for span in (store, read)):
        raise AccessError("w30: route entry lies in a C symbol")


_O = TypeVar("_O", bound=Observation)


class _Cursor:
    def __init__(self, label: str, observations: list[Observation] | tuple[Observation, ...]):
        if type(observations) not in (list, tuple):
            raise AccessError(f"{label}: ordered record sequence required")
        self.label = label
        self.rows = tuple(observations)
        self.index = 0
        self.last = -1

    def take(self, cls: type[_O], **expected: object) -> _O:
        where = f"{self.label} record {self.index} ({cls.__name__})"
        if self.index == len(self.rows):
            raise AccessError(f"{where}: missing event")
        row = self.rows[self.index]
        if type(row) is not cls:
            raise AccessError(f"{where}: wrong event kind")
        if type(row.order) is not int or row.order <= self.last:
            raise AccessError(f"{where}: duplicate or invalid capture order")
        for field, want in expected.items():
            got = getattr(row, field)
            if type(got) is not type(want) or got != want:
                raise AccessError(f"{where}: unexpected {field}")
        self.index += 1
        self.last = row.order
        return row

    def finish(self) -> None:
        if self.index != len(self.rows):
            raise AccessError(f"{self.label} record {self.index}: extra event after wrapper return")


def _check_run(observations: list[Observation] | tuple[Observation, ...], layout: CLayout | None) -> dict:
    rows = _Cursor("w29" if layout is None else "w30", observations)
    rows.take(Transfer, pc=_DISPATCH, next_pc=_WRAPPER)
    rows.take(PayloadRead, pc=_PAYLOAD_PC, offset=8, width=1, digest=_ZERO_SHA)
    rows.take(ScalarEntry, pc=0x8400DACE, a0=0, ra=_IMPLEMENTATION_LINK)

    c_read_pc = None

    def access(site: int, step: str) -> int:
        nonlocal c_read_pc
        store = step == "store"
        fields = dict(kind="store" if store else "load", address=_FLAG, width=1, value=0)
        if layout is None:
            return rows.take(FlagAccess, pc=site, **fields).order

        # Do not use read ordinal to assign a logical PC. Bind each memory
        # event to its actual incoming route and outgoing native continuation.
        rows.take(Transfer, pc=site, next_pc=getattr(layout, f"{step}_route"))
        mem = rows.take(FlagAccess, **fields)
        span = layout.flag_store if store else layout.flag_read
        if not _valid_pc(mem.pc) or not (span.pc <= mem.pc and mem.pc + 4 <= span.pc + span.size):
            raise AccessError(f"w30 {step}: access did not execute in its linked C helper")
        if not store:
            if c_read_pc is not None and mem.pc != c_read_pc:
                raise AccessError(f"w30 {step}: did not execute the same C byte-load instruction")
            c_read_pc = mem.pc
        resume = rows.take(Transfer, next_pc=site + 4)
        if not _injected(resume.pc):
            raise AccessError(f"w30 {step}: continuation did not come from injected code")
        return mem.order

    store_order = access(_STORE, "store")
    first_order = access(_FIRST, "first")
    rows.take(Branch, pc=0x8400DAF4, opcode="c.beqz", lhs=0, rhs=0, next_pc=0x8400DAFE)
    call = rows.take(Transfer, pc=0x8400DB06, next_pc=0x840048F4)
    log = rows.take(Diagnostic, call_order=call.order, text="isForceToCpu=false\n")
    log_ret = rows.take(Transfer, next_pc=_SECOND)
    if not _valid_pc(log_ret.pc) or log_ret.pc == _SECOND:
        raise AccessError(f"{rows.label}: invalid logger return PC")

    # The second load is required even though its destination is overwritten
    # immediately by the third load. W30 can use one C PC three distinct times.
    second_order = access(_SECOND, "second")
    third_order = access(_THIRD, "third")
    rows.take(Branch, pc=0x8400DB14, opcode="bltu", lhs=1, rhs=0, next_pc=0x8400DB18)
    rows.take(Transfer, pc=0x8400DB1E, next_pc=_IMPLEMENTATION_LINK)
    rows.take(Transfer, pc=_WRAPPER_RET, next_pc=_DISPATCH_LINK)
    rows.finish()
    return {"store_order": store_order,
            "read_orders": [first_order, second_order, third_order],
            "log_order": log.order}


def check(w29: list[Observation] | tuple[Observation, ...],
          w30: list[Observation] | tuple[Observation, ...], layout: CLayout) -> dict:
    """Validate both projections independently; return capture positions, not pointers."""
    _check_layout(layout)
    return {"scope": "offline/normal-force/observed-accesses",
            "w29": _check_run(w29, None), "w30": _check_run(w30, layout)}
