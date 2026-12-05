"""Offline verifier for the W24 ABI history projection documented in README.md."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from enum import Enum
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Literal, Sequence, cast

LIMIT = 1 << 32
U32 = LIMIT - 1
SAVED = ("sp", "gp", "tp", *(f"s{i}" for i in range(12)))


class VerificationError(ValueError):
    """The layout or trace does not satisfy the offline verification contract."""


class Role(str, Enum):
    OUTER = "outer"
    SOURCE = "source"
    POP = "pop"
    FORWARD = "forward"
    PUBLISHER = "publisher"


ENTRY = {
    Role.OUTER: 0x84009DA4,
    Role.SOURCE: 0x84058800,
    Role.POP: 0x84004C16,
    Role.FORWARD: 0x84057400,
    Role.PUBLISHER: 0x84057200,
}
POP_END = 0x84004CCC
HELPERS = (Role.POP, Role.FORWARD, Role.PUBLISHER)
ARITY = {Role.OUTER: 2, Role.SOURCE: 2, Role.POP: 0, Role.FORWARD: 5, Role.PUBLISHER: 2}


@dataclass(frozen=True, slots=True)
class Span:
    lo: int
    hi: int

    def contains(self, address: int, width: int) -> bool:
        return self.lo <= address and address + width <= self.hi

    def overlaps(self, address: int, width: int) -> bool:
        return address < self.hi and self.lo < address + width


@dataclass(frozen=True, slots=True)
class Layout:
    linked: bool
    text: dict[Role, Span]
    callers: dict[int, int]
    stack: Span


@dataclass(frozen=True, slots=True)
class Transfer:
    pc: int
    size: int
    word: int
    rs1_value: int | None


@dataclass(frozen=True, slots=True)
class Snapshot:
    pc: int
    ra: int
    saved: tuple[int, ...]

    @property
    def sp(self) -> int:
        return self.saved[0]


@dataclass(frozen=True, slots=True)
class ByteSample:
    addr: int
    value: int


@dataclass(frozen=True, slots=True)
class Boundary:
    call_id: int
    role: Role
    transfer: Transfer
    at: Snapshot
    band: ByteSample | None


@dataclass(frozen=True, slots=True)
class Call(Boundary):
    args: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class Return(Boundary):
    a0: int


@dataclass(frozen=True, slots=True)
class Access:
    call_id: int
    op: Literal["r", "w"]
    pc: int
    sp: int
    addr: int
    size: int
    value: int


@dataclass(slots=True)
class Frame:
    call: Call
    continuation: int
    owned_band: int | None = None  # stable slot of this frame, if a child uses it
    band_value: int | None = None  # live byte if this frame is forward
    wrote_band: bool = False


@dataclass(frozen=True, slots=True)
class Summary:
    events: int
    calls: dict[str, int]
    outer_a0: int
    band_ptr: int | None
    abi_sha256: str
    evidence_sha256: str


def _need(condition: bool, where: str, message: str) -> None:
    if not condition:
        raise VerificationError(f"{where}: {message}")


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        _need(key not in result, "JSON", f"duplicate member {key!r}")
        result[key] = value
    return result


def _invalid_number(token: str) -> object:
    raise VerificationError(f"non-integer JSON number {token!r}")


def _load(text: str, where: str) -> object:
    try:
        return json.loads(text, object_pairs_hook=_unique, parse_float=_invalid_number,
                          parse_constant=_invalid_number)
    except (ValueError, RecursionError) as exc:
        raise VerificationError(f"{where}: {exc}") from exc


def _obj(raw: object, where: str) -> dict[str, object]:
    _need(isinstance(raw, dict), where, "expected an object")
    return cast(dict[str, object], raw)  # JSON object keys are strings


def _array(raw: object, where: str) -> list[object]:
    _need(isinstance(raw, list), where, "expected an array")
    return cast(list[object], raw)


def _keys(obj: dict[str, object], fields: str, where: str) -> None:
    expected = set(fields.split())
    if obj.keys() != expected:
        missing = sorted(expected - obj.keys())
        extra = sorted(obj.keys() - expected)
        raise VerificationError(f"{where}: wrong fields (missing={missing}, extra={extra})")


def _uint(raw: object, where: str, maximum: int = U32) -> int:
    if not isinstance(raw, int) or isinstance(raw, bool) or not 0 <= raw <= maximum:
        raise VerificationError(f"{where}: expected an integer in [0, {maximum}]")
    return raw


def _pc(raw: object, where: str) -> int:
    pc = _uint(raw, where)
    _need(pc % 2 == 0, where, "PC must be halfword aligned")
    return pc


def _width(raw: object, where: str, legal: tuple[int, ...]) -> int:
    n = _uint(raw, where)
    _need(n in legal, where, f"size must be one of {legal}")
    return n


def _layout(raw: object) -> Layout:
    o = _obj(raw, "layout")
    _keys(o, "schema route outer_end source_end forward_end publisher_end caller_sites stack", "layout")
    _need(o["schema"] == "w24-abi-layout/v1", "layout", "unknown schema")
    _need(o["route"] in ("tail", "linked"), "layout", "route must be tail or linked")
    text = {Role.POP: Span(ENTRY[Role.POP], POP_END)}
    for role in (Role.OUTER, Role.SOURCE, Role.FORWARD, Role.PUBLISHER):
        key = f"{role.value}_end"
        hi = _uint(o[key], f"layout.{key}", LIMIT)
        lo = ENTRY[role]
        _need(lo < hi and hi % 2 == 0, f"layout.{key}", "bad exclusive text end")
        text[role] = Span(lo, hi)

    bounds = _array(o["stack"], "layout.stack")
    _need(len(bounds) == 2, "layout.stack", "expected [low, high]")
    low = _uint(bounds[0], "layout.stack.low")
    high = _uint(bounds[1], "layout.stack.high", LIMIT)
    _need(low < high and low % 16 == high % 16 == 0, "layout.stack", "bad stack bounds")
    stack = Span(low, high)
    spans = sorted((*text.values(), stack), key=lambda span: span.lo)
    _need(all(a.hi <= b.lo for a, b in zip(spans, spans[1:])), "layout", "overlapping spans")

    callers: dict[int, int] = {}
    for i, raw_site in enumerate(_array(o["caller_sites"], "layout.caller_sites")):
        where = f"layout.caller_sites[{i}]"
        site = _array(raw_site, where)
        _need(len(site) == 2, where, "expected [PC, instruction size]")
        pc, size = _pc(site[0], where), _width(site[1], where, (2, 4))
        _need(pc not in callers, where, "duplicate caller site")
        _need(pc + size + 2 <= LIMIT and not any(s.overlaps(pc, size + 2) for s in spans),
              where, "caller instruction or continuation overlaps a measured span or wraps")
        callers[pc] = size
    _need(bool(callers), "layout.caller_sites", "expected at least one caller site")
    return Layout(o["route"] == "linked", text, callers, stack)


def _transfer(raw: object, where: str) -> Transfer:
    o = _obj(raw, where)
    _keys(o, "pc size word rs1_value", where)
    size = _width(o["size"], f"{where}.size", (2, 4))
    base = o["rs1_value"]
    return Transfer(_pc(o["pc"], f"{where}.pc"), size,
                    _uint(o["word"], f"{where}.word", (1 << (8 * size)) - 1),
                    None if base is None else _uint(base, f"{where}.rs1_value"))


def _snapshot(raw: object, where: str) -> Snapshot:
    o = _obj(raw, where)
    _keys(o, "pc ra saved", where)
    regs = _obj(o["saved"], f"{where}.saved")
    _keys(regs, " ".join(SAVED), f"{where}.saved")
    return Snapshot(_pc(o["pc"], f"{where}.pc"), _uint(o["ra"], f"{where}.ra"),
                    tuple(_uint(regs[name], f"{where}.saved.{name}") for name in SAVED))


def _band(raw: object, role: Role, where: str) -> ByteSample | None:
    if role is not Role.FORWARD:
        _need(raw is None, where, "only forward carries a band sample")
        return None
    o = _obj(raw, where)
    _keys(o, "addr size value", where)
    _width(o["size"], f"{where}.size", (1,))
    return ByteSample(_uint(o["addr"], f"{where}.addr"), _uint(o["value"], f"{where}.value", 255))


def _event(raw: object, seq: int, where: str) -> Call | Return | Access:
    o = _obj(raw, where)
    kind = o.get("kind")
    if kind == "stack":
        fields = "op pc sp addr size value"
    elif kind in ("call", "return"):
        fields = "role transfer at band " + ("args" if kind == "call" else "a0")
    else:
        raise VerificationError(f"{where}: unknown event kind")
    _keys(o, f"seq kind id {fields}", where)
    _need(_uint(o["seq"], f"{where}.seq") == seq, where, "non-contiguous event sequence")
    call_id = _uint(o["id"], f"{where}.id")
    if kind == "stack":
        op = o["op"]
        _need(op in ("r", "w"), where, "stack op must be r or w")
        size = _width(o["size"], f"{where}.size", (1, 2, 4, 8))
        return Access(call_id, cast(Literal["r", "w"], op), _pc(o["pc"], f"{where}.pc"),
                      _uint(o["sp"], f"{where}.sp"), _uint(o["addr"], f"{where}.addr"), size,
                      _uint(o["value"], f"{where}.value", (1 << (8 * size)) - 1))

    try:
        role = Role(o["role"])
    except ValueError as exc:
        raise VerificationError(f"{where}: unknown routine role") from exc
    edge = _transfer(o["transfer"], f"{where}.transfer")
    at = _snapshot(o["at"], f"{where}.at")
    band = _band(o["band"], role, f"{where}.band")
    if kind == "return":
        return Return(call_id, role, edge, at, band, _uint(o["a0"], f"{where}.a0"))
    args = _array(o["args"], f"{where}.args")
    _need(len(args) == ARITY[role], where, f"wrong {role.value} argument count")
    return Call(call_id, role, edge, at, band,
                tuple(_uint(v, f"{where}.args[{i}]") for i, v in enumerate(args)))


def _signed(n: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (n ^ sign) - sign


def _call_target(edge: Transfer, where: str) -> int:
    """Recognize only four RV32 linking encodings and check their recorded edge."""
    w, base = edge.word, edge.rs1_value
    if edge.size == 4 and (w & 0xFFF) == 0x0EF:  # jal x1, J-imm
        imm = (((w >> 31) & 1) << 20) | (((w >> 12) & 0xFF) << 12)
        imm |= (((w >> 20) & 1) << 11) | (((w >> 21) & 0x3FF) << 1)
        delta = _signed(imm, 21)
    elif edge.size == 2 and (w & 0xE003) == 0x2001:  # RV32 c.jal
        positions = (5, 1, 2, 3, 7, 6, 10, 8, 9, 4, 11)  # imm bits for inst[2..12]
        imm = sum(((w >> bit) & 1) << pos for bit, pos in enumerate(positions, 2))
        delta = _signed(imm, 12)
    else:
        if edge.size == 4 and (w & 0x7FFF) == 0x00E7:  # jalr x1, I-imm(rs1)
            rs1, delta = (w >> 15) & 31, _signed(w >> 20, 12)
        elif edge.size == 2 and (w & 0xF07F) == 0x9002 and (w & 0x0F80):  # c.jalr
            rs1, delta = (w >> 7) & 31, 0
        else:
            raise VerificationError(f"{where}: call is not a link to x1")
        if base is None or (rs1 == 0 and base != 0):
            raise VerificationError(f"{where}: invalid pre-transfer rs1 value")
        return (base + delta) & (U32 - 1)  # RV32 jalr clears bit zero
    _need(base is None, where, "direct call must not carry an rs1 value")
    return (edge.pc + delta) & U32


def _sp(stack: Span, sp: int, where: str) -> None:
    _need(stack.lo <= sp <= stack.hi and sp % 16 == 0, where, "SP outside aligned stack bounds")


def _begin(e: Call, layout: Layout, parent: Frame | None, source_done: bool,
           where: str) -> tuple[Frame, list[object]]:
    role, edge = e.role, e.transfer
    _need(e.at.pc == ENTRY[role] == _call_target(edge, where), where, "wrong call target or entry PC")
    link = edge.pc + edge.size
    _need(link <= U32 and link == e.at.ra, where, "entry ra is not the real fallthrough")
    _sp(layout.stack, e.at.sp, where)
    key: list[object] = ["call", role.value, *e.args]
    frame = Frame(e, link)
    if parent is None:
        _need(role is Role.OUTER, where, "root call must be outer")
        _need(layout.callers.get(edge.pc) == edge.size, where, "outer caller site not allowed")
        _need(e.args[0] in (0, 1), where, "outer ring is outside the ordinary 0/1 profile")
        return frame, key

    parent_role = parent.call.role
    if layout.linked and parent_role is Role.OUTER:
        _need(role is Role.SOURCE and not source_done, where, "outer must link to source once")
        caller_text = layout.text[Role.OUTER]
    else:
        _need(parent_role in (Role.OUTER, Role.SOURCE) and role in HELPERS,
              where, "illegal measured call nesting")
        caller_text = layout.text[Role.SOURCE]
    _need(caller_text.contains(edge.pc, edge.size + 2), where,
          "call PC or continuation outside expected caller text")
    _need(e.at.sp <= parent.call.at.sp, where, "child entered above caller's frame ceiling")
    if role is Role.FORWARD:
        p = e.args[4]
        _need(e.at.sp <= p and p + 1 <= parent.call.at.sp, where,
              "band pointer not in immediate caller's live frame")
        sample = e.band
        if sample is None or sample.addr != p:
            raise VerificationError(f"{where}: band sample address does not equal a4")
        _need(parent.owned_band is None or parent.owned_band == p,
              where, "band pointer changed within one caller activation")
        parent.owned_band = p
        frame.band_value = sample.value
        key = ["call", role.value, *e.args[:4], "band_out", sample.value]
    return frame, key


def _access(e: Access, layout: Layout, frame: Frame, where: str) -> list[object] | None:
    call = frame.call
    _need(call.role in HELPERS, where, "only active helpers have stack records")
    _need(layout.text[call.role].contains(e.pc, 2), where, "stack access PC outside callee text")
    _sp(layout.stack, e.sp, where)
    _need(e.sp <= call.at.sp and e.addr >= e.sp and layout.stack.contains(e.addr, e.size),
          where, "access outside live stack or SP above callee entry SP")
    if e.addr + e.size <= call.at.sp:
        return None  # callee-local access; not part of the ABI projection
    _need(call.role is Role.FORWARD and e.addr == call.args[4] and e.size == 1,
          where, "cross-frame access is not the one-byte band output")
    if e.op == "w":
        frame.wrote_band = True
        frame.band_value = e.value
    else:
        _need(e.value == frame.band_value, where, "band read disagrees with live byte")
    return [e.op, "band_out", 1, e.value]


def _end(e: Return, layout: Layout, frame: Frame, where: str) -> list[object]:
    call, edge = frame.call, e.transfer
    _need(e.role is call.role, where, "return role does not match active call")
    _need((edge.size, edge.word) in ((4, 0x8067), (2, 0x8082)), where,
          "return is not jalr x0,0(x1) or c.jr x1")
    spans = (layout.text[e.role],)
    if e.role is Role.OUTER and not layout.linked:
        spans += (layout.text[Role.SOURCE],)
    _need(any(s.contains(edge.pc, edge.size) for s in spans), where, "return PC outside callee text")
    _need(edge.rs1_value == e.at.pc == e.at.ra == frame.continuation, where,
          "return did not reach the exact saved link with the real ra")
    if e.at.saved != call.at.saved:
        changed = [r for r, a, b in zip(SAVED, call.at.saved, e.at.saved) if a != b]
        raise VerificationError(f"{where}: callee-saved mismatch: {', '.join(changed)}")

    key: list[object] = ["return", e.role.value, e.a0]
    if e.role is Role.OUTER:
        _need(e.a0 in (0, 1), where, "outer result outside the ordinary 0/1 ABI")
    if e.role is Role.FORWARD:
        _need(frame.wrote_band, where, "forward returned without a recorded band write")
        if e.band is None or e.band.addr != call.args[4] or e.band.value != frame.band_value:
            raise VerificationError(f"{where}: forward return sample disagrees with the live band output")
        key.append(e.band.value)
    return key


def _digest(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                         allow_nan=False).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def verify(layout_json: str, trace_json: str, *, expect_abi_sha256: str | None = None) -> Summary:
    """Validate one complete invocation. Raise VerificationError on rejection."""
    layout_doc = _load(layout_json, "layout")
    layout = _layout(layout_doc)
    trace = _obj(_load(trace_json, "trace"), "trace")
    _keys(trace, "schema events", "trace")
    _need(trace["schema"] == "w24-abi-history/v1", "trace", "unknown schema")
    events = _array(trace["events"], "trace.events")
    if expect_abi_sha256 is not None:
        _need(re.fullmatch(r"[0-9a-f]{64}", expect_abi_sha256) is not None, "expected digest",
              "expected 64 lowercase hex digits")

    frames: list[Frame] = []
    seen: set[int] = set()
    closed = {r: 0 for r in Role}
    projection: list[list[object]] = []
    result: int | None = None
    band_ptr: int | None = None
    for seq, raw in enumerate(events):
        where = f"event {seq}"
        _need(result is None, where, "trailing event after outer return")
        e = _event(raw, seq, where)
        if isinstance(e, Call):
            _need(e.call_id not in seen, where, "duplicate call id")
            frame, key = _begin(e, layout, frames[-1] if frames else None,
                                closed[Role.SOURCE] != 0, where)
            frames.append(frame)
            seen.add(e.call_id)
            projection.append(key)
            if e.role is Role.FORWARD:
                band_ptr = e.args[4]
        elif not frames or e.call_id != frames[-1].call.call_id:
            raise VerificationError(f"{where}: {type(e).__name__.lower()} has no matching active call")
        elif isinstance(e, Return):
            projection.append(_end(e, layout, frames[-1], where))
            frames.pop()
            closed[e.role] += 1
            if e.role is Role.OUTER:
                _need(not layout.linked or closed[Role.SOURCE] == 1, where, "missing linked source call")
                result = e.a0
        else:
            key_or_none = _access(e, layout, frames[-1], where)
            if key_or_none is not None:
                projection.append(key_or_none)

    _need(not frames, "trace", "unclosed call(s): " + ", ".join(f.call.role.value for f in frames))
    if result is None:
        raise VerificationError("trace: missing complete outer invocation")
    abi = _digest(["w24-abi-projection/v1", projection])
    _need(expect_abi_sha256 is None or abi == expect_abi_sha256, "trace", "ABI digest mismatch")
    evidence = _digest(["w24-abi-evidence/v1", layout_doc, trace])
    return Summary(len(events), {r.value: n for r, n in closed.items()}, result, band_ptr, abi, evidence)


def main(argv: Sequence[str] | None = None) -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--layout", required=True, type=Path, help="independently supplied layout JSON")
    cli.add_argument("trace", type=Path, help="pre-recorded history JSON")
    cli.add_argument("--expect-abi-sha256", help="externally supplied expected projection digest")
    args = cli.parse_args(argv)
    try:
        summary = verify(args.layout.read_text(encoding="utf-8"), args.trace.read_text(encoding="utf-8"),
                         expect_abi_sha256=args.expect_abi_sha256)
    except (VerificationError, OSError, UnicodeError) as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(asdict(summary), sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
