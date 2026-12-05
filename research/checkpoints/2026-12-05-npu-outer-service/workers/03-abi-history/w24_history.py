"""Offline verifier for the W23-parent/W24-child service history (see README)."""
from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, TypedDict, cast

SCHEMA = "w24-abi-history/2"
PUBLIC, DISPATCH, BODY = 0x84009DA4, 0x84058800, 0x84058814
BODY_BYTES, PARENT_END = 490, 0x84009FC8
POP, FORWARD, PUBLISH = 0x84004C16, 0x84057400, 0x84057200
ABI_REGS = (2, 3, 4, 8, 9, *range(18, 28))  # sp, gp, tp, s0-s11
U32 = 0xFFFFFFFF
Layout = Literal["parent", "child"]
Role = Literal["outer", "pop", "forward", "publish"]
Op = Literal["r", "w"]
RANGES: dict[Role, tuple[int, int]] = {
    "pop": (POP, 0x84004CCC), "forward": (FORWARD, FORWARD + 514),
    "publish": (PUBLISH, PUBLISH + 48),
}
ARITY: dict[Role, int] = {"outer": 2, "pop": 0, "forward": 5, "publish": 2}
ROUTE = ((PUBLIC, DISPATCH), (DISPATCH + 8, BODY))


class Transfer(TypedDict):
    pc: int          # address of the predecessor instruction, not the arrival
    size: int        # that instruction's observed width
    rd: int          # decoded destination register number
    target: int      # decoded destination PC
    ret: bool        # decoder recognized a return through x1


class _Event(TypedDict):
    seq: int
    pc: int


class CallerEvent(_Event):
    kind: Literal["caller"]
    size: int
    abi: list[int]
    args: list[int]


class _Boundary(_Event):
    transfer: Transfer
    ra: int
    abi: list[int]


class CallEvent(_Boundary):
    kind: Literal["call"]
    name: Role
    args: list[int]
    band_before: int | None


class ReturnEvent(_Boundary):
    kind: Literal["return"]
    name: Role
    result: int
    band_after: int | None


class DispatchEvent(_Boundary):
    kind: Literal["dispatch"]


class StackEvent(_Event):
    kind: Literal["stack"]
    op: Op
    address: int
    width: int
    value: int
    sp: int


Event = CallerEvent | CallEvent | ReturnEvent | DispatchEvent | StackEvent
LogicalEvent = tuple[int | str, ...]


class Trace(TypedDict):
    schema: str
    layout: Layout
    stack_floor: int
    events: list[Event]


class Summary(TypedDict):
    layout: Layout
    calls: dict[str, int]
    returns: dict[str, int]
    dispatches: int
    event_count: int
    band_pointer: int | None
    band_reads: int
    band_writes: int
    result: int
    trace_sha256: str
    logical_sha256: str


@dataclass(frozen=True)
class Verified:
    summary: Summary
    logical: tuple[LogicalEvent, ...]


class TraceError(ValueError):
    """Malformed, unmatched, or inconsistent history."""


@dataclass
class _Frame:
    name: Role
    ra: int
    abi: tuple[int, ...]
    byte: int | None = None
    writes: int = 0


_FIELDS = {
    "caller": "size abi args",
    "call": "transfer ra abi name args band_before",
    "return": "transfer ra abi name result band_after",
    "dispatch": "transfer ra abi",
    "stack": "op address width value sp",
}


def _need(ok: bool, message: str) -> None:
    if not ok:
        raise TraceError(message)


def _record(value: object, fields: str) -> dict[str, object]:
    if type(value) is not dict or set(value) != set(fields.split()):
        raise TraceError(f"expected object fields: {fields}")
    return cast(dict[str, object], value)


def _array(value: object) -> list[object]:
    if type(value) is not list:
        raise TraceError("expected a JSON array")
    return cast(list[object], value)


def _word(value: object, label: str, limit: int = U32) -> int:
    if type(value) is not int or not 0 <= value <= limit:
        raise TraceError(f"{label}: expected integer in [0, {limit}]")
    return value


def _pc(value: object) -> int:
    pc = _word(value, "pc")
    _need(pc % 2 == 0, "unaligned instruction address")
    return pc


def _words(value: object, count: int, label: str) -> tuple[int, ...]:
    items = _array(value)
    _need(len(items) == count, f"{label}: expected {count} words")
    return tuple(_word(item, label) for item in items)


def _boundary(event: dict[str, object], pc: int) -> tuple[Transfer, int, tuple[int, ...]]:
    t = _record(event["transfer"], "pc size rd target ret")
    site, size = _pc(t["pc"]), _word(t["size"], "instruction size")
    rd, target, ret = _word(t["rd"], "rd", 31), _pc(t["target"]), t["ret"]
    _need(size in (2, 4) and site + size <= 1 << 32, "invalid transfer extent")
    _need(target == pc, "transfer target disagrees with observed arrival PC")
    if type(ret) is not bool:
        raise TraceError("ret must be a boolean")
    return (Transfer(pc=site, size=size, rd=rd, target=target, ret=ret),
            _pc(event["ra"]), _words(event["abi"], len(ABI_REGS), "abi"))


def _in_code(t: Transfer, bounds: tuple[int, int]) -> bool:
    return bounds[0] <= t["pc"] and t["pc"] + t["size"] <= bounds[1]


def _sha(value: object) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def verify(value: object) -> Verified:
    """Verify a JSON-shaped history, raising TraceError at the first inconsistency."""
    doc = _record(value, "schema layout stack_floor events")
    schema, mode = doc["schema"], doc["layout"]
    _need(type(schema) is str and schema == SCHEMA, "unknown schema")
    _need(type(mode) is str and mode in ("parent", "child"), "unknown layout")
    layout = cast(Layout, mode)
    route = ROUTE if layout == "child" else ()
    outer_code = (BODY, BODY + BODY_BYTES) if route else (PUBLIC, PARENT_END)
    floor = _word(doc["stack_floor"], "stack_floor")
    events = _array(doc["events"])
    _need(bool(events), "missing caller")

    frames: list[_Frame] = []
    logical: list[LogicalEvent] = []
    calls: dict[str, int] = {name: 0 for name in ARITY}
    returns = calls.copy()
    top = caller = dispatched = reads = writes = 0
    initial_abi: tuple[int, ...] = ()
    initial_args: tuple[int, ...] = ()
    band_ptr: int | None = None
    result: int | None = None

    for seq, raw in enumerate(events):
        try:
            _need(result is None, "event after outer return")
            kind = raw.get("kind") if type(raw) is dict else None
            if type(kind) is not str or kind not in _FIELDS:
                raise TraceError("unknown event kind")
            e = _record(raw, "kind seq pc " + _FIELDS[kind])
            _need(_word(e["seq"], "seq") == seq, "missing, duplicate, or out-of-order sequence number")
            pc = _pc(e["pc"])
            if kind == "caller":
                _need(seq == 0 and _word(e["size"], "caller size") == 4 and pc + 8 <= U32,
                      "unexpected caller entry")
                caller = pc
                initial_abi = _words(e["abi"], len(ABI_REGS), "caller abi")
                initial_args = _words(e["args"], 2, "caller args")
                top = initial_abi[0]
                _need(floor < top and top % 16 == 0, "invalid caller stack")
                _need(initial_args[0] in (0, 1), "not an ordinary 0/1 input")
                continue
            _need(seq > 0 and bool(initial_abi), "missing initial caller entry")

            if kind == "stack":
                _need(len(frames) == 2 and frames[-1].name == "forward",
                      "cross-frame access outside forward")
                frame = frames[-1]
                address, width = _word(e["address"], "address"), _word(e["width"], "width")
                sp, byte = _word(e["sp"], "sp"), _word(e["value"], "band byte", 255)
                op = e["op"]
                lo, hi = RANGES["forward"]
                _need(type(op) is str and op in ("r", "w") and lo <= pc < hi, "invalid forward memory witness")
                _need(width == 1 and address == band_ptr and floor <= sp <= frame.abi[0] <= address < top,
                      "access is not to the caller-owned one-byte band output")
                if op == "w":
                    _need(frame.writes == 0 and byte in (0, 1), "duplicate or invalid band store")
                    frame.byte, frame.writes = byte, 1
                    writes += 1
                else:
                    _need(byte == frame.byte, "band read disagrees with the latest byte")
                    reads += 1
                logical.append((cast(Op, op), "band_out", width, byte))
                continue

            t, ra, abi = _boundary(e, pc)
            if kind == "dispatch":
                _need(len(frames) == 1 and dispatched < len(route), "unmatched or duplicate dispatch")
                _need((t["pc"], pc) == route[dispatched] and t["size"] == 4
                      and t["rd"] == 0 and not t["ret"], "wrong no-link selector edge")
                _need(ra == frames[0].ra and abi == frames[0].abi, "selector changed outer link or ABI")
                dispatched += 1
                continue

            name_value = e["name"]
            _need(type(name_value) is str and name_value in ARITY, "unknown callee")
            name = cast(Role, name_value)
            if kind == "call":
                _need(t["rd"] == 1 and not t["ret"] and ra == t["pc"] + t["size"],
                      "call did not produce the observed ra")
                args = _words(e["args"], ARITY[name], "args")
                before = e["band_before"]
                byte = None
                if name == "outer":
                    _need(seq == 1 and not frames and pc == PUBLIC and t["pc"] == caller + 4
                          and t["size"] == 4, "missing or duplicate public outer entry or wrong caller site")
                    _need(abi == initial_abi and args == initial_args, "outer entry differs from caller snapshot")
                    logical.append(("outer-entry", *args))
                else:
                    _need(len(frames) == 1 and dispatched == len(route), "helper entry without an idle outer body")
                    _need(pc == RANGES[name][0] and _in_code(t, outer_code) and ra < outer_code[1],
                          "wrong helper target or source outside outer body")
                    _need(floor <= abi[0] < top and abi[0] % 16 == 0, "invalid live helper caller frame")
                    if name == "forward":
                        ptr = args[4]
                        _need(abi[0] <= ptr < top and band_ptr in (None, ptr), "a4 is not the live band byte")
                        band_ptr, byte = ptr, _word(before, "band_before", 255)
                        logical.append(("call", name, *args[:4], "band_out", byte))
                    else:
                        logical.append(("call", name, *args))
                _need(name == "forward" or before is None, "band_before on non-forward call")
                frames.append(_Frame(name, ra, abi, byte))
                calls[name] += 1
            else:  # return
                _need(bool(frames) and name == frames[-1].name, "unmatched return")
                frame = frames[-1]
                bounds = outer_code if name == "outer" else RANGES[name]
                _need(dispatched == len(route) and t["rd"] == 0 and t["ret"] and _in_code(t, bounds),
                      "not an executed return from the current callee")
                _need(pc == ra == frame.ra, "return did not reach the saved real link")
                _need(abi == frame.abi, "callee changed sp/gp/tp/s0-s11")
                a0, after = _word(e["result"], "a0"), e["band_after"]
                if name == "outer":
                    _need(after is None and a0 in (0, 1), "invalid outer result")
                    result = a0
                    logical.append(("outer-return", a0))
                elif name == "forward":
                    byte = _word(after, "band_after", 255)
                    _need(byte == frame.byte and (a0 != 0 or frame.writes == 1),
                          "forward return lacks the observed byte or required store")
                    logical.append(("return", name, a0, byte))
                else:
                    _need(after is None, "band_after on non-forward return")
                    logical.append(("return", name, a0))
                frames.pop()
                returns[name] += 1
        except TraceError as exc:
            raise TraceError(f"event {seq}: {exc}") from exc

    if result is None or frames:
        raise TraceError("truncated history: no matched outer return")
    summary = Summary(layout=layout, calls=dict(calls), returns=dict(returns), dispatches=dispatched,
                      event_count=len(events), band_pointer=band_ptr, band_reads=reads,
                      band_writes=writes, result=result, trace_sha256=_sha(value),
                      logical_sha256=_sha(logical))
    return Verified(summary, tuple(logical))


def loads(text: str) -> object:
    """Load JSON without tolerating duplicated object keys or non-JSON constants."""
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for key, val in pairs:
            _need(key not in out, f"duplicate JSON key: {key}")
            out[key] = val
        return out

    def reject(constant: str) -> object:
        raise TraceError(f"non-JSON constant: {constant}")

    try:
        return json.loads(text, object_pairs_hook=unique, parse_constant=reject)
    except json.JSONDecodeError as exc:
        raise TraceError(str(exc)) from exc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path, help="a single schema-v2 trace JSON file")
    args = parser.parse_args()
    try:
        checked = verify(loads(args.trace.read_text(encoding="utf-8")))
    except (OSError, UnicodeError, TraceError) as exc:
        parser.exit(1, f"invalid trace: {exc}\n")
    print(json.dumps(checked.summary, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
