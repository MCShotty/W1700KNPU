"""Classify offline instruction-boundary observations of nominal W29 delivery."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import re

PIN_SCHEMA = "bootstrap-route-pins/v1"
TRACE_SCHEMA = "bootstrap-route-trace/v1"
REPORT_SCHEMA = "bootstrap-route-report/v1"

# s1: public entry and size in bytes, in nominal request order. These are
# wrapper spans, not dispatcher sites or the locations of return instructions.
_SELECTED_SPANS = {
    18: (0x8400FF88, 20),
    32: (0x8400FB84, 48),
    8: (0x8400FEBE, 18),
    23: (0x8400FB2E, 18),
    7: (0x8400FEAC, 18),
    12: (0x8400FF0C, 20),
}
NOMINAL_ORDER = tuple(_SELECTED_SPANS)
_PHASES = (
    "dispatcher-call-issued",
    "wrapper-entry-observed",
    "wrapper-return-issued",
    "dispatcher-link-observed",
    "reply-path-observed",
)
_EVENT_FIELDS = {
    "registration": ("entry",),
    "dispatch": ("pc", "target", "link", "op", "length"),
    "arrive": ("pc", "ra", "of"),
    "return": ("pc", "target", "ra"),
    "reply": ("pc",),
    "block": ("pc",),
    "gap": (),
}


class InputError(ValueError):
    """Not a well-formed pin set or normalized trace in this tool's scope."""


@dataclass(frozen=True)
class _Route:
    identity: tuple[str, str]
    call: int
    link: int
    reply: int
    # request -> (public entry, independently verified native return PC)
    wrappers: dict[int, tuple[int, int]]


def _record(value, required, where, optional=()):
    if not isinstance(value, dict):
        raise InputError(f"{where}: expected an object")
    missing = set(required) - value.keys()
    extra = value.keys() - set(required) - set(optional)
    if missing or extra:
        raise InputError(f"{where}: missing {sorted(missing)}, extra {sorted(extra, key=str)}")
    return value


def _token(value, where):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value):
        raise InputError(f"{where}: expected a nonempty identifier token")
    return value


def _identity(row, where):
    digest = row["image_sha256"]
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise InputError(f"{where}.image_sha256: expected a lowercase SHA-256 hex digest")
    return digest, _token(row["binding"], f"{where}.binding")


def _pc(value, where):
    if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,8}", value):
        value = int(value, 16)
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF or value & 1:
        raise InputError(f"{where}: expected an even 32-bit software address")
    return value


def _ordinal(value, where):
    if type(value) is not int or value < 0:
        raise InputError(f"{where}: expected a nonnegative integer")
    return value


def _pin(value, role):
    where = f"pins.{role}"
    pin = _record(value, ("image_sha256", "binding", "dispatcher", "reply_pc", "wrappers"), where)
    identity = _identity(pin, where)
    dispatch = _record(pin["dispatcher"], ("pc", "width"), f"{where}.dispatcher")
    call = _pc(dispatch["pc"], f"{where}.dispatcher.pc")
    width = dispatch["width"]
    if type(width) is not int or width not in (2, 4) or call + width > 0xFFFFFFFF:
        raise InputError(f"{where}.dispatcher: need a 2- or 4-byte call with an in-range link")
    link = call + width
    reply = _pc(pin["reply_pc"], f"{where}.reply_pc")
    if reply in (call, link):
        raise InputError(f"{where}.reply_pc: need a reply-path witness distinct from call and link")
    if role == "selected" and any(
        start <= pc < start + size
        for start, size in _SELECTED_SPANS.values()
        for pc in (call, link, reply)
    ):
        raise InputError(f"{where}: dispatcher and reply witnesses cannot be inside a public wrapper")

    table = _record(pin["wrappers"], tuple(map(str, NOMINAL_ORDER)), f"{where}.wrappers")
    wrappers = {}
    for request, (start, size) in _SELECTED_SPANS.items():
        label = f"{where}.wrappers.{request}"
        row = _record(table[str(request)], ("entry", "return_pc"), label)
        entry = _pc(row["entry"], f"{label}.entry")
        ret = _pc(row["return_pc"], f"{label}.return_pc")
        if entry == ret or {entry, ret} & {call, link, reply}:
            raise InputError(f"{label}: wrapper entry and return must be separate from dispatcher/reply")
        if role == "selected" and not (entry == start and start < ret < start + size):
            raise InputError(f"{label}: entry or return PC outside the fixed selected interface")
        wrappers[request] = (entry, ret)
    return _Route(identity, call, link, reply, wrappers)


def _pins(value):
    value = _record(value, ("schema", "selected"), "pins", ("retail",))
    if value["schema"] != PIN_SCHEMA:
        raise InputError("pins.schema: unsupported schema")
    routes = {}
    for role in ("selected", "retail"):
        if role in value:
            route = _pin(value[role], role)
            if route.identity in routes:
                raise InputError("pins: selected and retail must have distinct identities")
            routes[route.identity] = (role, route)
    return routes


def _event(value, where):
    kind = value.get("kind") if isinstance(value, dict) else None
    if not isinstance(kind, str) or kind not in _EVENT_FIELDS:
        raise InputError(f"{where}.kind: unsupported observation")
    key = ("attempt",) if kind != "registration" else ()
    row = dict(_record(value, ("seq", "kind", "request") + key + _EVENT_FIELDS[kind], where,
                       ("ra",) if kind == "block" else ()))
    _ordinal(row["seq"], f"{where}.seq")
    if type(row["request"]) is not int or row["request"] not in _SELECTED_SPANS:
        raise InputError(f"{where}.request: not one of the six nominal requests")
    if key:
        _token(row["attempt"], f"{where}.attempt")
    for field in ("pc", "target", "link", "ra", "entry"):
        if field in row:
            row[field] = _pc(row[field], f"{where}.{field}")
    if kind == "dispatch" and (
        row["op"] != "SET" or type(row["length"]) is not int or row["length"] != 12
    ):
        raise InputError(f"{where}: only observations of the fixed nominal 12-byte SETs are in scope")
    if kind == "arrive" and _ordinal(row["of"], f"{where}.of") >= row["seq"]:
        raise InputError(f"{where}.of: successor must refer to an earlier transfer")
    return row


def _match(route, rows):
    request = rows[0]["request"]
    entry, ret = route.wrappers[request]
    link = route.link
    stages = (
        ("dispatch", {"pc": route.call, "target": entry, "link": link}),
        ("arrive", {"pc": entry, "ra": link}),
        ("return", {"pc": ret, "target": link, "ra": link}),
        ("arrive", {"pc": link, "ra": link}),
        ("reply", {"pc": route.reply}),
    )
    seen = {}
    for row in rows:
        seq, kind, i = row["seq"], row["kind"], len(seen)
        if row["request"] != request:
            return "unmatched-evidence", seen, {"seq": seq, "reason": "request changed within attempt"}
        if kind == "block":
            continue
        if kind == "gap":
            if i < len(stages):
                return "prefix-only", seen, {"seq": seq, "reason": "observation gap"}
            continue  # No gap after reply can erase the already observed prefix.
        if i == len(stages):
            return "unmatched-evidence", seen, {"seq": seq, "reason": "extra boundary in same attempt"}
        expect_kind, fields = stages[i]
        if kind != expect_kind:
            return "unmatched-evidence", seen, {
                "seq": seq, "reason": "unexpected boundary", "expected": expect_kind, "observed": kind,
            }
        if kind == "arrive":
            # This is a recorded successor relation, not inferred from PC order.
            fields = dict(fields, of=seen[_PHASES[i - 1]])
        for field, expected in fields.items():
            if row[field] != expected:
                return "unmatched-evidence", seen, {
                    "seq": seq, "reason": "boundary field mismatch", "field": field,
                    "expected": expected, "observed": row[field],
                }
        seen[_PHASES[i]] = seq
    return ("complete" if len(seen) == len(stages) else "prefix-only"), seen, None


def _attempt(role, route, rows):
    status, witnesses, stop = ("not-evaluated", {}, None) if route is None else _match(route, rows)
    return {
        "attempt": rows[0]["attempt"], "request": rows[0]["request"], "status": status,
        "phase": _PHASES[len(witnesses) - 1] if witnesses else "none",
        "witnesses": witnesses, "stop": stop,
        "selected_route_observed": role == "selected" and status == "complete",
    }


def _whole_sequence(attempts):
    if len(attempts) != len(NOMINAL_ORDER) or not all(a["selected_route_observed"] for a in attempts):
        return False
    first, last = _PHASES[0], _PHASES[-1]
    ordered = sorted(attempts, key=lambda a: a["witnesses"][first])
    return tuple(a["request"] for a in ordered) == NOMINAL_ORDER and all(
        a["witnesses"][last] < b["witnesses"][first] for a, b in zip(ordered, ordered[1:])
    )


def classify(pins: dict, trace: dict) -> dict:
    """Compare one local capture to independent pins. Never reorder trace rows."""
    routes = _pins(pins)
    trace = _record(trace, ("schema", "image_sha256", "binding", "capture", "mode", "events"), "trace")
    if trace["schema"] != TRACE_SCHEMA:
        raise InputError("trace.schema: unsupported schema")
    identity = _identity(trace, "trace")
    capture = _token(trace["capture"], "trace.capture")
    if trace["mode"] not in ("fixture", "replay", "continuous-software"):
        raise InputError("trace.mode: expected fixture, replay or continuous-software")
    if not isinstance(trace["events"], list):
        raise InputError("trace.events: expected an ordered array")
    role, route = routes.get(identity, ("unmatched-binding", None))
    registrations, groups, last = [], {}, -1
    for index, raw in enumerate(trace["events"]):
        where = f"trace.events[{index}]"
        event = _event(raw, where)
        if event["seq"] <= last:
            raise InputError(f"{where}.seq: observations must be in strictly increasing order")
        last = event["seq"]
        if event["kind"] == "registration":
            match = None if route is None else event["entry"] == route.wrappers[event["request"]][0]
            registrations.append({**event, "matches_pinned_entry": match})
        else:
            groups.setdefault(event["attempt"], []).append(event)
    attempts = [_attempt(role, route, rows) for rows in groups.values()]
    return {
        "schema": REPORT_SCHEMA, "route": role, "capture": capture, "mode": trace["mode"],
        "image_sha256": identity[0], "binding": identity[1], "registrations": registrations,
        "attempts": attempts, "selected_nominal_sequence_observed": _whole_sequence(attempts),
    }


def _unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise InputError(f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle, object_pairs_hook=_unique_keys)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pins", help="independently pinned local software route JSON")
    parser.add_argument("trace", help="one normalized local capture JSON")
    args = parser.parse_args(argv)
    try:
        report = classify(_load(args.pins), _load(args.trace))
    except (InputError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
