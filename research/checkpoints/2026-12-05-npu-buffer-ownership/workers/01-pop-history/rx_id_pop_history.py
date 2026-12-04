#!/usr/bin/env python3
"""Validate finite, synthetic, two-hart RX ID-pop certificates. No emulation."""

import argparse
from collections import deque
from dataclasses import dataclass, field
import json
from pathlib import Path
import sys
from typing import Optional


class CertificateError(ValueError):
    """The document is malformed or a claim is not a legal next event."""


READ, REQUEST, RELEASE = 0x1EC03000, 0x1EC03180, 0x1EC03200
U32_MAX = 0xFFFFFFFF
COUNTERS = ("pop", "stats_pop", "stats_empty")
# Integer rules are bit widths. Other rules denote exact JSON types.
EVENT_FIELDS = {
    "issue": {"request_addr": 32, "request_value": 32, "read_addr": 32},
    "grant": {"read_addr": 32, "readback": 32},
    "counter": {"name": "counter", "before": 32, "after": 32},
    "ticket": {"index": 16, "ticket": 16},
    "cursor": {"before": 16, "after": 16},
    "release": {"release_addr": 32, "release_value": 32},
    "return": {"empty": "bool", "ticket": "nullable16", "a0": 32},
}


def _bad(where, message):
    raise CertificateError(f"{where}: {message}")


def _keys(obj, fields, where):
    if type(obj) is not dict or any(type(k) is not str for k in obj):
        _bad(where, "expected an object with string keys")
    required = set(fields)
    missing, extra = required - obj.keys(), obj.keys() - required
    if missing or extra:
        _bad(where, f"wrong fields (missing {sorted(missing)!r}, extra {sorted(extra)!r})")


def _uint(value, bits, where):
    if type(value) is not int or not 0 <= value < (1 << bits):
        _bad(where, f"expected a uint{bits} integer")
    return value


def _match(event, expected, where):
    for name, value in expected.items():
        if event[name] != value:
            _bad(where, f"{name}: expected {value!r}, got {event[name]!r}")


@dataclass
class _Port:
    cursor: int
    boundary: int
    table: tuple
    counts: dict
    holder: Optional[int] = None


@dataclass
class _Hart:
    port: int
    phase: str = "idle"
    actions: deque = field(default_factory=deque)
    result: Optional[dict] = None


def _ports(spec):
    if type(spec) is not list or not 1 <= len(spec) <= 2:
        _bad("ports", "expected one or two port contexts")
    ports = {}
    for i, row in enumerate(spec):
        where = f"ports[{i}]"
        _keys(row, ("selector", "limit", "cursor", "boundary", "table", "pop", "stats"), where)
        port = _uint(row["selector"], 32, where + ".selector") & 31
        if port in ports:
            _bad(where, f"duplicate masked port ID {port}")
        limit = _uint(row["limit"], 32, where + ".limit")
        if not 1 <= limit <= 65536:
            _bad(where, "limit must be in [1, 65536]")
        cursor = _uint(row["cursor"], 16, where + ".cursor")
        boundary = _uint(row["boundary"], 16, where + ".boundary")
        if cursor >= limit or boundary >= limit:
            _bad(where, "cursor and boundary must be below limit")
        if type(row["table"]) is not list or len(row["table"]) != limit:
            _bad(where, "table must be an array of exactly limit tickets")
        table = tuple(_uint(v, 16, f"{where}.table[{j}]") for j, v in enumerate(row["table"]))
        live = (boundary - cursor - 1) % limit
        if len({table[(cursor + j) % limit] for j in range(live)}) != live:
            _bad(where, "duplicate live ticket in one context")
        counts = {"pop": _uint(row["pop"], 32, where + ".pop")}
        stats = row["stats"]
        if stats is not None:
            _keys(stats, ("pop", "empty"), where + ".stats")
            counts["stats_pop"] = _uint(stats["pop"], 32, where + ".stats.pop")
            counts["stats_empty"] = _uint(stats["empty"], 32, where + ".stats.empty")
        ports[port] = _Port(cursor, boundary, table, counts)
    return ports


def _harts(spec, ports):
    if type(spec) is not list or len(spec) != 2:
        _bad("harts", "expected exactly two client bindings")
    harts, owner_ids = {}, set()
    for i, row in enumerate(spec):
        where = f"harts[{i}]"
        _keys(row, ("hart", "port"), where)
        hart = _uint(row["hart"], 32, where + ".hart")
        port = _uint(row["port"], 5, where + ".port")
        if port not in ports:
            _bad(where, f"undeclared port ID {port}")
        owner_id = hart & 0xFF
        if owner_id in owner_ids:
            _bad(where, "hart IDs must have different low bytes")
        owner_ids.add(owner_id)
        harts[hart] = _Hart(port)
    return harts


def _event(row, where):
    if type(row) is not dict:
        _bad(where, "expected an event object")
    kind = row.get("kind")
    if type(kind) is not str or kind not in EVENT_FIELDS:
        _bad(where, "missing or unknown event kind")
    fields = EVENT_FIELDS[kind]
    _keys(row, ("kind", "hart", *fields), where)
    hart = _uint(row["hart"], 32, where + ".hart")
    for name, rule in fields.items():
        value, loc = row[name], f"{where}.{name}"
        if rule == "bool":
            if type(value) is not bool:
                _bad(loc, "expected a boolean")
        elif rule == "counter":
            if type(value) is not str or value not in COUNTERS:
                _bad(loc, "unknown counter")
        elif rule == "nullable16":
            if value is not None:
                _uint(value, 16, loc)
        else:
            _uint(value, rule, loc)
    return kind, hart


def _obligations(port):
    """Compute expected claims at the serial point; apply none of them here."""
    cursor = port.cursor
    nxt = (cursor + 1) & 0xFFFF
    if nxt == len(port.table):
        nxt = 0
    actions = deque()

    def bump(name):
        before = port.counts[name]
        actions.append(dict(kind="counter", name=name, before=before, after=(before + 1) & U32_MAX))

    if nxt == port.boundary:
        if "stats_empty" in port.counts:
            bump("stats_empty")
        return actions, dict(empty=True, ticket=None, a0=U32_MAX)
    bump("pop")
    if "stats_pop" in port.counts:
        bump("stats_pop")
    ticket = port.table[cursor]
    actions.append(dict(kind="ticket", index=cursor, ticket=ticket))
    actions.append(dict(kind="cursor", before=cursor, after=nxt))
    a0 = ticket if ticket < 0x8000 else (0xFFFF0000 | ticket)
    return actions, dict(empty=False, ticket=ticket, a0=a0)


def check_certificate(document, *, require_complete=False):
    """Return a computed summary, or raise CertificateError. Prefixes are legal by default."""
    _keys(document, ("ports", "harts", "events"), "certificate")
    ports = _ports(document["ports"])
    harts = _harts(document["harts"], ports)
    events = document["events"]
    if type(events) is not list:
        _bad("events", "expected an array")
    grants, returns = [], []
    for i, row in enumerate(events):
        where = f"events[{i}]"
        kind, hart = _event(row, where)
        if hart not in harts:
            _bad(where, "unconfigured hart")
        client = harts[hart]
        port = ports[client.port]
        slot = client.port << 2
        owner = (hart & 0xFF) << 8
        if kind == "issue":
            if client.phase != "idle":
                _bad(where, "hart already has an outstanding call")
            _match(row, dict(request_addr=REQUEST | slot, request_value=owner | 0x40,
                             read_addr=READ | slot), where)
            client.phase = "waiting"
        elif kind == "grant":
            if client.phase != "waiting":
                _bad(where, "grant requires a waiting read")
            if port.holder is not None:
                _bad(where, "grant while port is held")
            _match(row, dict(read_addr=READ | slot), where)
            # Explicit model premise, not a deduction from the opaque readback.
            client.actions, client.result = _obligations(port)
            port.holder = hart
            client.phase = "held"
            grants.append(dict(hart=hart, port=client.port))
        elif kind == "return":
            if client.phase != "released":
                _bad(where, "return requires release of this call")
            _match(row, client.result, where)
            returns.append(dict(hart=hart, port=client.port, **client.result))
            client.result = None
            client.phase = "idle"
        else:
            if client.phase != "held" or port.holder != hart:
                _bad(where, "protected action or release requires this hart's grant")
            if kind == "release":
                if client.actions:
                    _bad(where, "release before protected actions are finished")
                _match(row, dict(release_addr=RELEASE | slot, release_value=owner), where)
                port.holder = None
                client.phase = "released"
            else:
                if not client.actions:
                    _bad(where, "expected release, not another protected action")
                claim = client.actions[0]
                if kind != claim["kind"]:
                    _bad(where, f"expected protected action {claim['kind']!r}, got {kind!r}")
                _match(row, claim, where)
                # Apply only an established, exact next action to the private state.
                if kind == "counter":
                    port.counts[claim["name"]] = claim["after"]
                elif kind == "cursor":
                    port.cursor = claim["after"]
                client.actions.popleft()

    complete = all(client.phase == "idle" for client in harts.values())
    if require_complete and not complete:
        _bad("events", "history has outstanding calls")
    port_summary = []
    for port_id, port in sorted(ports.items()):
        counts = port.counts
        stats = (dict(pop=counts["stats_pop"], empty=counts["stats_empty"])
                 if "stats_pop" in counts else None)
        port_summary.append(dict(port=port_id, holder=port.holder, cursor=port.cursor,
                                 pop=counts["pop"], stats=stats))
    return dict(complete=complete, grants=grants, returns=returns, ports=port_summary,
                harts=[dict(hart=hart, port=c.port, phase=c.phase) for hart, c in sorted(harts.items())])


def load_certificate(stream):
    """Decode JSON without accepting duplicate members or non-JSON constants."""
    def object_from_pairs(pairs):
        obj = {}
        for name, value in pairs:
            if name in obj:
                _bad("JSON", f"duplicate member {name!r}")
            obj[name] = value
        return obj

    def invalid_constant(token):
        _bad("JSON", f"invalid numeric constant {token!r}")

    try:
        return json.load(stream, object_pairs_hook=object_from_pairs, parse_constant=invalid_constant)
    except CertificateError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CertificateError(f"JSON: {exc}") from exc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", default="-", help="regular JSON file, or - for stdin")
    parser.add_argument("--require-complete", action="store_true", help="reject prefixes with outstanding calls")
    args = parser.parse_args(argv)
    try:
        if args.path == "-":
            document = load_certificate(sys.stdin)
        else:
            path = Path(args.path)
            if not path.is_file():
                _bad("input", "expected a regular file")
            with path.open(encoding="utf-8") as stream:
                document = load_certificate(stream)
        report = check_certificate(document, require_complete=args.require_complete)
    except (CertificateError, OSError) as exc:
        print(f"Rejected: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
