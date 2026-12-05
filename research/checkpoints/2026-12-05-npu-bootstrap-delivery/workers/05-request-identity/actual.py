"""Check the six nominal W29 SETs per side in read-only software captures."""

import hashlib
import json
import os
from pathlib import Path
from string import hexdigits

# (API, wrapper name, recorded host header, payload read width in bytes)
PLAN = ((18, "band0", 17, 1), (32, "txcheck", 16, 4), (8, "pkt", 16, 4),
        (23, "txpkt", 16, 4), (7, "ba", 16, 4), (12, "force", 16, 1))
SIDES = ("parent", "child")
SNAPSHOT_NAMES = ("provider", "local", "reply")
LENGTH = 12
OFFSET = 8
FLAGS = 7


class EvidenceError(ValueError):
    """Missing or inconsistent evidence; never includes captured bytes."""


def _need(ok, message):
    if not ok:
        raise EvidenceError(message)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _read(env, filename=None):
    value = os.environ.get(env)
    _need(value, f"{env}: required local input is unset")
    path = Path(value)
    if filename is not None:
        path = path / filename
    try:
        if path.is_file():
            return path.read_bytes()
    except (OSError, ValueError):
        raise EvidenceError(f"{env}: cannot read local evidence") from None
    raise EvidenceError(f"{env}: local evidence file not found")


def _unique(pairs):
    obj = dict(pairs)
    _need(len(obj) == len(pairs), "JSON: duplicate member")
    return obj


def _json(raw, where):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise EvidenceError(f"{where}: invalid JSON") from None


def _object(value, where, keys=None):
    _need(type(value) is dict and (keys is None or value.keys() == set(keys)),
          f"{where}: unexpected object structure")
    return value


def _expect(obj, where, **fields):
    _object(obj, where)
    for key, want in fields.items():
        got = obj.get(key)
        _need(type(got) is type(want) and got == want, f"{where}: {key} mismatch")


def _count(rows, count, where):
    _need(type(rows) is list and len(rows) == count, f"{where}: expected {count} entries")
    return rows


def _snapshots(row, where):
    _object(row, where, SNAPSHOT_NAMES)
    out = []
    for key in SNAPSHOT_NAMES:
        text = row[key]
        _need(type(text) is str and len(text) == 2 * LENGTH
              and all(c in hexdigits for c in text),
              f"{where}.{key}: expected 24 hex characters")
        out.append(bytes.fromhex(text))
    return tuple(out)


def _check_join(snapshots, frame, guest, where):
    provider, local, reply = snapshots
    request_sha, local_sha, reply_sha = map(_sha, snapshots)
    _expect(frame, f"{where} host frame", request=request_sha, reply=reply_sha)
    _expect(guest, f"{where} guest row", request=request_sha, snapshot=local_sha, reply=reply_sha)
    # Equality is tested for these captures, not assumed as a transport rule.
    _need(provider == local == reply, f"{where}: provider/local/reply bytes differ")


def _check_load(local, loads, width, where):
    (load,) = _count(loads, 1, where)
    _expect(load, where, offset=OFFSET, width=width,
            value_sha256=_sha(local[OFFSET:OFFSET + width]))
    pc = load.get("pc")
    _need(type(pc) is int, f"{where}: invalid load PC")
    return pc


def _tagged(events, tags, where):
    _need(type(events) is list, f"{where}: expected an ordered event array")
    selected = []
    for event in events:
        _need(type(event) is list and event and type(event[0]) is str,
              f"{where}: malformed event")
        if event[0] in tags:
            _need(all(type(x) is int for x in event[1:]), f"{where}: non-integer event operand")
            selected.append(event)
    return selected


def _check_side(side, cohort, packets):
    _object(cohort, side)
    host = _object(cohort.get("host"), f"{side}.host")
    _object(packets, f"{side} snapshots", (slot[1] for slot in PLAN))
    (discover,) = _count(host.get("discovery"), 1, f"{side}.host.discovery")
    _expect(discover, f"{side}.host.discovery", serial=1)
    frames = _count(host.get("frames"), len(PLAN), f"{side}.host.frames")
    requests = _count(cohort.get("requests"), len(PLAN), f"{side}.requests")
    joined, order = [], []
    for serial, (slot, frame, guest) in enumerate(zip(PLAN, frames, requests), 2):
        api, name, header, width = slot
        where = f"{side}/{name}"
        identity = dict(api=api, serial=serial, bytes=LENGTH, flags=FLAGS)
        _expect(frame, f"{where} host frame", header=header, **identity)
        _expect(guest, f"{where} guest row", name=name, **identity)
        snapshots = _snapshots(packets[name], where)
        _check_join(snapshots, frame, guest, where)
        load_pc = _check_load(snapshots[1], guest.get("loads"), width, f"{where}.load")

        events = _tagged(guest.get("events"), ("value-read", "reply-store", "mailbox-return"), where)
        _need(len(events) == 3 and len(events[1]) == 4, f"{where}: incomplete read/reply events")
        reply_pc = events[1][1]
        _need(events == [["value-read", load_pc, width], ["reply-store", reply_pc, 4, FLAGS],
                         ["mailbox-return", FLAGS]], f"{where}: read/reply event or flags mismatch")
        order.extend((["submit", api, serial], ["guest-reply", api, reply_pc],
                      ["mailbox-return", api, FLAGS], ["reply", api, serial]))
        joined.append(snapshots)

    # Project message events only; guest mailbox return and host reply are distinct.
    tags = ("submit", "guest-reply", "mailbox-return", "reply")
    _need(_tagged(cohort.get("timeline"), tags, f"{side}.timeline") == order,
          f"{side}: timeline message order, serial, reply site or flags mismatch")
    return joined


def check():
    """Join DELIVERY.json against exact W29_PACKETS bytes, or raise EvidenceError."""
    report = _json(_read("W29_HERE", "DELIVERY.json"), "DELIVERY")
    _expect(report, "DELIVERY", schema="w29-provider/v1")
    raw = _read("W29_PACKETS")
    _need(report.get("packet_capture") == _sha(raw),
          "W29_PACKETS: file bytes disagree with DELIVERY.packet_capture")
    captures = _object(_json(raw, "W29_PACKETS"), "W29_PACKETS", SIDES)
    cohorts = _object(report.get("cohorts"), "DELIVERY.cohorts", SIDES)
    joined = {side: _check_side(side, cohorts[side], captures[side]) for side in SIDES}
    for index, (_, name, _, _) in enumerate(PLAN):
        _need(joined["parent"][index] == joined["child"][index],
              f"{name}: parent/child capture bytes differ")
    return {
        "scope": "offline-software-content-only",
        "checked": {side: len(joined[side]) for side in SIDES},
        "api_order": [row["api"] for row in cohorts["parent"]["host"]["frames"]],
        "reply_flags": FLAGS,
        "physical_binding": "not-established",
    }


if __name__ == "__main__":
    print(json.dumps(check(), separators=(",", ":")))
