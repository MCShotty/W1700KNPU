"""Verify the measured W28/W29 TXcheck chain using only local capture files.

DELIVERY.json provides two nested views: one request's guest events and the
cohort-wide exchange with Linux. The resident store and guest reply/return
join the views. The private packet capture separately binds the byte load
and the Linux frame to this request.
"""

import hashlib
import json
import os
from pathlib import Path
from string import hexdigits


SIDES = ("parent", "child")
NOMINAL = tuple(zip((18, 32, 8, 23, 7, 12), range(2, 8)))
API, SERIAL = NOMINAL[1]
PACKET_SIZE, FLAGS = 12, 7
BASE = 0x84000000
WRAPPER, DIAG_CALL, DIAG_LINK = 0x8400FB84, 0x8400FBA0, 0x8400FBA4
SETTER, NATIVE_STORE, SET_LINK = 0x8400E30E, 0x8400E320, 0x8400FBAA
BIND_LINK, REPLY_STORE = 0x84044AB0, 0x840447BE
ZERO_STORE, FIRST_READ = 0x84000096, 0x84004F0A
WAIT, REREAD, DELAY_ARG = 0x8400420A, 0x84004F16, 100
# Opaque token from the fixed observation, not the hash of the payload load.
STORE_TOKEN = "dc37ea2681293c2e9781da8029a9c2777c59f29f8028d48d5a2244ba26c66853"
SESSION = "airoha_npu_wlan_init_session"
MEMORY = "airoha_npu_wlan_init_memory"


class CheckError(ValueError):
    """A required observation is missing or disagrees with another input."""


def _require(ok, message):
    if not ok:
        raise CheckError(message)


def _input(name):
    value = os.environ.get(name)
    _require(bool(value), f"required local input: {name}")
    return Path(value)


def _unique_keys(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs), "duplicate JSON object key")
    return obj


def _digest(blob):
    return hashlib.sha256(blob).hexdigest()


def _fields(obj, expected, where):
    _require(type(obj) is dict, f"{where}: expected an object")
    for key, want in expected.items():
        got = obj.get(key)
        _require(type(got) is type(want) and got == want, f"{where}.{key} mismatch")


def _rows(observed, expected, where):
    _require(type(observed) is list and len(observed) == len(expected),
             f"{where}: wrong row count")
    for i, (got, want) in enumerate(zip(observed, expected)):
        _require(type(got) is list and got == want and
                 all(type(a) is type(b) for a, b in zip(got, want)),
                 f"{where}[{i}]: {want[0]} evidence out of order or inconsistent")


def _tx_row(rows, where):
    _require(type(rows) is list and all(type(row) is dict for row in rows) and
             tuple((row.get("api"), row.get("serial")) for row in rows) == NOMINAL,
             f"{where}: wrong nominal SET order/identity")
    return rows[1]


def _check_code(pre, side):
    code = _input(f"W29_{side.upper()}_CODE").read_bytes()
    _fields(pre, {"base": BASE, "bytes": len(code), "sha256": _digest(code)},
            f"{side}.pre.code")
    # s4 pins the JAL ra to 0x840048f4 and the setter's original SW.
    for pc, word in ((DIAG_CALL, 0xD55F40EF), (NATIVE_STORE, 0x38F72023)):
        offset = pc - BASE
        _require(code[offset:offset + 4] == word.to_bytes(4, "little"),
                 f"{side}.code: wrong native instruction at {pc:#x}")


def _linux_frame(host, side):
    where = f"{side}.host"
    _fields(host, {"host_entry": SESSION, "simulated_kernel_services": True,
                   "endpoint_entered": False, "mt76_probe_executed": False,
                   "outer_probe_returned": False}, where)
    discovery = host["discovery"]
    _require(type(discovery) is list and len(discovery) == 1, f"{where}: DISCOVER count")
    _fields(discovery[0], {"serial": 1}, where + ".discover")
    entries = host["entries"]
    _require([entry[0] for entry in entries[:2]] == [SESSION, MEMORY],
             f"{where}: missing session/provider entries")
    _, pc, link, sp = entries[1]
    call = host["provider_call"]
    _fields(call, {"link": link, "sp": sp}, where + ".provider_call")
    _require(call["call_pc"] + 4 == link, f"{where}: wrong provider call link")
    ret = host["provider_ret"]
    body = host["functions"][MEMORY]
    _require(pc == body["pc"] and pc <= ret[1] < pc + body["bytes"],
             f"{where}: return outside provider body")
    _rows([ret, host["caller_resume"]], [[MEMORY, ret[1], link, sp, 0],
                                       [link, link, sp, 0]], where + ".return")
    frame = _tx_row(host["frames"], where + ".frames")
    _fields(frame, {"bytes": PACKET_SIZE, "flags": FLAGS, "header": 16,
                    "host_service_link": 301992108}, where + ".txcheck")
    return frame


def _guest_events(row, side):
    where = f"{side}.txcheck"
    _fields(row, {"name": "txcheck", "bytes": PACKET_SIZE, "flags": FLAGS,
                  "ret_target": BIND_LINK}, where)
    expected = [
        ["public-irq", 0x840030B2, 0x84200000],
        ["binding", 0x84044A3A, 0x84044768],
        ["npu_bootstrap_begin", 0x84040B0E, 0x84044A88],
        ["table-read", 0x84044AA4, WRAPPER],
        ["dispatch", 0x84044AAE, BIND_LINK],
        ["wrapper", WRAPPER, BIND_LINK],
        ["pre-diagnostic-call", DIAG_CALL, DIAG_LINK],
        ["pre-diagnostic-link", DIAG_LINK, DIAG_LINK],
    ]
    load_pc = DIAG_LINK
    if side == "child":
        load_pc = 0x8405C084
        expected.append(["C-reader", load_pc, 0x8405C024])
    expected.extend([
        ["value-read", load_pc, 4],
        ["implementation", SETTER, SET_LINK],
        ["resident-store", NATIVE_STORE, STORE_TOKEN],
        ["implementation-link", SET_LINK, SET_LINK],
        ["wrapper-ret", 0x8400FBB2, BIND_LINK],
        ["binding-link", BIND_LINK, BIND_LINK, 1],
        ["npu_bootstrap_finish", 0x84040C10, 0x84044ACC],
        ["reply-store", REPLY_STORE, 4, FLAGS],
        ["mailbox-return", FLAGS],
    ])
    _rows(row["events"], expected, where + ".events")
    return {tag: fields for tag, *fields in row["events"]}


def _check_packet(capture, row, frame, guest, side):
    where = f"{side}.txcheck.packet"
    decoded = []
    for name in ("provider", "local", "reply"):
        text = capture.get(name)
        _require(type(text) is str and len(text) == 2 * PACKET_SIZE and
                 all(c in hexdigits for c in text), f"{where}.{name}: not a 12-byte capture")
        decoded.append(bytes.fromhex(text))
    provider, local, reply = decoded
    _require(provider == local == reply, f"{where}: provider/local/reply bytes differ")
    req_sha, local_sha, reply_sha = map(_digest, decoded)
    _fields(row, {"request": req_sha, "snapshot": local_sha, "reply": reply_sha}, where)
    _fields(frame, {"request": req_sha, "reply": reply_sha}, where + ".linux")
    pc, width = guest["value-read"]
    _require(row["loads"] == [{"pc": pc, "offset": 8, "width": width,
                              "value_sha256": _digest(local[8:8 + width])}],
             f"{where}: observed word load does not match local bytes at offset 8")
    return local


def _check_tx_window(observed, frame, guest, where):
    """Check the ordered bus window against the already matched guest and frame."""
    api, serial = frame["api"], frame["serial"]
    store_pc, token = guest["resident-store"]
    reply_pc, _, reply_flags = guest["reply-store"]
    (flags,) = guest["mailbox-return"]
    _require(flags == reply_flags == frame["flags"], f"{where}: reply flags disagree")
    _rows(observed, [
        ["submit", api, serial],
        ["store", store_pc, token],
        ["guest-reply", api, reply_pc],
        ["mailbox-return", api, flags],
        ["wait", WAIT, DELAY_ARG],
        ["builder-read", REREAD, token],
        ["reply", api, serial],
    ], where)
    return observed[4][2]


def _ordinary_exchange(api, serial):
    return [["submit", api, serial], ["guest-reply", api, REPLY_STORE],
            ["mailbox-return", api, FLAGS], ["reply", api, serial]]


def _timeline(timeline, frame, guest, side):
    where = f"{side}.timeline"
    # These are explicit ordered observations. clear_halfwords has no position.
    prefix = [["store", ZERO_STORE, "zero"], ["builder-read", FIRST_READ, "zero"]]
    prefix.extend(_ordinary_exchange(*NOMINAL[0]))
    suffix = [row for key in NOMINAL[2:] for row in _ordinary_exchange(*key)]
    _require(type(timeline) is list, f"{where}: expected ordered rows")
    _rows(timeline[:len(prefix)], prefix, where + ".before_txcheck")
    _rows(timeline[-len(suffix):], suffix, where + ".after_txcheck")
    window = timeline[len(prefix):-len(suffix)]
    return _check_tx_window(window, frame, guest, where + ".txcheck")


def check():
    """Require both measured chains; return a compact summary without packet data."""
    report = json.loads((_input("W29_HERE") / "DELIVERY.json").read_bytes(),
                        object_pairs_hook=_unique_keys)
    _fields(report, {"schema": "w29-provider/v1", "fixture_sequence_sent": False,
                     "observer_writes": False, "physical": False}, "DELIVERY")
    raw_packets = _input("W29_PACKETS").read_bytes()
    _require(_digest(raw_packets) == report["packet_capture"], "packet capture hash mismatch")
    packets = json.loads(raw_packets, object_pairs_hook=_unique_keys)
    cohorts = report["cohorts"]
    _require(type(cohorts) is dict and set(cohorts) == set(SIDES), "wrong cohort set")
    _require(cohorts["parent"]["pre"]["code"]["sha256"] !=
             cohorts["child"]["pre"]["code"]["sha256"], "parent and child CODE not distinct")
    delay_by_side = {}
    nominal_packet = None
    for side in SIDES:
        cohort = cohorts[side]
        _check_code(cohort["pre"]["code"], side)
        frame = _linux_frame(cohort["host"], side)
        row = _tx_row(cohort["requests"], side + ".requests")
        guest = _guest_events(row, side)
        local = _check_packet(packets[side]["txcheck"], row, frame, guest, side)
        _require(nominal_packet is None or local == nominal_packet,
                 "parent/child nominal TXcheck packet bytes differ")
        nominal_packet = local
        delay_by_side[side] = _timeline(cohort["timeline"], frame, guest, side)
    return {"api": API, "serial": SERIAL, "delay_argument": delay_by_side,
            "linux_boundary": "init_memory return to init_session"}


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True, separators=(",", ":")))
