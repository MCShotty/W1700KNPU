"""Read-only verification of the paired nominal CPU-local resource observations.

SCOPE.md defines in_implementation as the observer's invocation-to-return
classification. The resource rows do not have entry/return event ordinals.
PCI supplies a separate host timing window, joined by the six recorded SETs,
not a clock for the guest stores. WAIT is a separate W29 observation.
"""

import hashlib
import json
import os
from pathlib import Path
import re


_EXTENTS = {"txcheck": 34, "pkt": 80, "txpkt": 82, "ba": 80}
_SIDES = ("parent", "child")
_SETS = ("band0", *_EXTENTS, "force")
_SCOPE = "checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET"
_SESSION = "airoha_npu_wlan_init_session"
_MEMORY = "airoha_npu_wlan_init_memory"
_COMMAND = "airoha_npu_wlan_cmd_with_retry"
_SET_STATUS = 7
_HEX = re.compile(r"[0-9a-f]{64}")


class EvidenceError(ValueError):
    """Missing or inconsistent evidence; messages contain no private data."""


def _need(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _digest(value, label):
    _need(type(value) is str and _HEX.fullmatch(value) is not None,
          f"{label}: missing or malformed digest")
    return value


def _path(variable):
    value = os.environ.get(variable)
    _need(bool(value), f"missing {variable} input")
    return Path(value)


def _read(path):
    _need(path.is_file(), "required local artifact is not a regular file")
    return path.read_bytes()


def _cohorts(doc):
    table = doc["cohorts"]
    _need(type(table) is dict and set(table) == set(_SIDES), "missing paired cohorts")
    return table


def _rows(value, count, label):
    _need(type(value) is list and len(value) == count, f"{label}: wrong row count")
    return value


def _ints_equal(expected, *values):
    return all(type(value) is int and value == expected for value in values)


def _span(entry, size, label):
    _need(type(entry) is int and entry >= 0 and type(size) is int and size > 0,
          f"{label}: invalid code extent")
    return entry, entry + size


def _inside(pc, span):
    return type(pc) is int and span[0] <= pc < span[1]


def _abi_layout(abi):
    # The W29 image is the delivery ABI's child. ABI cut digests are not text hashes.
    cohorts = _cohorts(abi)
    apis, spans = {}, {}
    for op in _SETS:
        row = cohorts["child"][op]
        api = row["api"]
        _need(type(api) is int and api >= 0 and _ints_equal(api, cohorts["parent"][op]["api"]),
              f"{op}: W29 ABI operation mismatch")
        apis[op] = api
        if op in _EXTENTS:
            entry = row["implementation"]
            _need(_ints_equal(entry, cohorts["parent"][op]["implementation"]),
                  f"{op}: W29 ABI implementation mismatch")
            spans[op] = _span(entry, _EXTENTS[op], op)
    ordered = sorted(spans.values())
    _need(all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:])),
          "W29 ABI resource extents overlap")
    return apis, spans


def _code_hashes(effects, spans):
    images = {name: _read(_path(f"W30_{suffix}_CODE"))
              for name, suffix in (("shipping", "SHIPPING"), ("W29", "PARENT"), ("W30", "CHILD"))}
    parent = effects["parent"]["pre"]["code"]
    child = effects["child"]["pre"]["code"]
    base = parent["base"]
    _need(type(base) is int and base >= 0 and _ints_equal(base, child["base"]),
          "paired CODE base mismatch")
    for name, pin in (("W29", parent), ("W30", child)):
        _need(_ints_equal(len(images[name]), pin["bytes"])
              and _sha(images[name]) == _digest(pin["sha256"], "pre-run CODE"),
              f"{name}: local CODE does not match the measured image")
    result = {}
    for op, (entry, end) in spans.items():
        start, stop = entry - base, end - base
        slices = {}
        for name, raw in images.items():
            _need(0 <= start < stop <= len(raw), f"{op}: incomplete {name} implementation range")
            slices[name] = raw[start:stop]
        digests = {name: _sha(block) for name, block in slices.items()}
        _need(len(set(digests.values())) == 1 and all(b == slices["shipping"] for b in slices.values()),
              f"{op}: native implementation text differs")
        result[op] = {"code_bytes": end - entry, "code_sha256": digests, "bytes_preserved": True}
    return result


def _resource_claim(resources, spans):
    """Check the real EFFECTS resource projection; return relations and private TXcheck evidence."""
    by_side = {}
    for side in _SIDES:
        table = resources[side]
        _need(type(table) is dict and set(table) == set(_EXTENTS), "wrong resource operation set")
        stores = {}
        for op, span in spans.items():
            row, = _rows(table[op], 1, f"{op} publication")
            _need(row["in_implementation"] is True and _inside(row["pc"], span),
                  f"{op}: store not qualified inside the native implementation")
            _need(_ints_equal(4, row["width"]), f"{op}: wrong publication width")
            _digest(row["prior"], f"{op} prior")
            stores[op] = (_digest(row["input"], f"{op} input"),
                          _digest(row["stored"], f"{op} stored"), row["pc"])
        by_side[side] = stores

    equal = {}
    for op in _EXTENTS:
        incoming, stored, _ = by_side["parent"][op]
        _need((incoming, stored) == by_side["child"][op][:2], f"{op}: paired word digests disagree")
        equal[op] = incoming == stored
        _need(equal[op] == (op != "txcheck"), f"{op}: unexpected nominal input/store relation")
    return equal, tuple(by_side[side]["txcheck"] for side in _SIDES)


def _native_span(host, name):
    row = host["functions"][name]
    return _span(row["pc"], row["bytes"], "host function")


def _native_call(host, row, caller, target, kind):
    call_pc = row["call_pc"]
    _need(row["caller"] == caller and row["to"] == target and row["kind"] == kind
          and row["target_matches"] is True and _inside(call_pc, _native_span(host, caller))
          and _ints_equal(_native_span(host, target)[0], row["entry"])
          and _ints_equal(call_pc + 4, row["link"]), "host native call boundary mismatch")


def _check_pci(host, wire, apis):
    _need(host["companion_returned"] is True and host["primary_returned"] is False
          and host["endpoint_entered"] is False and host["physical"] is False,
          "PCI capture outside the assigned offline boundary")
    _need(type(wire) is dict and set(wire) == set(_SETS), "wrong nominal SET membership")
    expected = [["enter", "mt7996_pci_probe", "companion"],
                ["enter", "mt7996_pci_probe", "primary"],
                ["enter", "mt7996_mmio_probe"], ["enter", "mt76_alloc_device"],
                ["enter", "mt76_npu_init"], ["enter", "airoha_npu_get"],
                ["lookup-ret", "airoha_npu_get"], ["lookup-resume", "mt76_npu_init"],
                ["enter", _SESSION], ["enter", _MEMORY]]
    expected += [["enter", _COMMAND]] * len(_SETS) + [["inner-resume", _SESSION]]
    _need(host["events"] == expected, "PCI native entry/return order mismatch")
    calls = [row for row in host["calls"] if row["to"] in (_SESSION, _MEMORY, _COMMAND)]
    session, memory, *command_calls = _rows(calls, len(_SETS) + 2, "host native calls")
    _native_call(host, session, "mt76_npu_init", _SESSION, "BLR")
    _native_call(host, memory, _SESSION, _MEMORY, "BL")
    commands = _rows(host["commands"], len(_SETS), "PCI commands")
    frames = _rows(host["frames"], len(_SETS), "PCI frames")
    replies = set()
    for serial, (op, frame, cmd, call) in enumerate(zip(_SETS, frames, commands, command_calls), 2):
        # Several commands share a native call link. Match the ordered receipt,
        # API/serial and digests, not a purported unique link or timestamp.
        guest = wire[op]
        _need(_ints_equal(apis[op], frame["api"], guest["api"])
              and _ints_equal(serial, frame["serial"], guest["serial"])
              and _ints_equal(12, frame["bytes"])
              and _ints_equal(_SET_STATUS, frame["flags"], guest["flags"]),
              f"{op}: PCI/EFFECTS SET identity mismatch")
        for key in ("request", "reply"):
            _need(_digest(frame[key], "PCI frame") == _digest(guest[key], "EFFECTS wire"),
                  f"{op}: PCI/EFFECTS frame digest mismatch")
        reply = frame["reply"]
        _need(cmd["replied"] is True and cmd["reply"] == reply and reply not in replies,
              f"{op}: command reply not matched to its frame")
        replies.add(reply)
        _native_call(host, call, _MEMORY, _COMMAND, "BL")
        _need(_ints_equal(call["entry"], cmd["entry"])
              and _ints_equal(call["link"], cmd["link"], cmd["resume"])
              and _inside(cmd["ret"], _native_span(host, _COMMAND)) and _ints_equal(0, cmd["result"]),
              f"{op}: command native return/resume mismatch")
        status, = _rows(cmd["status"], 1, "command status")
        _need(_ints_equal(_SET_STATUS, status) and _ints_equal(0, cmd["source_reads"]),
              f"{op}: command's post-bus CPU source observation mismatch")
    inner = host["inner_return"]
    _need(_inside(inner["pc"], _native_span(host, _MEMORY))
          and _ints_equal(memory["link"], inner["link"]) and _ints_equal(0, inner["result"]),
          "init_memory native return boundary mismatch")


def _check_wait(wait, observed, api):
    _need(wait["device_retirement"] is False and wait["source_registration_observed"] is False,
          "unexpected W29 WAIT scope")
    tags = ("submit", "store", "guest-reply", "mailbox-return", "wait", "builder-read", "reply")
    for row in _cohorts(wait).values():
        pair = (_digest(row["setter_input"], "W29 WAIT input"),
                _digest(row["resident_value"], "W29 WAIT resident"))
        events = [_rows(event, 3, "W29 WAIT event")
                  for event in _rows(row["events"], len(tags), "W29 WAIT events")]
        _need(tuple(event[0] for event in events) == tags, "W29 WAIT event order mismatch")
        submit, store, guest, mailbox, delay, builder, reply = events
        # Match the serial within this historical archive, not to a W30 call.
        serial = submit[2]
        _need(_ints_equal(api, submit[1], guest[1], mailbox[1], reply[1])
              and type(serial) is int and serial >= 0 and _ints_equal(serial, reply[2])
              and _ints_equal(_SET_STATUS, mailbox[2])
              and type(delay[2]) is int and delay[2] > 0, "W29 WAIT transaction mismatch")
        _need(store[2] == pair[1] == builder[2]
              and all(pair == (incoming, stored) and _ints_equal(pc, store[1])
                      for incoming, stored, pc in observed),
              "W29 WAIT does not corroborate the TXcheck store and later builder read")


def check() -> dict:
    """Verify mounted receipts and raw CODE; return only non-payload metadata."""
    try:
        w30, w29 = _path("W30_HERE"), _path("W29_HERE")
        effects, pci = (json.loads(_read(w30 / n)) for n in ("EFFECTS.json", "PCI.json"))
        abi, wait = (json.loads(_read(w29 / n)) for n in ("ABI.json", "WAIT.json"))
        pair = _sha(_read(w30 / "PAIR.json"))
        for doc, schema in ((effects, "w30-effects/v1"), (pci, "w30-pci/v1")):
            _need(doc["pair"] == pair and doc["schema"] == schema and doc["scope"] == _SCOPE
                  and doc["physical"] is False, "W30 paired receipt identity or scope mismatch")
        delivery = _digest(abi["delivery"], "W29 delivery")
        _need(delivery == wait["delivery"] == effects["previous"] == pci["guest_previous"]
              and abi["physical"] is False and wait["physical"] is False,
              "W29 guest-delivery receipt link mismatch")
        apis, spans = _abi_layout(abi)
        guest, host = _cohorts(effects), _cohorts(pci)
        code = _code_hashes(guest, spans)
        for side in _SIDES:
            _check_pci(host[side], guest[side]["wire"], apis)
        equal, txcheck = _resource_claim({side: guest[side]["resources"] for side in _SIDES}, spans)
        _check_wait(wait, txcheck, apis["txcheck"])
    except EvidenceError:
        raise
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        raise EvidenceError("missing or malformed local checkpoint evidence") from None

    return {
        "scope": _SCOPE,
        "physical": False,
        "operations": {
            op: {**code[op], "publication_count_per_cohort": 1, "cpu_local": True,
                 "inside_implementation": True, "paired_input_and_store_digests_match": True,
                 "input_equals_stored": equal[op]}
            for op in _EXTENTS
        },
        "w29_wait": {"operation": "txcheck", "cohorts_corroborated": len(_SIDES)},
        "host_timing": {"commands_per_cohort": len(_SETS), "inner_return_and_resume": True,
                        "post_bus_cpu_source_reads_until_command_return": 0,
                        "companion_returned": True, "primary_returned": False,
                        "endpoint_entered": False},
    }
