"""Offline checker of the recorded W29/W30 reset and separate PCI receipts.

W29_HERE and W30_HERE name the local checkpoint directories (s1/s2). This
checks receipt metadata, not raw execution traces, and does not run either
producer. The shared nominal field contract in reset.py (s6) applies, but its
synthetic comparison is not the adapter for the measured BOOT schemas.
"""

import hashlib
import json
import os
import re
from pathlib import Path


class EvidenceError(ValueError):
    """Required local evidence is missing or inconsistent."""


_SIDES = ("parent", "child")
_COUNTS = {"ids": 2048, "descriptor_events": 8192, "limit_reads": 2048}
_DIGESTS = ("id_order", "descriptor_hash", "fields", "fills", "l2_hash",
            "nominal_events", "workers")
_BOOT_FLAGS = dict(fixture_producer=True, physical=False, forced_ready=False,
                   denial_cases_run=False)
_W29_RESET = "nominal-fixture-full-reset/checked-W28-W29/no-denied-requests"
_W30_RESET = "fixture-driven-nominal-only/checked-W29-W30/closed-eight-harts"
_PCI_SCOPE = "checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET"
_W29_CODE = "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713"
_W30_CODE = "6104a1fd77b253980a0f69b3ebd1cf4bff7dd159bed9c5f4d88ad906bbfa9e0d"
_W29_READS = ["w29_read_byte"] + ["w29_read_word"] * 4 + ["w29_read_byte"]
_W30_VISITS = ["w30_band_line", "w30_flag_store"] + ["w30_flag_read"] * 3
_APIS = (18, 32, 8, 23, 7, 12)
_W29_BUFFER_SCOPE = "CPU instructions in the 12-byte shared source after bus return until command caller resumes"

_PCI, _MMIO = "mt7996_pci_probe", "mt7996_mmio_probe"
_ALLOC, _NPU = "mt76_alloc_device", "mt76_npu_init"
_GET = "airoha_npu_get"
_SESSION = "airoha_npu_wlan_init_session"
_MEMORY = "airoha_npu_wlan_init_memory"
_COMMAND = "airoha_npu_wlan_cmd_with_retry"
_MODULES = {_PCI: "mt7996e.ko", _MMIO: "mt7996e.ko", _ALLOC: "mt76.ko", _NPU: "mt76.ko",
            **dict.fromkeys((_GET, _SESSION, _MEMORY, _COMMAND), "airoha_npu.ko")}
_EDGES = ((_PCI, _MMIO, "BL"), (_MMIO, _ALLOC, "BL"), (_PCI, _NPU, "BL"),
          (_NPU, _GET, "BL"), (_NPU, _SESSION, "BLR"), (_SESSION, _MEMORY, "BL")) + (
              (_MEMORY, _COMMAND, "BL"),) * 6
_ENTERED = [callee for _, callee, _ in _EDGES]
_PCI_EVENTS = ([["enter", _PCI, "companion"], ["enter", _PCI, "primary"]]
               + [["enter", name] for name in _ENTERED[:4]]
               + [["lookup-ret", _GET], ["lookup-resume", _NPU]]
               + [["enter", name] for name in _ENTERED[4:]]
               + [["inner-resume", _SESSION]])


def _need(ok, at, message):
    if not ok:
        raise EvidenceError(f"{at}: {message}")


def _object(value, at, *fields):
    _need(isinstance(value, dict), at, "expected an object")
    for field in fields:
        _need(field in value, f"{at}.{field}", "missing")
    return value


def _array(value, size, at):
    _need(isinstance(value, list) and len(value) == size, at, f"expected {size} entries")
    return value


def _same(value, expected):
    # Python's equality alone accepts False and 0 (and True and 1) as equal.
    if type(value) is not type(expected):
        return False
    if isinstance(expected, list):
        return len(value) == len(expected) and all(_same(a, b) for a, b in zip(value, expected))
    if isinstance(expected, dict):
        return value.keys() == expected.keys() and all(_same(value[k], v) for k, v in expected.items())
    return value == expected


def _expect(value, expected, at):
    _need(_same(value, expected), at, "does not match the expected metadata")


def _fields(row, at, **expected):
    _object(row, at, *expected)
    for name, value in expected.items():
        _expect(row[name], value, f"{at}.{name}")


def _digest(value, at):
    _need(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), at, "invalid SHA-256 digest")
    return value


def _uint(value, bits, at):
    _need(type(value) is int and 0 <= value < 2**bits, at, f"expected an unsigned {bits}-bit integer")
    return value


def _cohorts(doc, at):
    return _object(doc.get("cohorts"), f"{at}.cohorts", *_SIDES)


def _directory(name):
    value = os.environ.get(name)
    _need(bool(value), name, "local checkpoint directory is required")
    return Path(value)


def _read(path):
    try:
        return path.read_bytes()
    except OSError:
        raise EvidenceError(f"{path.name}: could not read required local evidence") from None


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        _need(key not in obj, "JSON", "duplicate object member")
        obj[key] = value
    return obj


def _report(path):
    raw = _read(path)
    try:
        doc = json.loads(raw, object_pairs_hook=_unique)
    except ValueError:
        raise EvidenceError(f"{path.name}: invalid report JSON") from None
    return _object(doc, path.name), hashlib.sha256(raw).hexdigest()


def _pre(row, at):
    pre = _object(row.get("pre"), at, "code", "runtime_data")
    result = {}
    for kind in ("code", "runtime_data"):
        here = f"{at}.{kind}"
        part = _object(pre[kind], here, "base", "bytes", "sha256")
        base, size = (_uint(part[k], 32, f"{here}.{k}") for k in ("base", "bytes"))
        _need(0 < size <= 2**32 - base, here, "invalid snapshot extent")
        result[kind] = (base, size, _digest(part["sha256"], f"{here}.sha256"))
    return result


def _reset(w29, w30, prior_sha, pair_sha):
    _fields(w29, "W29.BOOT", schema="w29-nominal-cold/v1", scope=_W29_RESET, **_BOOT_FLAGS)
    _fields(w30, "W30.BOOT", schema="w30-nominal-cold/v1", scope=_W30_RESET,
            previous=prior_sha, pair=pair_sha, **_BOOT_FLAGS)
    for pin in ("pair", "previous"):
        _digest(w29.get(pin), f"W29.BOOT.{pin}")

    older, current = _cohorts(w29, "W29.BOOT"), _cohorts(w30, "W30.BOOT")
    baseline = older["child"]
    at = "W29.BOOT.cohorts.child"
    reads = [[0, name] for name in _W29_READS]
    parks = [{"admission": 0, "parked": [1] * 8} for _ in range(2)]
    _fields(older["parent"], "W29.BOOT.cohorts.parent", source=[])
    _fields(baseline, at, source=reads, samples=parks, **_COUNTS)
    digests = {key: _digest(baseline.get(key), f"{at}.{key}") for key in _DIGESTS}
    terminal = _object(baseline.get("terminal"), f"{at}.terminal")
    _need(set(terminal) == {str(i) for i in range(8)}, f"{at}.terminal", "expected eight hart PCs")
    for pc in terminal.values():
        _uint(pc, 32, f"{at}.terminal")
    baseline_pre = _pre(baseline, f"{at}.pre")
    _expect(baseline_pre["code"][2], _W29_CODE, f"{at}.pre.code.sha256")

    for side in _SIDES:
        here = f"W30.BOOT.cohorts.{side}"
        visits = [] if side == "parent" else [[0, name] for name in _W30_VISITS]
        _fields(current[side], here, samples=parks, terminal=terminal, inherited_source=reads,
                source=visits, **_COUNTS, **digests)
        pre = _pre(current[side], f"{here}.pre")
        if side == "parent":
            _expect(pre, baseline_pre, f"{here}.pre")
        else:
            _expect(pre["code"][2], _W30_CODE, f"{here}.pre.code.sha256")
            for kind in pre:
                _expect(pre[kind][:2], baseline_pre[kind][:2], f"{here}.pre.{kind}.extent")

    return {
        "scope": w30["scope"], "event_producer": "fixture", **{k: w30[k] for k in _BOOT_FLAGS},
        "compared_to_w29_child": ["W30.parent", "W30.child"],
        "counts": {k: baseline[k] for k in _COUNTS}, "matched_digests": digests,
        "park_samples": [{"admission_closed": True, "harts_parked": sum(s["parked"])}
                         for s in baseline["samples"]],
        "terminal_metadata_matches": True, "w30_parent_pre_matches_w29_child": True,
        "source_owner_hart": 0, "inherited_reader_visits_per_cohort": len(reads),
        "w30_source_visits": {"parent": [], "child": list(_W30_VISITS)},
    }


def _prior_host(doc):
    at = "W29.HOST_COMPLETION"
    _fields(doc, at, schema="w29-host-completion/v1",
            scope="six-successful-provider-calls/host-side-receipt-observation",
            buffer_read_scope=_W29_BUFFER_SCOPE, includes_modeled_kernel_memcpy=False,
            new_messages=False, physical=False)
    for pin in ("provider", "delivery"):
        _digest(doc.get(pin), f"{at}.{pin}")
    replies = {}
    cohorts = _cohorts(doc, at)
    for side in _SIDES:
        here = f"{at}.cohorts.{side}"
        replies[side] = []
        for i, row in enumerate(_array(cohorts[side], 6, here)):
            there = f"{here}[{i}]"
            _fields(row, there, api=_APIS[i], phase="replied", delay_entries=10,
                    events=["bus-return", "regmap-status", "command-ret", "caller-resume"],
                    post_reply_flag_reads=[7], post_reply_source_reads=[])
            for key in ("entry", "link", "sp"):
                _uint(row.get(key), 64, f"{there}.{key}")
            ret = _array(row.get("real_return"), 4, f"{there}.real_return")
            _uint(ret[0], 64, f"{there}.real_return.pc")
            _expect(ret[1:], [row["link"], row["sp"], 0], f"{there}.real_return")
            _expect(row.get("resume"), row["link"], f"{there}.resume")
            replies[side].append(_digest(row.get("bus_reply"), f"{there}.bus_reply"))
    _expect(replies["parent"], replies["child"], f"{at}.reply_digests")
    return replies["child"]


def _site(address, function, at):
    _uint(address, 64, at)
    _need(address % 4 == 0 and function["pc"] <= address <= function["pc"] + function["bytes"] - 4,
          at, "not an instruction site within the recorded host symbol")


def _compiled_calls(row, at):
    functions = _object(row.get("functions"), f"{at}.functions", *_MODULES)
    pins = _object(row.get("module_pins"), f"{at}.module_pins", "mt76-connac-lib.ko", *_MODULES.values())
    for module in set(_MODULES.values()) | {"mt76-connac-lib.ko"}:
        _digest(pins[module], f"{at}.module_pins.{module}")
    for name, module in _MODULES.items():
        here = f"{at}.functions.{name}"
        fn = functions[name]
        _fields(fn, here, module=module, module_sha256=pins[module])
        pc, size = (_uint(fn.get(k), 64, f"{here}.{k}") for k in ("pc", "bytes"))
        _need(pc % 4 == 0 and size >= 4 and size % 4 == 0 and pc + size <= 2**64,
              here, "invalid host function extent")
        for key in ("elf", "sha256"):
            _digest(fn.get(key), f"{here}.{key}")
    calls = _array(row.get("calls"), len(_EDGES), f"{at}.calls")
    for i, (call, (caller, callee, kind)) in enumerate(zip(calls, _EDGES)):
        here = f"{at}.calls[{i}]"
        _fields(call, here, caller=caller, to=callee, kind=kind,
                entry=functions[callee]["pc"], target_matches=True)
        pc = call.get("call_pc")
        _site(pc, functions[caller], f"{here}.call_pc")
        _expect(call.get("link"), pc + 4, f"{here}.link")
        _site(call["link"], functions[caller], f"{here}.link")
        word = _uint(call.get("word"), 32, f"{here}.word")
        if kind == "BL":
            imm = word & 0x03FFFFFF
            signed = imm - (1 << 26) if imm & (1 << 25) else imm
            _need(word >> 26 == 0b100101 and pc + 4 * signed == call["entry"],
                  here, "BL word disagrees with the callee entry")
        else:
            # The dynamic target is attested by entry and target_matches, not decoded from BLR.
            _need(word & 0xFFFFFC1F == 0xD63F0000, here, "not a BLR instruction word")
    links = [call["link"] for call in calls[6:]]
    _need(len(set(links)) == 3 and links[1:5] == [links[1]] * 4,
          f"{at}.calls", "expected four middle calls at the same loop link")
    return functions, pins, calls


def _pci_cohort(row, at, prior_replies):
    _fields(row, at, physical=False, zero_radio_before_pci=True, companion_returned=True,
            primary_returned=False, endpoint_entered=False, events=_PCI_EVENTS,
            trace=[_PCI, _PCI] + _ENTERED)
    functions, pins, calls = _compiled_calls(row, at)

    lookup = row.get("lookup_return")
    _fields(lookup, f"{at}.lookup_return", link=calls[3]["link"], object="published-provider")
    _site(lookup.get("pc"), functions[_GET], f"{at}.lookup_return.pc")
    field, = _array(row.get("platform_field"), 1, f"{at}.platform_field")
    _fields(field, f"{at}.platform_field[0]", owner=_GET, object=lookup["object"], width=8)
    _site(field.get("pc"), functions[_GET], f"{at}.platform_field[0].pc")
    services = _array(row.get("services"), 3, f"{at}.services")
    for i, (service, (name, result)) in enumerate(zip(services, (
        ("__of_parse_phandle_with_args", "success"), ("of_find_device_by_node", "object"),
        ("device_link_add", "object"),
    ))):
        here = f"{at}.services[{i}]"
        _fields(service, here, service=name, result=result, returned=True)
        _site(service.get("link"), functions[_GET], f"{here}.link")
    writes = _array(row.get("radio_object_writes"), 2, f"{at}.radio_object_writes")
    for i, write in enumerate(writes):
        here = f"{at}.radio_object_writes[{i}]"
        _fields(write, here, owner=_ALLOC, identity="primary-device", width=8)
        _site(write.get("pc"), functions[_ALLOC], f"{here}.pc")
    _need(writes[0]["pc"] != writes[1]["pc"], f"{at}.radio_object_writes", "expected distinct sites")

    discovery, = _array(row.get("discovery"), 1, f"{at}.discovery")
    _fields(discovery, f"{at}.discovery[0]", serial=1)
    for key in ("reply", "request"):
        _digest(discovery.get(key), f"{at}.discovery[0].{key}")
    commands = _array(row.get("commands"), 6, f"{at}.commands")
    frames = _array(row.get("frames"), 6, f"{at}.frames")
    for i, (command, frame, call) in enumerate(zip(commands, frames, calls[6:])):
        here, wire = f"{at}.commands[{i}]", f"{at}.frames[{i}]"
        _fields(frame, wire, serial=i + 2, api=_APIS[i], bytes=12, flags=7,
                header=17 if i == 0 else 16, request=prior_replies[i], reply=prior_replies[i])
        _fields(command, here, entry=call["entry"], link=call["link"], resume=call["link"],
                delays=10, status=[7], source_reads=0, replied=True, reply=frame["reply"], result=0)
        _site(command.get("ret"), functions[_COMMAND], f"{here}.ret")
        _uint(command.get("sp"), 64, f"{here}.sp")  # Not the stack from W29.HOST_COMPLETION.
    inner = row.get("inner_return")
    _fields(inner, f"{at}.inner_return", link=calls[5]["link"], result=0)
    _site(inner.get("pc"), functions[_MEMORY], f"{at}.inner_return.pc")
    return functions, pins, calls


def check() -> dict:
    """Validate the local reports without falling back to synthetic evidence."""
    w29, w30 = _directory("W29_HERE"), _directory("W30_HERE")
    old_boot, boot_sha = _report(w29 / "BOOT.json")
    new_boot, _ = _report(w30 / "BOOT.json")
    pair_sha = hashlib.sha256(_read(w30 / "PAIR.json")).hexdigest()
    reset = _reset(old_boot, new_boot, boot_sha, pair_sha)

    old_host, _ = _report(w29 / "HOST_COMPLETION.json")
    prior_replies = _prior_host(old_host)
    pci, _ = _report(w30 / "PCI.json")
    # These are the W29 provider/delivery references, not the digest of HOST_COMPLETION.
    _fields(pci, "W30.PCI", schema="w30-pci/v1", scope=_PCI_SCOPE, physical=False,
            pair=pair_sha, previous=old_host["provider"], guest_previous=old_host["delivery"])
    cohorts = _cohorts(pci, "W30.PCI")
    parent, child = (_pci_cohort(cohorts[s], f"W30.PCI.cohorts.{s}", prior_replies) for s in _SIDES)
    for name, a, b in zip(("functions", "module_pins", "calls"), parent, child):
        _expect(b, a, f"W30.PCI.cohorts.child.{name}")

    return {
        "claim": ("Nominal fixture reset results match the checked W29 child. Separately, both "
                  "emulated PCI runs follow the compiled host caller through native init_memory "
                  "return and init_session resume."),
        "separate_runs": True,
        "nominal_reset": reset,
        "separate_w29_host_completion": {
            "scope": old_host["scope"], "calls_per_cohort": len(prior_replies),
            "buffer_read_scope": old_host["buffer_read_scope"],
            "includes_modeled_kernel_memcpy": old_host["includes_modeled_kernel_memcpy"],
            "cpu_shared_source_reads_in_scope": 0,
        },
        "separate_w30_pci": {
            "scope": pci["scope"], "outer_entry": _PCI, "compiled_call_records_match": True,
            "entry_order": list(cohorts["child"]["trace"]),
            "companion_returned": True, "primary_returned": False, "endpoint_entered": False,
            "physical": pci["physical"], "modeled_lookup_service_returns": 3,
            "native_lookup_return": True,
            "inner_return": {"from": _MEMORY, "resumed_in": _SESSION, "result": 0},
            "sets_completed_per_cohort": len(prior_replies), "middle_set_link_shared": True,
            "post_bus_regmap_status": [7], "cpu_shared_source_reads_in_scope": 0,
            "source_read_scope": "CPU reads of the 12-byte shared source after bus return until each "
                                 "command returns; excludes modeled kernel copying and other intervals",
        },
        "not_evidence_for": ["continuous closed admission outside the two park samples",
                             "denial cases", "primary PCI completion", "endpoint activation",
                             "physical delivery", "reply-payload consumption"],
    }


if __name__ == "__main__":
    try:
        print(json.dumps(check(), indent=2, sort_keys=True))
    except EvidenceError as exc:
        raise SystemExit(f"actual evidence: {exc}") from None
