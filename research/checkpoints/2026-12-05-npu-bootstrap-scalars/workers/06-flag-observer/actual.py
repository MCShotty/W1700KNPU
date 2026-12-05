"""Read-only validation of the native role-06 W30 reports in W30_HERE.

EFFECTS is an ordered cut/access report, not the full projection accepted by
access.py. In particular, this checker does not reconstruct payload loads,
branch operands, or guest wrapper returns. SCALAR_CASES is a separate run.
"""

from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path


class EvidenceError(ValueError):
    """Missing, malformed, or contradictory measured metadata."""


_SIDES = ("parent", "child")  # W29 child image, W30 child image, respectively
_SCOPE = "checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET"
_NATIVE = {
    "band": (0x8400DCC2, "band_line"),
    "store": (0x8400DAD4, "flag_store"),
    "first": (0x8400DAE0, "flag_read"),
    "second": (0x8400DB0A, "flag_read"),
    "third": (0x8400DB0E, "flag_read"),
}
_FLAG_STEPS = (("store", "write"), ("first", "read"),
               ("second", "read"), ("third", "read"))
_ORDER = [
    "before:band", "after:band", "diagnostic:band0",
    "before:store", "write:store", "after:store",
    "before:first", "read:first", "after:first", "diagnostic:force",
    "before:second", "read:second", "after:second",
    "before:third", "read:third", "after:third",
]
_SETS = (("band0", 18), ("txcheck", 32), ("pkt", 8), ("txpkt", 23),
         ("ba", 7), ("force", 12))
_PROBE = "mt7996_pci_probe"
_INIT = "mt76_npu_init"
_GET = "airoha_npu_get"
_SESSION = "airoha_npu_wlan_init_session"
_MEMORY = "airoha_npu_wlan_init_memory"
_RETRY = "airoha_npu_wlan_cmd_with_retry"
_CALLS = (
    (_PROBE, "mt7996_mmio_probe", "BL"),
    ("mt7996_mmio_probe", "mt76_alloc_device", "BL"),
    (_PROBE, _INIT, "BL"),
    (_INIT, _GET, "BL"),
    (_INIT, _SESSION, "BLR"),
    (_SESSION, _MEMORY, "BL"),
) + ((_MEMORY, _RETRY, "BL"),) * len(_SETS)
_PROGRAM = (("band0", 0), ("force", 0), ("force", 1),
            ("band0", 1), ("force", 1), ("force", 0))


def _need(condition, where):
    if not condition:
        raise EvidenceError(where)


def _same(got, expected):
    if type(got) is not type(expected):
        return False
    if type(expected) is list:
        return len(got) == len(expected) and all(
            _same(a, b) for a, b in zip(got, expected))
    if type(expected) is dict:
        return got.keys() == expected.keys() and all(
            _same(got[k], expected[k]) for k in expected)
    return got == expected


def _expect(got, expected, where):
    _need(_same(got, expected), f"{where}: unexpected metadata")


def _fields(record, where, **expected):
    _need(type(record) is dict, f"{where}: expected an object")
    for name, value in expected.items():
        _need(name in record, f"{where}.{name}: missing field")
        _expect(record[name], value, f"{where}.{name}")


def _rows(value, count, where):
    _need(type(value) is list and len(value) == count,
          f"{where}: expected {count} recorded rows")
    return value


def _digest(value, where):
    _need(type(value) is str and len(value) == 64 and
          all(c in "0123456789abcdef" for c in value),
          f"{where}: expected a SHA-256 reference")
    return value


def _inside(span, pc, width):
    start, size = span["pc"], span["bytes"]
    return (type(start) is int and type(size) is int and type(pc) is int
            and 0 < start <= pc and pc + width <= start + size)


def _unique_object(pairs):
    result = dict(pairs)
    _need(len(result) == len(pairs), "duplicate member in receipt JSON")
    return result


def _read(root, name):
    try:
        raw = (root / name).read_bytes()
        obj = json.loads(raw, object_pairs_hook=_unique_object)
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise EvidenceError(f"{name}: missing or unreadable local receipt") from None
    _need(type(obj) is dict, f"{name}: expected a receipt object")
    return raw, obj


def _load_bundle():
    directory = os.environ.get("W30_HERE")
    _need(bool(directory), "W30_HERE is required")
    root = Path(directory)
    raw, pair = _read(root, "PAIR.json")
    pair_id = sha256(raw).hexdigest()
    _fields(pair, "PAIR", physical=False, production_selected=False)
    reports = []
    for name, schema in (("PCI", "w30-pci/v1"),
                         ("EFFECTS", "w30-effects/v1"),
                         ("SCALAR_CASES", "w30-isolated-boolean/v1")):
        _, report = _read(root, name + ".json")
        _fields(report, name, pair=pair_id, schema=schema, physical=False)
        _need(type(report.get("cohorts")) is dict and
              set(report["cohorts"]) == set(_SIDES), f"{name}: cohort set")
        reports.append(report)
    pci, effects, cases = reports
    # These are predecessor references, not re-validation of W29 receipt bodies.
    previous_guest = _digest(effects.get("previous"), "EFFECTS.previous")
    _digest(pci.get("previous"), "PCI.previous")
    _fields(effects, "EFFECTS", scope=_SCOPE)
    _fields(pci, "PCI", scope=_SCOPE, guest_previous=previous_guest)
    return pair, pci, effects, cases


def _layout(pair):
    build = pair["build"]
    symbols = build["symbols"]
    pcs = {side: [] for side in _SIDES}
    route_rows = []
    for site, (native, leaf) in _NATIVE.items():
        at = "PAIR." + site
        _fields(build["replacement_sites"][site], at, pc=native,
                leaf=leaf, resume=native + 4)
        symbol = symbols["w30_" + leaf]
        route = symbols[f"w30_{site}_route"]
        entry, route_entry = symbol["pc"], route["pc"]
        _need(_inside(build["sections"][".sc_text"], entry, 4) and entry % 2 == 0,
              at + ": C entry outside linked text")
        _need(_inside(build["sections"][".sc_routes"], route_entry, 22)
              and route_entry % 2 == 0, at + ": invalid route span")
        # The recorded route return links are twenty bytes into their routes.
        link = route_entry + 20
        _need(_inside(route, link, 2), at + ": route link outside its symbol")
        route_rows.append([site, leaf, entry, link])
        if site != "band":
            # SCOPE: the W30 byte memory instruction is four bytes into the leaf.
            _need(_inside(symbol, entry + 4, 4), at + ": access outside its C symbol")
            pcs["parent"].append(native)
            pcs["child"].append(entry + 4)
    _need(len({row[3] for row in route_rows}) == len(route_rows),
          "PAIR: aliased route links")
    _need(pcs["child"][0] != pcs["child"][1], "PAIR: aliased C store and load")
    return pcs, route_rows


def _provider(host, wire, where):
    _fields(host, where, physical=False, zero_radio_before_pci=True,
            companion_returned=True, primary_returned=False, endpoint_entered=False)
    events = [["enter", _PROBE, tag] for tag in ("companion", "primary")]
    events += [["enter", to] for _, to, _ in _CALLS[:4]]
    events += [["lookup-ret", _GET], ["lookup-resume", _INIT]]
    events += [["enter", to] for _, to, _ in _CALLS[4:]]
    events += [["inner-resume", _SESSION]]
    _expect(host["events"], events, where + ".events")
    _expect(host["trace"], [e[1] for e in events if e[0] == "enter"], where + ".trace")
    fn = host["functions"]
    calls = _rows(host["calls"], len(_CALLS), where + ".calls")
    for i, (call, (caller, to, kind)) in enumerate(zip(calls, _CALLS)):
        at = f"{where}.calls[{i}]"
        pc, entry = call["call_pc"], fn[to]["pc"]
        _need(_inside(fn[caller], pc, 4) and pc % 4 == 0 and
              _inside(fn[to], entry, 4) and entry % 4 == 0, at + ": bad call PCs")
        _fields(call, at, caller=caller, to=to, kind=kind, target_matches=True,
                entry=entry, link=pc + 4)
        word = call["word"]
        _need(type(word) is int and 0 <= word < 2**32, at + ": bad call word")
        if kind == "BL":
            imm = word & 0x03FFFFFF
            delta = ((imm ^ 0x02000000) - 0x02000000) * 4
            _need(word >> 26 == 0b100101 and pc + delta == entry, at + ": BL target")
        else:
            _need(word & 0xFFFFFC1F == 0xD63F0000, at + ": not a BLR")

    lookup = host["lookup_return"]
    _fields(lookup, where + ".lookup_return", object="published-provider",
            link=calls[3]["link"])
    _need(_inside(fn[_GET], lookup["pc"], 4), where + ": lookup return outside get")
    [field] = _rows(host["platform_field"], 1, where + ".platform_field")
    _fields(field, where + ".platform_field", object="published-provider",
            owner=_GET, width=8)
    _need(_inside(fn[_GET], field["pc"], 4), where + ": provider field outside get")
    services = (("__of_parse_phandle_with_args", "success"),
                ("of_find_device_by_node", "object"), ("device_link_add", "object"))
    for row, (service, result) in zip(_rows(host["services"], 3, where + ".services"), services):
        _fields(row, where + ".services", service=service, result=result, returned=True)
        _need(_inside(fn[_GET], row["link"], 2), where + ": service link outside get")

    inner = host["inner_return"]
    _fields(inner, where + ".inner_return", link=calls[5]["link"], result=0)
    _need(_inside(fn[_MEMORY], inner["pc"], 4), where + ": return outside init_memory")
    command_calls = calls[6:]
    links = [c["link"] for c in command_calls]
    _need(len(set(links)) == 3 and links[1:5] == [links[1]] * 4,
          where + ": incorrect SET loop links")
    commands = _rows(host["commands"], len(_SETS), where + ".commands")
    frames = _rows(host["frames"], len(_SETS), where + ".frames")
    _need(type(wire) is dict and set(wire) == {name for name, _ in _SETS},
          where + ": wrong EFFECTS wire set")
    for serial, ((name, api), call, cmd, frame) in enumerate(
            zip(_SETS, command_calls, commands, frames), start=2):
        at = where + "." + name
        _fields(frame, at + ".frame", api=api, serial=serial, bytes=12, flags=7,
                header=17 if name == "band0" else 16)
        reply = _digest(frame["reply"], at + ".reply")
        _fields(frame, at + ".frame", request=reply)
        # Join this invocation on the captured wire metadata, not on a guessed payload.
        _fields(wire[name], at + ".wire", api=api, flags=7, serial=serial,
                request=frame["request"], reply=reply)
        _fields(cmd, at + ".command", entry=call["entry"], link=call["link"],
                resume=call["link"], status=[7], result=0, replied=True,
                source_reads=0, reply=reply)
        _need(_inside(fn[_RETRY], cmd["ret"], 4), at + ": RET outside command")
    return {"completed_sets": len(commands), "init_memory_resumed": True,
            "primary_returned": host["primary_returned"]}


def _accesses(rows, pcs, before, value, where, *, nominal=False):
    counts = {"write": 0, "read": 0}
    for row, (site, op), pc in zip(_rows(rows, 4, where), _FLAG_STEPS, pcs):
        expected = dict(op=op, pc=pc, prior=before if op == "write" else value, value=value)
        if nominal:
            expected.update(site=site, width=1)
        _fields(row, f"{where}.{site}", **expected)
        counts[row["op"]] += 1
    return counts


def _notice(which, value):
    if which == "band0":
        return dict(format="%s L%d not support on eagle\n", line=9003,
                    argument="wifi_mail_set_wait_npu_band0_on_cpu_wrapper")
    return dict(format="isForceToCpu=%s\n", line=None,
                argument="true" if value == 1 else "false",
                link=_NATIVE["second"][0])


def _nominal(guest, pcs, expected_routes, where):
    # Both the order markers and the access rows are native, measured fields.
    _expect(guest["order"], _ORDER, where + ".order")
    counts = _accesses(guest["flag"], pcs, 0, 0, where + ".flag", nominal=True)
    routes = guest["routes"]
    _expect(routes, expected_routes, where + ".routes")
    calls = dict.fromkeys((leaf for _, leaf in _NATIVE.values()), 0)
    for _, leaf, _, _ in routes:
        calls[leaf] += 1
    for name, pc, tail, extra in (("band0", 0x8400DCD6, True, {"link": 2214657940}),
                                   ("force", 0x8400DB06, False, {})):
        at = where + ".diagnostics." + name
        [diag] = _rows(guest["diagnostics"][name], 1, at)
        _fields(diag, at, **_notice(name, 0), **extra, pc=pc, tail=tail,
                sink=0x840048F4, backend="modeled-logger")
        _expect(diag["resumed"], diag["link"], at + ".resumed")
    return {"flag_writes": counts["write"], "flag_reads": counts["read"],
            "stable_captured_zero": True, "direct_c_calls": calls}


def _standalone(report, pcs):
    _fields(report, "SCALAR_CASES", programs_per_image=3, calls_per_program=6,
            field_writes_between_calls=False, mailbox=False, device=False,
            physical=False, modeled_diagnostic=True)
    results, seeds = {}, {}
    for side in _SIDES:
        at = "SCALAR_CASES." + side
        programs = _rows(report["cohorts"][side], 3, at)
        seeds[side] = {}
        coverage, totals = set(), Counter()
        for i, program in enumerate(programs):
            name = f"{at}.program[{i}]"
            before, seed = program["initial"], program["seed"]
            _need(type(before) is int and before in (0, 1), name + ": non-Boolean initial")
            _need(type(seed) is int and seed not in seeds[side], name + ": invalid/duplicate seed")
            seeds[side][seed] = before
            for j, (row, (function, value)) in enumerate(zip(
                    _rows(program["rows"], len(_PROGRAM), name), _PROGRAM)):
                where = f"{name}.call[{j}]"
                after = value if function == "force" else before
                _fields(row, where, function=function, value=value, before=before, after=after)
                _fields(row["notice"], where + ".notice", **_notice(function, value))
                link = row["notice"]["link"]
                _need(type(link) is int and 0 < link < 2**32 and link % 2 == 0,
                      where + ": invalid notice link")
                _digest(row["registers"], where + ".registers")
                stack = row["private_stack_bytes"]
                _need(type(stack) is int and stack >= 0, where + ": invalid stack metadata")
                if function == "band0":
                    _expect(row["accesses"], [], where + ".accesses")
                else:
                    counts = _accesses(row["accesses"], pcs[side], before, value,
                                       where + ".accesses")
                    coverage.add((before, value))
                    totals["force_calls"] += 1
                    totals["flag_writes"] += counts["write"]
                    totals["flag_reads"] += counts["read"]
                    totals["unchanged_force_calls"] += before == after
                    totals["force_one_calls"] += value == 1
                before = row["after"]
                totals["completed_calls"] += 1
            totals["completed_programs"] += 1
        _need(coverage == {(0, 0), (0, 1), (1, 1), (1, 0)}, at + ": incomplete Boolean coverage")
        results[side] = dict(totals)
    _expect(seeds["child"], seeds["parent"], "SCALAR_CASES: matched program seeds/initials")
    return results


def _altered_read_control(flag, pcs):
    # Copy just the measured row metadata. All other rows still describe zero.
    altered = [dict(row) for row in flag]
    altered[2]["value"] = 1
    at = "control.flag"
    try:
        _accesses(altered, pcs, 0, 0, at, nominal=True)
    except EvidenceError as exc:
        _need(str(exc) == at + ".second.value: unexpected metadata",
              "altered read control failed for the wrong reason")
    else:
        raise EvidenceError("altered read control was accepted")


def check() -> dict:
    """Check required local evidence; return only scope, counts and verdicts."""
    try:
        pair, pci, effects, cases = _load_bundle()
        pcs, route_rows = _layout(pair)
        guests = effects["cohorts"]
        _expect(guests["child"]["wire"], guests["parent"]["wire"], "paired SET wire metadata")
        provider = {}
        for side in _SIDES:
            guest = guests[side]
            pin = "parent_code" if side == "parent" else "code"
            code = _digest(pair["build"][pin], "PAIR.build." + pin)
            _fields(guest["pre"]["code"], "EFFECTS." + side + ".pre.code", sha256=code)
            provider[side] = _provider(pci["cohorts"][side], guest["wire"], "PCI." + side)
            provider[side].update(_nominal(guest, pcs[side],
                                          route_rows if side == "child" else [],
                                          "EFFECTS." + side))
        standalone = _standalone(cases, pcs)
        _altered_read_control(guests["child"]["flag"], pcs["child"])
    except (IndexError, KeyError, TypeError, OverflowError):
        raise EvidenceError("missing or malformed required receipt metadata") from None
    return {"scope": _SCOPE, "provider": provider, "standalone_boolean": standalone,
            "altered_read_metadata_rejected": True}
