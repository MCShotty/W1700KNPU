"""Read-only verification of the W30 diagnostic receipts. No capture or replay."""

import hashlib
import json
import os
from pathlib import Path


class EvidenceMismatch(ValueError):
    """Local evidence is missing or does not support the scoped claim."""


_SIDES = ("parent", "child")
_SCOPE = "checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET"
_BASE = 0x84000000
_SINK = 0x840048F4
_BAND_PC = 0x8400DCD6
_FORCE_PC = 0x8400DB06
_FORCE_LINK = _FORCE_PC + 4
_ISOLATED_BAND_LINK = 0x86000000  # Isolated notice link, not a PCI wrapper RA.
# Native implementation entry, extent, outgoing transfer, JAL rd, caller RA.
_NATIVE = {
    "band0": (0x8400DCC0, 26, _BAND_PC, 0, 0x8400FF94),
    "force": (0x8400DACE, 100, _FORCE_PC, 1, 0x8400FF18),
}
_SITES = (
    ("band", 0x8400DCC2, "band_line"),
    ("store", 0x8400DAD4, "flag_store"),
    ("first", 0x8400DAE0, "flag_read"),
    ("second", _FORCE_LINK, "flag_read"),
    ("third", 0x8400DB0E, "flag_read"),
)
_ORDER = [
    "before:band", "after:band", "diagnostic:band0",
    "before:store", "write:store", "after:store",
    "before:first", "read:first", "after:first", "diagnostic:force",
    "before:second", "read:second", "after:second",
    "before:third", "read:third", "after:third",
]
_PROGRAM = (("band0", 0), ("force", 0), ("force", 1),
            ("band0", 1), ("force", 1), ("force", 0))


def _require(condition, label):
    if not condition:
        raise EvidenceMismatch(label)


def _matches(observed, expected):
    if type(observed) is not type(expected):
        return False  # In particular, False is not an observed integer zero.
    if isinstance(expected, dict):
        return observed.keys() == expected.keys() and all(
            _matches(observed[key], value) for key, value in expected.items())
    if isinstance(expected, list):
        return len(observed) == len(expected) and all(
            _matches(a, b) for a, b in zip(observed, expected))
    return observed == expected


def _expect(observed, expected, label):
    _require(_matches(observed, expected), label)


def _read(env, name=None):
    root = os.environ.get(env)
    _require(bool(root), f"{env}: missing local input")
    path = Path(root) if name is None else Path(root) / name
    try:
        return path.read_bytes()
    except (OSError, ValueError):
        raise EvidenceMismatch(f"{env}: unreadable local input") from None


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _unique_object(items):
    obj = dict(items)
    _require(len(obj) == len(items), "duplicate receipt field")
    return obj


def _json(raw):
    try:
        obj = json.loads(raw, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise EvidenceMismatch("invalid local JSON receipt") from None
    _require(type(obj) is dict, "expected a JSON receipt object")
    return obj


def _cohorts(report):
    cohorts = report["cohorts"]
    _require(type(cohorts) is dict and cohorts.keys() == set(_SIDES),
             "expected both receipt cohorts")
    return cohorts


def _span(code, pc, size):
    off = pc - _BASE
    _require(0 <= off <= len(code) - size, "native text outside CODE")
    return code[off:off + size]


def _check_outgoing(build, effects):
    code = {}
    for side, env, pin in (("parent", "W30_PARENT_CODE", "parent_code"),
                           ("child", "W30_CHILD_CODE", "code")):
        raw = code[side] = _read(env)
        sha = _digest(raw)
        _expect(sha, build[pin], "CODE build pin")
        _expect(effects[side]["pre"]["code"],
                {"base": _BASE, "bytes": len(raw), "sha256": sha}, "observed pre-CODE pin")

    for name, (entry, size, pc, rd, _) in _NATIVE.items():
        original = _span(code["parent"], entry, size)
        candidate = _span(code["child"], entry, size)
        _expect(_digest(original), build["original"][name], "original setter extent")
        _expect(build["sections"][".sc_" + name],
                {"pc": entry, "bytes": size, "sha256": _digest(candidate)}, "candidate setter extent")
        outgoing = _span(code["parent"], pc, 4)
        _expect(_span(code["child"], pc, 4), outgoing, "original outgoing instruction preserved")
        word = int.from_bytes(outgoing, "little")
        _expect(word & 0xFFF, 0x6F | (rd << 7), "outgoing JAL opcode and destination register")
        imm = (((word >> 31) & 1) << 20 | ((word >> 21) & 0x3FF) << 1 |
               ((word >> 20) & 1) << 11 | ((word >> 12) & 0xFF) << 12)
        _expect(pc + (imm - (1 << 21) if imm & (1 << 20) else imm), _SINK,
                "outgoing JAL target")


def _access_layout(build, effects):
    pcs = {side: [] for side in _SIDES}
    routes = []
    for site, original_pc, leaf in _SITES:
        _expect(build["replacement_sites"][site],
                {"leaf": leaf, "pc": original_pc, "resume": original_pc + 4},
                "native replacement site")
        leaf_pc = build["symbols"]["w30_" + leaf]["pc"]
        route_pc = build["symbols"]["w30_" + site + "_route"]["pc"]
        _require(type(leaf_pc) is int and type(route_pc) is int, "route symbol PC")
        # Recorded leaf return links are inside the adapters, not the rejoin PCs.
        routes.append([site, leaf, leaf_pc, route_pc + 20])
        if site != "band":
            pcs["parent"].append(original_pc)
            pcs["child"].append(leaf_pc + 4)  # Scoped C load/store instruction.
    _expect(effects["parent"]["routes"], [], "original cohort has no scalar routes")
    _expect(effects["child"]["routes"], routes, "observed candidate routes and leaf return links")
    return pcs


def _notice(function, value, link):
    if function == "band0":
        return {"format": "%s L%d not support on eagle\n",
                "argument": "wifi_mail_set_wait_npu_band0_on_cpu_wrapper",
                "line": 9003, "link": link}
    return {"format": "isForceToCpu=%s\n", "argument": ("false", "true")[value],
            "line": None, "link": link}


def _accesses(pcs, prior, value):
    return [{"op": "read" if i else "write", "pc": pc,
             "prior": value if i else prior, "value": value} for i, pc in enumerate(pcs)]


def _check_pci_effects(effects, pcs, abi_child):
    # W29 ABI supplies historical caller anchors, not W30 observations.
    for name, (entry, _, _, _, caller) in _NATIVE.items():
        _expect(abi_child[name]["implementation"], entry, "W29 implementation anchor")
        _expect(abi_child[name]["implementation_ra"], caller, "W29 caller anchor")

    for side in _SIDES:
        record = effects[side]
        band_caller = abi_child["band0"]["implementation_ra"]
        force_caller = abi_child["force"]["implementation_ra"]
        for site, ra in (("band", band_caller), ("store", force_caller),
                         ("first", force_caller), ("second", _FORCE_LINK),
                         ("third", _FORCE_LINK)):
            for cut in ("before", "after"):
                _expect(record["sites"][site][cut]["ra"], ra, "observed site RA")

        # Pre-transfer literal arguments; require both observed fields independently.
        # No fabricated return event, post-logger input, or wrapper-completion cut.
        _expect(record["diagnostics"], {
            "band0": [dict(_notice("band0", 0, band_caller), pc=_BAND_PC, sink=_SINK,
                           tail=True, resumed=band_caller, backend="modeled-logger")],
            "force": [dict(_notice("force", 0, _FORCE_LINK), pc=_FORCE_PC, sink=_SINK,
                           tail=False, resumed=_FORCE_LINK, backend="modeled-logger")],
        }, "actual PCI diagnostics: literals, transfer, link and observed resume")

        _expect(record["flag"], [dict(access, site=site, width=1)
                for access, (site, _, _) in zip(_accesses(pcs[side], 0, 0), _SITES[1:])],
                "actual PCI zero-byte store and three site-attributed reads")
        # A resume at the second site does not itself establish the second read.
        _expect(record["order"], _ORDER, "actual PCI read/log order")


def _check_scalar_program(program, pcs):
    state = program["initial"]
    _require(type(state) is int and state in (0, 1), "isolated initial Boolean byte")
    rows = program["rows"]
    _require(type(rows) is list and len(rows) == len(_PROGRAM), "isolated six-call program")
    seen = set()
    for row, (function, value) in zip(rows, _PROGRAM):
        _expect(row["function"], function, "isolated function order")
        _expect(row["value"], value, "isolated Boolean input")
        _expect(row["before"], state, "isolated state continuity")
        if function == "band0":
            _expect(row["accesses"], [], "isolated band0 leaves flag alone")
            link = _ISOLATED_BAND_LINK
        else:
            _expect(row["accesses"], _accesses(pcs, state, value), "isolated force accesses")
            state, link = value, _FORCE_LINK
        _expect(row["after"], state, "isolated post-call byte")
        _expect(row["notice"], _notice(function, value, link), f"isolated {function} literal notice")
        if function == "force":
            seen.add(row["notice"]["argument"])
    _require(seen == {"false", "true"}, "isolated coverage requires both branches")
    return sorted(seen)


def _check_isolated(report, pcs):
    for field, expected in {"mailbox": False, "device": False,
                            "field_writes_between_calls": False, "modeled_diagnostic": True,
                            "programs_per_image": 3, "calls_per_program": 6}.items():
        _expect(report[field], expected, "isolated scope: " + field)
    cohorts = _cohorts(report)
    controls = {}
    coverage = {}
    for side in _SIDES:
        programs = cohorts[side]
        _require(type(programs) is list and len(programs) == 3, "three isolated programs per image")
        seeds = [program["seed"] for program in programs]
        _require(all(type(seed) is int for seed in seeds) and len(set(seeds)) == 3,
                 "distinct isolated program seeds")
        controls[side] = [(p["seed"], p["initial"]) for p in programs]
        branches = set()
        for program in programs:
            branches.update(_check_scalar_program(program, pcs[side]))
        coverage[side] = sorted(branches)
    _expect(controls["parent"], controls["child"], "matched isolated program controls")
    return coverage


def check() -> dict:
    """Validate mounted receipts; return semantics only, never trace data."""
    try:
        raw_pair = _read("W30_HERE", "PAIR.json")
        pair = _json(raw_pair)
        pair_sha = _digest(raw_pair)
        pci, effects, isolated = (
            _json(_read("W30_HERE", name)) for name in
            ("PCI.json", "EFFECTS.json", "SCALAR_CASES.json"))
        for report, schema in ((pci, "w30-pci/v1"), (effects, "w30-effects/v1"),
                               (isolated, "w30-isolated-boolean/v1")):
            _expect(report["schema"], schema, "W30 report schema")
            _expect(report["pair"], pair_sha, "W30 raw PAIR receipt digest")
        for report in (pci, effects):
            _expect(report["scope"], _SCOPE, "paired PCI scope")
        for report in (pair, effects, isolated):
            _expect(report["physical"], False, "nonphysical receipt")

        # PCI's inner host return is its own boundary. It is not a guest log
        # resume, a guest implementation return, or an outer primary return.
        for host in _cohorts(pci).values():
            inner = host["inner_return"]
            _require(all(type(inner[key]) is int for key in ("pc", "link", "result")),
                     "missing native inner-return receipt")

        observed = _cohorts(effects)
        build = pair["build"]
        _check_outgoing(build, observed)
        pcs = _access_layout(build, observed)
        abi_child = _json(_read("W29_HERE", "ABI.json"))["cohorts"]["child"]
        _check_pci_effects(observed, pcs, abi_child)
        coverage = _check_isolated(isolated, pcs)
    except (KeyError, IndexError, TypeError):
        raise EvidenceMismatch("missing or malformed scoped receipt field") from None

    return {
        "nominal_pci": {
            "cohorts": list(_SIDES),
            "backend": "modeled-logger",
            "band0": {"transfer": "tail", "link_and_resume": "original_caller", "line": 9003},
            "force": {"transfer": "nested_call", "link_and_resume": "native_continuation",
                      "argument": "false", "log_between_reads": [1, 2], "reads": 3},
        },
        "isolated_cpu": {"programs_per_image": 3, "calls_per_program": 6,
                         "force_arguments": coverage, "mailbox": False},
        "logger_output_established": False,
        "hardware_change_established": False,
    }
