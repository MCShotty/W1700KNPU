"""Bind the scoped W30 reports to actual read-only RV32 ELF and flat CODE.

This checks static instructions and spans, not execution or register state.
The refusal roster and Ghidra evidence IDs are from the supplied reports; no
firmware, loader path, or structural mutation is executed here.
"""

import json
import os
from pathlib import Path
import re

import contract as c

LEAVES = {"band": "w30_band_line", "store": "w30_flag_store",
          "first": "w30_flag_read", "second": "w30_flag_read", "third": "w30_flag_read"}
REFUSAL_SYMBOLS = ("w30_band0", "w30_band_route", "w30_force", "w30_store_route",
                   "w30_first_route", "w30_second_route", "w30_third_route",
                   "w30_band_line", "w30_flag_store", "w30_flag_read")
REFUSALS = (tuple(role for role, _, _, _ in c.SITES) + REFUSAL_SYMBOLS
            + tuple(name + "-end" for name in REFUSAL_SYMBOLS)
            + ("original-diagnostic", "prior-route", "rx-order", "untouched-gap", "island-tail"))


def _path(key):
    path = os.environ.get(key)
    c._need(bool(path), f"missing artifact environment: {key}")
    return Path(path)


def _read(path, label):
    try:
        return path.read_bytes()
    except OSError as exc:
        raise c.ContractError(f"cannot read local {label}: {exc.strerror}") from None


def _object(value, label):
    c._need(type(value) is dict, f"{label}: expected a JSON object")
    return value


def _unique(items):
    obj = dict(items)
    c._need(len(obj) == len(items), "duplicate key in JSON report")
    return obj


def _reports():
    root = _path("W30_HERE")
    docs = []
    for name in ("PAIR.json", "LINKED.json", "SOURCE.json"):
        blob = _read(root / name, name)
        try:
            obj = json.loads(blob, object_pairs_hook=_unique)
        except (UnicodeError, json.JSONDecodeError):
            raise c.ContractError(f"{name}: invalid JSON") from None
        if name == "PAIR.json":
            digest = c._sha(blob)
        docs.append(_object(obj, name))
    return (digest, *docs)


def _expect(got, want, label):
    # Compare literal JSON values, including int vs bool/float distinctions.
    c._need(json.dumps(got, sort_keys=True) == json.dumps(want, sort_keys=True),
            f"{label}: mismatch")


def _route(child, symbol, leaf_pc, resume_pc, role):
    pc, size = symbol["pc"], symbol["bytes"]
    insns = list(c._instructions(pc, c._code(child, pc, size, role)))
    jumps = []
    for i, (address, width, _) in enumerate(insns):
        transfer = c._transfer(insns, i)
        if transfer is not None:
            jumps.append((address, width, *transfer))
    c._need(len(jumps) == 2 and jumps[-1][0] + jumps[-1][1] == pc + size,
            f"{role}: expected exactly a call and a terminal transfer")
    call, call_width, call_rd, target = jumps[0]
    tail, tail_width, tail_rd, continuation = jumps[1]
    c._need(call_rd == 1 and target == leaf_pc,
            f"{role}: route-to-C call must link in x1 and target the helper entry")
    c._need(tail_rd == 0 and continuation == resume_pc,
            f"{role}: terminal no-link jump must target the native continuation")
    return {"leaf_pc": target, "resume_pc": continuation, "call_pc": call,
            "call_width": call_width, "call_link_register": call_rd,
            "call_return_pc": call + call_width, "tail_pc": tail,
            "tail_width": tail_width, "tail_link_register": tail_rd}


def _measure():
    inputs = c._read_inputs()  # includes the independently pinned W29 CODE and resident sections
    _, _, parent, child, _ = inputs
    measured = c._verify(*inputs)
    symbols = measured["linked_symbols"]
    sections = measured["linked_sections"]

    independent_blob = _read(_path("W30_REFERENCE_ELF"), "W30_REFERENCE_ELF")
    independent = c._Elf(independent_blob, "independent role 02 ELF")
    # Keep the summary key that follows the mount name, not the receipt field.
    measured["elf_sha256"]["reference"] = c._sha(independent_blob)
    extents = {name: {"pc": row["pc"], "elf_bytes": row["bytes"],
                      "analyzed_bytes": row["bytes"]} for name, row in symbols.items()}
    by_section = {}
    for name, row in sections.items():
        pc, size = row["pc"], row["bytes"]
        before, after = (c._code(image, pc, size, name) for image in (parent, child))
        by_section[name] = sum(a != b for a, b in zip(before, after))
    for role, _, site, resume in c.SITES:
        before, after = (c._code(image, site, 4, role) for image in (parent, child))
        c._need(all(a != b for a, b in zip(before, after)), f"{role}: expected four changed bytes")
        leaf = LEAVES[role]
        route = _route(child, symbols[f"w30_{role}_route"], symbols[leaf]["pc"], resume, role)
        measured["redirects"][role].update(route, leaf=leaf)

    setters = {}
    for name, (symbol, pc, size) in c.STATIONARY.items():
        original = measured["original_spans"][name]
        c._same(independent.original_span(pc, size), c._code(parent, pc, size, name), pc,
                "independent ELF vs matched stock original span")
        sites = [site for _, section, site, _ in c.SITES if section == name]
        # The first verified JAL x0 ends the entry prefix seen by Ghidra. The
        # full ELF span is still checked, including bytes beyond this prefix.
        extents[symbol]["analyzed_bytes"] = min(sites) + 4 - pc
        setters[name[4:]] = {"pc": pc, "bytes": size, "original": original["sha256"],
                             "candidate": sections[name]["sha256"],
                             "replacement_bytes": 4 * len(sites), "different_bytes": by_section[name]}

    _expect([extents[s]["analyzed_bytes"] for s in ("w30_band0", "w30_force")], [6, 10],
            "stationary entry prefixes")
    _expect([sections[s]["bytes"] for s in c.INJECTED], [216, 28], "adapter and C footprints")
    delta = measured["different_bytes"]["w29_to_candidate"]
    c._need(delta == sum(by_section.values()) == 225
            and sum(by_section[s] for s in c.STATIONARY) == 20,
            "expected 225 actual CODE differences, 20 in stationary sections")
    return dict(measured, ghidra_extents=extents, different_bytes_by_section=by_section,
                setter_measurements=setters)


def _bind(measured, pair_digest, pair, linked, source):
    for name, doc in (("PAIR", pair), ("LINKED", linked), ("SOURCE", source)):
        _expect(doc.get("physical"), False, f"{name}.physical")
    _expect(pair.get("production_selected"), False, "PAIR.production_selected")
    elf = measured["elf_sha256"]
    # The receipts' reference is the canonical W30_STOCK_ELF. The mount
    # named W30_REFERENCE_ELF instead supplies SOURCE.independent_elf.
    stock_elf, independent_elf = elf["original"], elf["reference"]
    for name, doc in (("LINKED", linked), ("SOURCE", source)):
        _expect(doc.get("pair"), pair_digest, f"{name}.pair")

    build = _object(pair.get("build"), "PAIR.build")
    expected = {
        "code": measured["code_sha256"]["candidate"], "elf": elf["candidate"],
        "parent_code": measured["code_sha256"]["w29"], "reference_elf": stock_elf,
        "different_code_bytes": measured["different_bytes"]["w29_to_candidate"],
        "sections": measured["linked_sections"], "symbols": measured["linked_symbols"],
        "original": {name: row["original"] for name, row in measured["setter_measurements"].items()},
        "replacement_sites": {role: {"pc": row["site_pc"], "resume": row["resume_pc"],
                                     "leaf": row["leaf"][4:]}
                              for role, row in measured["redirects"].items()},
        "redigested_refusals": list(REFUSALS),
    }
    for name, value in expected.items():
        _expect(build.get(name), value, f"PAIR.build.{name}")

    # Link the checked CODE digest to the supplied publication summary only.
    loader = _object(pair.get("loader"), "PAIR.loader")
    _expect(loader.get("production_selected"), False, "PAIR.loader.production_selected")
    rows = _object(loader.get("rows"), "PAIR.loader.rows")
    candidate = _object(rows.get("candidate"), "PAIR.loader.rows.candidate")
    for key, value in {"code": expected["code"], "copied": expected["code"], "result": 0,
                       "checked_pair": True, "published": True, "exposed": True}.items():
        _expect(candidate.get(key), value, f"PAIR.loader.rows.candidate.{key}")

    for name, value in {"candidate_elf": elf["candidate"], "independent_elf": independent_elf,
                        "reference_elf": stock_elf, "setters": measured["setter_measurements"]}.items():
        _expect(source.get(name), value, f"SOURCE.{name}")

    _expect(linked.get("elf"), elf["candidate"], "LINKED.elf")
    listed = _object(linked.get("symbols"), "LINKED.symbols")
    _expect(sorted(listed), sorted(measured["ghidra_extents"]), "LINKED symbol names")
    for name, extent in measured["ghidra_extents"].items():
        row = _object(listed[name], f"LINKED.symbols.{name}")
        _expect(sorted(row), sorted((*extent, "assembly", "evidence")), f"LINKED {name} fields")
        _expect({key: row[key] for key in extent}, extent, f"LINKED {name} extents")
        for key, pattern in (("assembly", r"[0-9a-f]{64}"), ("evidence", r"ev_[0-9a-f]{64}")):
            c._need(type(row[key]) is str and re.fullmatch(pattern, row[key]), f"LINKED {name} {key}: invalid ID")

    refusals = build["redigested_refusals"]
    return dict(measured, pair_sha256=pair_digest, static_structural_refusals=len(refusals),
                redigested_refusals=list(refusals))


def check():
    """Check only the assigned local artifacts. Missing data is an error."""
    return _bind(_measure(), *_reports())
