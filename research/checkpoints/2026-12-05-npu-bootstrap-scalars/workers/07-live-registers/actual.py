"""Read-only check of the measured W30 nominal replacement cuts (role 07).

Capture PCs are identified by the published site/phase names. Flag events do
not carry addresses, and the diagnostics carry a recorded link and resume,
not a logger-entry register vector or a separate force-setter RET observation.
None of those missing observations is manufactured to fit a trace interface.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from pathlib import Path


class EvidenceError(ValueError):
    """A check failed; the message contains no private receipt values."""


_SIDES = ("parent", "child")
_PHASES = ("before", "after")
_SITES = {
    "band": (0x8400DCC2, "band_line"),
    "store": (0x8400DAD4, "flag_store"),
    "first": (0x8400DAE0, "flag_read"),
    "second": (0x8400DB0A, "flag_read"),
    "third": (0x8400DB0E, "flag_read"),
}
_BASE = 0x84000000
_MASK = 0xFFFFFFFF
_BAND_TAIL = 0x8400DCD6
_FORCE_CALL = 0x8400DB06
_FORCE_LOG_LINK = _FORCE_CALL + 4
_LOGGER = 0x840048F4
_SCOPE = "checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET"
_ORDER = [
    "before:band", "after:band", "diagnostic:band0",
    "before:store", "write:store", "after:store",
    "before:first", "read:first", "after:first", "diagnostic:force",
    "before:second", "read:second", "after:second",
    "before:third", "read:third", "after:third",
]


def _need(ok, reason):
    if not ok:
        raise EvidenceError(reason)


def _same(observed, expected, reason):
    _need(type(observed) is type(expected) and observed == expected, reason)


def _keys(obj, keys, reason):
    _need(type(obj) is dict and obj.keys() == set(keys), reason)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _path(name):
    value = os.environ.get(name)
    _need(bool(value), f"{name} is required")
    return Path(value)


def _read(path, label):
    try:
        if path.is_file():
            return path.read_bytes()
    except (OSError, ValueError):
        pass
    raise EvidenceError(f"cannot read local {label}")


def _pairs(rows):
    result = {}
    for key, value in rows:
        _need(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def _non_json(_):
    raise EvidenceError("non-JSON numeric constant")


def _json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                      parse_constant=_non_json)


def _rv32(word):
    return type(word) is int and 0 <= word <= _MASK


def _span(code, pc, size):
    _need(_rv32(pc) and pc % 2 == 0 and type(size) is int and size > 0,
          "invalid CODE span")
    offset = pc - _BASE
    _need(0 <= offset <= len(code) - size, "CODE span out of bounds")
    return code[offset:offset + size]


def _word_at(code, pc):
    return int.from_bytes(_span(code, pc, 4), "little")


def _signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _jal(code, pc, rd, target, reason):
    word = _word_at(code, pc)
    _need((word & 0xFFF) == ((rd << 7) | 0x6F), reason)
    imm = ((word >> 31) << 20 | ((word >> 21) & 0x3FF) << 1
           | ((word >> 20) & 1) << 11 | (word & 0xFF000))
    _same((pc + _signed(imm, 21)) & _MASK, target, reason)


def _leaf_call(code, start, link, target, reason):
    # Walk linked instruction boundaries to the recorded link. This does not
    # assume the assembler's `call` spelling survived as a particular encoding.
    pc, previous = start, None
    while pc < link:
        half = int.from_bytes(_span(code, pc, 2), "little")
        _need(half & 31 != 31, reason)  # only 16- and 32-bit words here
        size = 4 if half & 3 == 3 else 2
        if pc + size >= link:
            break
        previous, pc = pc, pc + size
    _need(pc < link and pc + size == link, reason)
    if size == 2:  # RV32 C.JAL
        _need(half & 0xE003 == 0x2001, reason)
        imm = (((half >> 12) & 1) << 11 | ((half >> 11) & 1) << 4
               | ((half >> 9) & 3) << 8 | ((half >> 8) & 1) << 10
               | ((half >> 7) & 1) << 6 | ((half >> 6) & 1) << 7
               | ((half >> 3) & 7) << 1 | ((half >> 2) & 1) << 5)
        _same((pc + _signed(imm, 12)) & _MASK, target, reason)
        return
    word = _word_at(code, pc)
    if word & 0x7F == 0x6F:
        _jal(code, pc, 1, target, reason)
        return
    _need(word & 0xFFFFF == 0x080E7 and previous == pc - 4, reason)
    auipc = _word_at(code, previous)
    _need(auipc & 0xFFF == 0x097, reason)  # AUIPC x1; JALR x1,imm(x1)
    dest = previous + _signed(auipc & 0xFFFFF000, 32) + _signed(word >> 20, 12)
    _same(dest & (_MASK - 1), target, reason)


def _symbol(build, linked, name):
    row, other = build["symbols"][name], linked["symbols"][name]
    pc, size = row["pc"], row["bytes"]
    _same(other["pc"], pc, "linked symbol PC disagrees with PAIR")
    _same(other["elf_bytes"], size, "linked symbol size disagrees with PAIR")
    return pc, size


def _check_code(build, linked, cohorts, codes):
    for side, field in (("parent", "parent_code"), ("child", "code")):
        code = codes[side]
        pin = cohorts[side]["pre"]["code"]
        digest = _sha(code)
        _same(pin["base"], _BASE, f"{side}: wrong measured CODE base")
        _same(pin["bytes"], len(code), f"{side}: wrong measured CODE length")
        _same(pin["sha256"], digest, f"{side}: measured CODE digest mismatch")
        _same(build[field], digest, f"{side}: PAIR CODE digest mismatch")

    parent, child = codes["parent"], codes["child"]
    _need(len(parent) == len(child), "paired CODE lengths differ")
    changed = {_BASE + i for i, (a, b) in enumerate(zip(parent, child)) if a != b}
    _same(len(changed), 225, "unexpected measured CODE difference count")
    _same(build["different_code_bytes"], len(changed), "PAIR difference count mismatch")
    stationary = {pc + i for pc, _ in _SITES.values() for i in range(4)}
    _need(stationary <= changed, "one of the five native words did not change in all four bytes")
    sections = build["sections"]
    allowed = stationary.copy()
    for name in (".sc_band0", ".sc_force", ".sc_routes", ".sc_text"):
        section = sections[name]
        pc, size = section["pc"], section["bytes"]
        _same(_sha(_span(child, pc, size)), section["sha256"], f"{name}: CODE digest mismatch")
        if name in (".sc_routes", ".sc_text"):
            allowed.update(range(pc, pc + size))
    _need(changed <= allowed, "unexpected CODE change outside the replacement footprint")

    native, flag_pcs = {}, {side: {} for side in _SIDES}
    _keys(build["replacement_sites"], _SITES, "expected five published replacement sites")
    _same(cohorts["parent"]["routes"], [], "parent has candidate route observations")
    routes = cohorts["child"]["routes"]
    _need(type(routes) is list and len(routes) == len(_SITES), "expected five candidate route observations")
    route_section, text_section = sections[".sc_routes"], sections[".sc_text"]
    cursor = route_section["pc"]
    for (site, (pc, leaf)), row in zip(_SITES.items(), routes):
        rejoin = pc + 4
        _same(build["replacement_sites"][site], {"pc": pc, "resume": rejoin, "leaf": leaf},
              f"{site}: PAIR replacement geometry mismatch")
        native[site] = _word_at(parent, pc)
        route_pc, route_size = _symbol(build, linked, f"w30_{site}_route")
        leaf_pc, leaf_size = _symbol(build, linked, f"w30_{leaf}")
        _same(route_pc, cursor, f"{site}: route section order mismatch")
        _same(route_size, 40 if site == "store" else 44, f"{site}: wrong route size")
        cursor += route_size
        _need(text_section["pc"] <= leaf_pc < leaf_pc + leaf_size
              <= text_section["pc"] + text_section["bytes"], f"{site}: leaf outside scalar text")

        _need(type(row) is list and len(row) == 4, f"{site}: missing recorded leaf/link")
        obs_site, obs_leaf, obs_pc, obs_link = row
        _same(obs_site, site, f"{site}: wrong recorded route site")
        _same(obs_leaf, leaf, f"{site}: wrong recorded leaf name")
        _same(obs_pc, leaf_pc, f"{site}: wrong recorded leaf entry")
        _same(obs_link, route_pc + 20, f"{site}: wrong recorded leaf link")
        _jal(child, pc, 0, route_pc, f"{site}: wrong replacement JAL")
        _leaf_call(child, route_pc, obs_link, obs_pc, f"{site}: wrong leaf call/link")
        # These are five static route-end words targeting observed native cuts;
        # they are not five additional dynamically sampled branch instructions.
        _jal(child, cursor - 4, 0, rejoin, f"{site}: wrong route rejoin word")
        if site != "band":
            flag_pcs["parent"][site], flag_pcs["child"][site] = pc, obs_pc + 4
            # The C PC is a byte access. The native LBU's zero extension is
            # checked separately, from the parent word and the captured value.
            byte_ops = (0x0023,) if site == "store" else (0x0003, 0x4003)
            _need(_word_at(child, obs_pc + 4) & 0x707F in byte_ops,
                  f"{site}: wrong C flag access word")
    _same(cursor, route_section["pc"] + route_section["bytes"], "wrong route section end")
    _same(_SITES["second"][0] + 4, _SITES["third"][0], "wrong adjacent cut geometry")
    return native, flag_pcs


def _abi_links(w29):
    # W30's parent is the W29 child. These are inherited implementation
    # caller links, not the dispatch links or substitutes for W30 observations.
    abi = w29["cohorts"]["child"]
    anchors = {"band0": (0x8400DCC0, 2214657940), "force": (0x8400DACE, 2214657816)}
    links = {}
    for fn, (entry, ra) in anchors.items():
        _same(abi[fn]["implementation"], entry, f"W29 {fn}: wrong implementation anchor")
        _same(abi[fn]["implementation_ra"], ra, f"W29 {fn}: wrong implementation link anchor")
        links[fn] = abi[fn]["implementation_ra"]
    return links


def _diagnostic(rows, name, link):
    _need(type(rows) is list and len(rows) == 1, f"{name}: expected one diagnostic observation")
    row = rows[0]
    band = name == "band0"
    expected = {
        "pc": _BAND_TAIL if band else _FORCE_CALL,
        "sink": _LOGGER,
        "backend": "modeled-logger",
        "tail": band,
        "line": 0x232B if band else None,
        "link": link,
        "resumed": link,
    }
    for field, value in expected.items():
        _same(row[field], value, f"{name} diagnostic: wrong recorded {field}")
    return row


def _check_effects(cohorts, codes, flag_pcs, links):
    flag_bytes = {}
    for side in _SIDES:
        cohort = cohorts[side]
        _same(cohort["order"], _ORDER, f"{side}: wrong observation order")
        diags = cohort["diagnostics"]
        for name, link in (("band0", links["band0"]), ("force", _FORCE_LOG_LINK)):
            row = _diagnostic(diags[name], name, link)
            _jal(codes[side], row["pc"], 0 if row["tail"] else 1, row["sink"],
                 f"{side} {name}: wrong native diagnostic transfer")
        rows = cohort["flag"]
        _need(type(rows) is list and len(rows) == 4, f"{side}: expected four flag observations")
        flag_bytes[side] = {}
        for site, row in zip(("store", "first", "second", "third"), rows):
            for key, value in (("site", site), ("op", "write" if site == "store" else "read"),
                               ("pc", flag_pcs[side][site]), ("width", 1),
                               ("prior", 0), ("value", 0)):
                _same(row[key], value, f"{side} {site}: wrong flag {key}")
            flag_bytes[side][site] = row["value"]
    return flag_bytes


def _native_after(site, word, before, flag_byte):
    """Compute the expected full rejoin vector, not a mask applied to a capture."""
    opcode, rd, funct3 = word & 0x7F, (word >> 7) & 31, (word >> 12) & 7
    rs1, rs2 = (word >> 15) & 31, (word >> 20) & 31
    imm = _signed(word >> 20, 12)
    expected = list(before)
    if site == "band":
        _same((opcode, funct3, rd, rs1, imm), (0x13, 0, 12, 12, 0x32B), "wrong native band ADDI")
        _same(before[rs1], 0x2000, "wrong nominal band ADDI input")
        expected[rd] = (before[rs1] + imm) & _MASK
    elif site == "store":
        imm_s = _signed(((word >> 25) << 5) | rd, 12)
        _same((opcode, funct3, rs1, rs2, imm_s), (0x23, 0, 15, 10, -0x58), "wrong native flag SB")
        _same(before[rs2] & 0xFF, flag_byte, "observed store byte does not match native input")
    else:
        operands = (15, -0x64) if site == "first" else (8, 0)
        _same((opcode, funct3, rd, rs1, imm), (0x03, 4, 15, *operands), f"{site}: wrong native flag LBU")
        _need(type(flag_byte) is int and 0 <= flag_byte <= 255, "invalid observed flag byte")
        expected[rd] = flag_byte  # LBU produces the full zero-extended word.
    return expected


def _delta(before, after):
    return {i: (a, b) for i, (a, b) in enumerate(zip(before, after)) if a != b}


def _check_vectors(capture, cohorts, native, flag_bytes, links):
    _keys(capture, _SIDES, "capture must contain the two measured cohorts")
    vectors = {side: {} for side in _SIDES}
    hashes = windows = adjacent = cut_pairs = 0
    for side in _SIDES:
        published = cohorts[side]["sites"]
        _keys(published, _SITES, f"{side}: wrong published cut sites")
        _keys(capture[side], _SITES, f"{side}: wrong capture sites")
        for site in _SITES:
            _keys(capture[side][site], _PHASES, f"{side} {site}: wrong capture phases")
            _keys(published[site], _PHASES, f"{side} {site}: wrong published phases")
            ra = (links["band0"] if site == "band" else links["force"]
                  if site in ("store", "first") else _FORCE_LOG_LINK)
            for phase in _PHASES:
                where = f"{side} {site} {phase}"
                words = capture[side][site][phase]
                _need(type(words) is list and len(words) == 32 and all(map(_rv32, words)),
                      f"{where}: expected 32 unsigned RV32 words")
                _same(words[0], 0, f"{where}: x0 is not zero")
                record = published[site][phase]
                _same(record["gpr"], _sha(struct.pack("<32I", *words)), f"{where}: GPR digest mismatch")
                _same(record["ra"], words[1], f"{where}: recorded ra mismatch")
                _same(record["sp"], words[2], f"{where}: recorded sp mismatch")
                _same(words[1], ra, f"{where}: wrong source link")
                vectors[side][site, phase] = tuple(words)
                hashes += 1

    for side, cuts in vectors.items():
        for site in _SITES:
            before, after = cuts[site, "before"], cuts[site, "after"]
            expected = _delta(before, _native_after(site, native[site], before, flag_bytes[side].get(site)))
            _need(expected.keys() == {"band": {12}, "first": {15}}.get(site, set()),
                  f"{side} {site}: not the nominal input delta")
            _same(_delta(before, after), expected, f"{side} {site}: wrong native GPR delta")
            windows += 1
        _same(cuts["second", "after"], cuts["third", "before"], f"{side}: adjacent cuts differ")
        adjacent += 1

    for cut, words in vectors["parent"].items():
        _same(vectors["child"][cut], words, f"{cut[0]} {cut[1]}: parent/child GPR mismatch")
        cut_pairs += 1
    return {"vector_hashes": hashes, "native_window_effects": windows,
            "cut_pairs": cut_pairs, "register_pairs": 32 * cut_pairs,
            "adjacent_cut_pairs": adjacent}


def check() -> dict:
    """Join the actual local receipts, returning only counts and claim limits."""
    try:
        here = _path("W30_HERE")
        pair_raw = _read(here / "PAIR.json", "PAIR.json")
        pair = _json(pair_raw)
        effects = _json(_read(here / "EFFECTS.json", "EFFECTS.json"))
        linked = _json(_read(here / "LINKED.json", "LINKED.json"))
        capture = _read(_path("W30_REGISTERS"), "W30_REGISTERS")
        pair_digest = _sha(pair_raw)
        _same(effects["schema"], "w30-effects/v1", "unexpected EFFECTS schema")
        _same(effects["scope"], _SCOPE, "unexpected EFFECTS scope")
        for receipt in (effects, linked):
            _same(receipt["pair"], pair_digest, "W30 PAIR receipt digest mismatch")
            _same(receipt["physical"], False, "expected offline evidence")
        _same(pair["physical"], False, "expected offline PAIR")
        _same(effects["register_capture"], _sha(capture), "raw register capture digest mismatch")
        build, cohorts = pair["build"], effects["cohorts"]
        _keys(cohorts, _SIDES, "EFFECTS must contain both measured cohorts")
        _same(linked["elf"], build["elf"], "LINKED and PAIR ELF pins disagree")
        w29 = _json(_read(_path("W29_HERE") / "ABI.json", "W29 ABI.json"))
        links = _abi_links(w29)
        codes = {side: _read(_path(f"W30_{side.upper()}_CODE"), f"{side} CODE") for side in _SIDES}
        native, flag_pcs = _check_code(build, linked, cohorts, codes)
        flag_bytes = _check_effects(cohorts, codes, flag_pcs, links)
        counts = _check_vectors(_json(capture), cohorts, native, flag_bytes, links)
        return {**counts, "replacement_sites": len(_SITES), "recorded_leaf_links": len(_SITES),
                "route_rejoin_words": len(_SITES), "recorded_diagnostic_resumes": 2 * len(_SIDES),
                "stack_memory_compared": False, "force_setter_return_checked": False}
    except EvidenceError:
        raise
    except (KeyError, IndexError, TypeError, ValueError, OverflowError, RecursionError, struct.error):
        raise EvidenceError("malformed local W30 register evidence") from None
