"""Read-only role 04 check of published W27 caller provenance (Python 3)."""

import hashlib
import json
import os
from pathlib import Path

BASE = 0x84000000
PUT, POP = 0x84004D0E, 0x84004D80
HOOK, SELECT, BODY = 0x84004D22, 0x84059800, 0x8405981C
PAIR_PIN = "383c7f15e0180b6d2f443a006e8fe09e595a773747313f91d84fee52ea7cc9a3"
CALLERS_PIN = "64a904d060984bbd72bb06c79e55647c3a1bace613efebcc5f2e7b5374c044ac"
CODE_PINS = {
    "selected": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "parent": "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a",
    "child": "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71",
}
CODE_ENV = {
    "selected": "W27_SELECTED_CODE", "parent": "W27_PARENT_CODE", "child": "W27_CHILD_CODE"
}
# These six pop edges are listed in INTERFACES, not inferred from a boot.
LISTED_POP = {
    0x8400B0A6: 0x8400B100, 0x8400B432: 0x8400B4E0, 0x8400B6BA: 0x8400B766,
    0x8400B7E8: 0x8400B894, 0x8400BD96: 0x8400BDA2, 0x8400BEA8: 0x8400BEB4,
}
POSITIVE = {entry: LISTED_POP[entry] for entry in (0x8400BD96, 0x8400BEA8)}
INDICES = (0, 17, 1023)
SOURCE_LINK = 0x46510008  # CALLERS' recorded incoming link, not the JAL's link.


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _same(got, want, label):
    # Exact JSON values, including the distinction between bool and int.
    _need(json.dumps(got, sort_keys=True) == json.dumps(want, sort_keys=True),
          f"{label}: differs from expected evidence")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _env(name):
    path = os.environ.get(name)
    _need(bool(path), f"missing local input {name}")
    return Path(path)


def _receipt(here, filename, pin=None):
    raw = (here / filename).read_bytes()
    _need(pin is None or _sha(raw) == pin, f"{filename}: SHA-256 mismatch")
    obj = json.loads(raw)
    _need(isinstance(obj, dict), f"{filename}: expected an object")
    return obj


def _span(code, pc, size):
    off = pc - BASE
    _need(0 <= off <= off + size <= len(code), f"CODE span out of range at {pc:#x}")
    return code[off:off + size]


def _sx(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _jal(code, pc):
    word = int.from_bytes(_span(code, pc, 4), "little")
    _need(pc % 2 == 0 and word & 0x7F == 0x6F, f"not a 32-bit JAL at {pc:#x}")
    imm = ((word >> 31) << 20) | (((word >> 21) & 0x3FF) << 1)
    imm |= (((word >> 20) & 1) << 11) | (((word >> 12) & 0xFF) << 12)
    rd = (word >> 7) & 31
    return rd, pc + _sx(imm, 21), pc + 4 if rd else None


def _edges(rows, images):
    _need(len(rows) == 19 and len({row["pc"] for row in rows}) == 19,
          "CALLERS: expected 19 distinct listed edges")
    edges = {}
    for row in rows:
        pc, rd, target = row["pc"], row["rd"], row["target"]
        _need(BASE <= row["owner"] < pc and rd in (0, 1) and target in (PUT, POP),
              f"CALLERS: wrong edge class at {pc:#x}")
        for side, code in images.items():
            _need(_span(code, pc, 4).hex() == row["word"], f"{side}: JAL bytes at {pc:#x}")
            decoded_rd, decoded_target, link = _jal(code, pc)
            _need((decoded_rd, decoded_target) == (rd, target),
                  f"{side}: decoded JAL at {pc:#x} disagrees with CALLERS")
        edges[pc] = dict(row, link=link)
    pop = [e for e in edges.values() if e["target"] == POP]
    _need(len(pop) == 6 and {e["owner"]: e["pc"] for e in pop} == LISTED_POP
          and all(e["rd"] == 1 for e in pop), "CALLERS: listed pop edges")
    _need([pc for pc, e in edges.items() if e["rd"] == 0] == [0x8400B03E],
          "CALLERS: expected one non-linking put edge")
    return edges


def _pop_hooks(rows, images):
    expected = {
        POP: (6, "npu_emulation_packet_entry"),
        0x84004D92: (4, "npu_emulation_desc10_packet_guard"),
    }
    _need(len(rows) == 2 and {row["pc"] for row in rows} == set(expected),
          "CALLERS: existing pop hook sites")
    report = []
    for row in rows:
        pc, span = row["pc"], row["span"]
        _need((span, row["symbol"]) == expected[pc], f"CALLERS: hook span/symbol at {pc:#x}")
        digests = {side: _sha(_span(code, pc, span)) for side, code in images.items()}
        _need(digests["parent"] == digests["child"] == row["after"],
              f"W26/W27 existing pop hook bytes at {pc:#x}")
        report.append({"pc": pc, "span": span, "receipt_symbol": row["symbol"],
                       "span_sha256": digests, "selected_matches_w26":
                       digests["selected"] == digests["parent"]})
    return report


def _return_delta(build, parent, child):
    expected = ((".put_hook", HOOK, 4, "w27_hook"),
                (".put_select", SELECT, 28, "w27_select"),
                (".put_text", BODY, 56, "w27_put_owned"))
    _need(len(parent) == len(child), "parent/child CODE lengths differ")
    sections = build["sections"]
    _need(set(sections) == {row[0] for row in expected}, "PAIR: W27 section names")
    end, changed = 0, 0
    for name, pc, size, symbol in expected:
        row = sections[name]
        _need((row["pc"], row["bytes"], row["symbol"]) == (pc, size, symbol),
              f"PAIR: wrong placement for {name}")
        before, after = _span(parent, pc, size), _span(child, pc, size)
        _need(_sha(after) == row["sha256"], f"child: {name} SHA-256 mismatch")
        start = pc - BASE
        _need(parent[end:start] == child[end:start], f"CODE differs outside sections before {name}")
        changed += sum(a != b for a, b in zip(before, after))
        end = start + size
    _need(parent[end:] == child[end:], "CODE differs after the W27 body")
    _need(changed == build["different_code_bytes"] == 82, "PAIR: CODE delta byte count")
    _need(_span(parent, HOOK, 4).hex() == "9387017e", "parent: displaced return instruction")
    _need(_jal(child, HOOK) == (0, SELECT, None), "child: return hook must not link")
    _need(build["preserved_native_mask"] == 0x84004D5A, "PAIR: preserved mask site")
    return {"different_bytes": changed, "only_within": sections,
            "return_jump": {"pc": HOOK, "rd": 0, "target": SELECT},
            "unchanged_mask_pc": build["preserved_native_mask"]}


def _other_c_register_op(h, q, funct, rd, imm6):
    """Recognize fall-through register (or hint) forms that do not write sp."""
    if (q, funct) == (0, 0):  # C.ADDI4SPN, with nonzero immediate
        return bool(h & 0x1FE0)
    if q == 1 and funct in (2, 3):  # C.LI / C.LUI
        return rd != 2 and (funct == 2 or (rd != 0 and imm6 != 0))
    if (q, funct) == (1, 4):  # RV32 compact ALU forms (ANDI has signed imm)
        return ((h >> 10) & 3) == 2 or not (h & 0x1000)
    if (q, funct) == (2, 0):  # RV32 C.SLLI
        return rd != 2 and not (h & 0x1000)
    if (q, funct) == (2, 4):  # C.MV / C.ADD, not JR/JALR/EBREAK
        return rd not in (0, 2) and bool(h & 0x7C)
    return False


def _prefix(code, entry, site):
    """Decode only the observed straight-line RV32C prologue and terminal JAL.

    Relative stack offsets and access widths are static instruction properties;
    no guest registers, load values, branches, or callee code are run.
    """
    _need(site - entry == 12 and entry % 2 == 0, "unexpected enclosing prefix span")
    pcs, stores, reads = [], [], []
    sp_delta = 0
    for pc in range(entry, site, 2):
        h = int.from_bytes(_span(code, pc, 2), "little")
        q, funct, rd = h & 3, h >> 13, (h >> 7) & 31
        imm6 = ((h >> 7) & 32) | ((h >> 2) & 31)
        if (q, funct) == (1, 0):  # C.ADDI (including C.NOP)
            if rd == 2:
                sp_delta += _sx(imm6, 6)
        elif (q, funct, rd) == (1, 3, 2):  # C.ADDI16SP
            imm = ((h & 0x1000) >> 3) | ((h & 0x40) >> 2) | ((h & 0x20) << 1)
            imm |= ((h & 0x18) << 4) | ((h & 4) << 3)
            _need(imm != 0, f"reserved C.ADDI16SP at {pc:#x}")
            sp_delta += _sx(imm, 10)
        elif (q, funct) == (2, 6):  # C.SWSP
            offset = ((h >> 7) & 0x3C) | ((h >> 1) & 0xC0)
            stores.append([sp_delta + offset, 4])
        elif (q, funct) == (0, 2):  # C.LW (non-sp base register)
            reads.append(4)
        else:
            _need(_other_c_register_op(h, q, funct, rd, imm6),
                  f"unexpected compressed fall-through instruction at {pc:#x}")
        pcs.append(pc)
    _need(len(reads) == 1, f"expected one word-load instruction in prefix at {entry:#x}")
    rd, public, link = _jal(code, site)
    _need(rd == 1 and public == POP, f"not a linking call to public pop at {site:#x}")
    return {"caller_pcs": pcs + [site], "stack_stores": stores,
            "index_read_width": reads[0], "site_word": _span(code, site, 4).hex(),
            "arrival": {"public": public, "link": link, "sp_delta": sp_delta}}


def _arrivals(records, images, edges):
    _need(set(records) == {f"{entry:08x}:{i}" for entry in POSITIVE for i in INDICES},
          "CALLERS: public arrival case keys")
    counts = dict.fromkeys(images, 0)
    prefixes = {}
    for entry, site in POSITIVE.items():
        _need(edges[site]["owner"] == entry, f"CALLERS: wrong enclosing entry at {site:#x}")
        digests = {}
        for side, code in images.items():
            prefix = _prefix(code, entry, site)
            _need(prefix["arrival"]["link"] == edges[site]["link"],
                  f"{side}: prefix and listed edge link disagree at {site:#x}")
            digests[side] = _sha(_span(code, entry, site + 4 - entry))
            for i in INDICES:
                key = f"{entry:08x}:{i}"
                expected = dict(prefix, entry=entry, site=site, index=i, source_link=SOURCE_LINK,
                                issued_ids=0, public_instructions_executed=0)
                _same(records[key], expected, f"CALLERS public arrival {key} versus {side} CODE")
                counts[side] += 1
        prefixes[f"{entry:08x}"] = dict(prefix, site=site, prefix_sha256=digests)
    return {"matched_cases_by_image": counts, "indices": list(INDICES), "prefixes": prefixes,
            "incoming_link": SOURCE_LINK, "public_instructions_executed_per_case": 0,
            "issued_ids_per_case": 0,
            "scope": "Host public-entry probes, checked against each image's prefix bytes; "
                     "shared CALLERS case records stop before the pop's first instruction."}


def _cold(boot, edges, images, hashes):
    scope = "two-fresh-checked-resets/passive-secondary-public-edges"
    _same(boot["schema"], "w27-secondary-cold/v1", "BOOT schema")
    _same(boot["scope"], scope, "BOOT scope")
    _need(boot["observer_writes"] is False and boot["physical"] is False, "BOOT observation scope")
    _need(set(boot["cohorts"]) == {"parent", "child"}, "BOOT: cold reset cohorts")
    caller_sites = {f'caller-{e["owner"]:08x}': e["owner"] for e in edges.values()}
    edge_sites = {f"edge-{pc:08x}": pc for pc in edges}
    secondary = {"secondary_C": BODY, "secondary_pop": POP,
                 "secondary_put": PUT, "secondary_select": SELECT}
    sites = {**caller_sites, **edge_sites, **secondary}
    first = [[3, "caller-8400e3fc", 0x8400E3FC, 0x84000A6C],
             [5, "caller-8400cb0e", 0x8400CB0E, 0x8400E800]]
    visits = dict.fromkeys(sites, 0)
    for _, name, _, _ in first:
        visits[name] = 1
    _same(boot["sites"], sites, "BOOT watched site map")
    cohorts = {}
    for side, row in boot["cohorts"].items():
        _same(row["pre"]["code"], {"base": BASE, "bytes": len(images[side]), "sha256": hashes[side]},
              f"BOOT {side} pre-CODE")
        _same(row["visits"], visits, f"BOOT {side} counts")
        _same(row["first"], first, f"BOOT {side} first observations")
        cohorts[side] = {"enclosing_entries": {k: row["visits"][k] for k in caller_sites},
                         "first": row["first"], "watched_direct_sites": len(edge_sites),
                         "direct_site_visits": sum(row["visits"][k] for k in edge_sites),
                         "secondary_visits": {k: row["visits"][k] for k in secondary}}
    return {"scope": scope, "observer_writes": False, "cohorts": cohorts}


def check():
    """Check local role 04 inputs; return one compact JSON-serializable report."""
    here = _env("W27_HERE")
    pair = _receipt(here, "PAIR.json", PAIR_PIN)
    callers = _receipt(here, "CALLERS.json", CALLERS_PIN)
    boot = _receipt(here, "BOOT.json")
    _need(boot["pair"] == callers["pair"] == PAIR_PIN and boot["caller_evidence"] == CALLERS_PIN,
          "BOOT/CALLERS/PAIR receipt binding")
    build = pair["build"]
    _need(callers["code"] == CODE_PINS and build["parent_code"] == CODE_PINS["parent"]
          and build["code"] == CODE_PINS["child"], "CALLERS/PAIR CODE identities")
    loader = pair["loader"]
    _need(loader["rows"]["parent"]["code"] == CODE_PINS["selected"]
          and loader["rows"]["candidate"]["code"] == CODE_PINS["child"],
          "PAIR loader's existing selected and candidate CODE identities")
    _need(callers["physical"] is False and pair["physical"] is False
          and pair["production_selected"] is False and loader["production_selected"] is False,
          "expected offline observations for a non-selected W27 candidate")
    images = {side: _env(var).read_bytes() for side, var in CODE_ENV.items()}
    hashes = {side: _sha(code) for side, code in images.items()}
    for side, pin in CODE_PINS.items():
        _need(hashes[side] == pin, f"{CODE_ENV[side]}: CODE SHA-256 mismatch")
    edges = _edges(callers["edges"], images)
    return {
        "physical": False,
        "selection": {"selected_reference_sha256": hashes["selected"],
                      "w27_production_selected": False},
        "inputs": {"PAIR.json": PAIR_PIN, "CALLERS.json": CALLERS_PIN,
                   "cold_counts_from": "BOOT.json", "code_sha256": hashes},
        "static_edges": {"listed_source_sha256": callers["listing"],
                         "loaded_matches_by_image": dict.fromkeys(images, len(edges)),
                         "listed_pop_edges": 6, "listed_put_edges": 13,
                         "edges": list(edges.values())},
        "existing_pop_hook_spans": _pop_hooks(callers["existing_hooks"], images),
        "w27_put_delta": _return_delta(build, images["parent"], images["child"]),
        "public_prefix_observations": _arrivals(callers["public_arrivals"], images, edges),
        "cold_resets": _cold(boot, edges, images, hashes),
        "limits": ["Listed sites only, not an exhaustive control-flow analysis.",
                   "Positive prefix probes are not cold-reset visits or enclosing caller returns.",
                   "No inference of pop routing, admission, completion, returned ID or physical behavior.",
                   "Review reads bytes and receipts; it does not run firmware or replay boot."],
    }
