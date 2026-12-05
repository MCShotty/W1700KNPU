"""Read-only verification of the W27 cold, caller and checked-pair receipts.

check() uses W27_HERE, W26_HERE, W27_PARENT_CODE and W27_CHILD_CODE.
W27_SELECTED_CODE is optional (not a required input for the cold role).
No firmware execution, replay/model oracle, device I/O or artifact writes.
"""

import hashlib
import json
import os
from pathlib import Path

BASE = 0x84000000
CODE_BYTES = 1099244
DATA_BASE = 0x3E900000
DATA_BYTES = 25728
POP, PUT = 0x84004D80, 0x84004D0E
PAIR_SHA = "383c7f15e0180b6d2f443a006e8fe09e595a773747313f91d84fee52ea7cc9a3"
CALLERS_SHA = "64a904d060984bbd72bb06c79e55647c3a1bace613efebcc5f2e7b5374c044ac"
W26_PAIR_SHA = "f61f955d695863bdbdd8d21d1636dc453cf63ed6c41b7f9b9d6b8690ac1a3550"
W26_BOOT_SHA = "d9e94dc93bb03561e49fa47a862a1cb3c2d4bb93a5f716db8fb80febf59b69f6"
CODE_SHA = {
    "parent": "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a",
    "child": "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71",
    "selected": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
}
W26_NORMAL = {
    "builder": "25e8cb88c65388a7b3275d16be1e4a82bb0aec5aaa75aacffedf9667d46f9d6b",
    "inherited_cohort": "d12d11ad10e11b6bc3b36f58d58eff12b18348d9fe80f3cffe23c10393d1e5d1",
    "capacity": "b316d4ebd3e607fd56141c53f1cdb90627e9d9e6b9063ca681aa5155fd22b5e4",
}
SIDES = ("parent", "child")
PARK = {"admission": 0, "parked": [1] * 8}
SECONDARY = {"secondary_pop": POP, "secondary_put": PUT,
             "secondary_select": 0x84059800, "secondary_C": 0x8405981C}
# Owner offset, instruction offset, immediate target, rd. One PUT edge is a tail JAL.
EDGES = (
    (0x8F6E, 0x8FAE, PUT, 1), (0x8F6E, 0x9008, PUT, 1),
    (0xA3F6, 0xA58C, PUT, 1), (0xAEDC, 0xB03E, PUT, 0),
    (0xB0A6, 0xB100, POP, 1), (0xB0A6, 0xB408, PUT, 1),
    (0xB432, 0xB4E0, POP, 1), (0xB6BA, 0xB766, POP, 1),
    (0xB7E8, 0xB894, POP, 1), (0xBD96, 0xBDA2, POP, 1),
    (0xBEA8, 0xBEB4, POP, 1), (0xC284, 0xC5EE, PUT, 1),
    (0xC284, 0xC6D6, PUT, 1), (0xC284, 0xC6EE, PUT, 1),
    (0xC284, 0xC7EC, PUT, 1), (0xC284, 0xC90C, PUT, 1),
    (0xCB0E, 0xCCCE, PUT, 1), (0xCB0E, 0xCD08, PUT, 1),
    (0xE3FC, 0xE680, PUT, 1),
)
COLD_ENTRIES = ((3, 0x8400E3FC, 2214595180), (5, 0x8400CB0E, 2214651904))
SECTIONS = {".put_hook": (0x84004D22, 4, "w27_hook"),
            ".put_select": (0x84059800, 28, "w27_select"),
            ".put_text": (0x8405981C, 56, "w27_put_owned")}


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _require(ok, label):
    if not ok:
        raise ValueError(label)


def _eq(label, actual, expected):
    # Unlike Python's ==, JSON comparison does not conflate true and 1.
    _require(_json(actual) == _json(expected), label)


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        _require(key not in obj, "duplicate JSON key: " + key)
        obj[key] = value
    return obj


def _read(path):
    _require(path.is_file(), "not a regular input file: " + path.name)
    return path.read_bytes()


def _record(directory, name, pin=None):
    raw = _read(directory / name)
    digest = _sha(raw)
    if pin is not None:
        _eq(name + " file SHA-256", digest, pin)
    obj = json.loads(raw, object_pairs_hook=_unique)
    _require(isinstance(obj, dict), name + " JSON object required")
    return obj, digest


def _span(image, pc, size):
    off = pc - BASE
    _require(off >= 0 and not (off & 1) and off + size <= len(image),
             f"CODE span out of range at {pc:#x}")
    return image[off:off + size]


def _jal(word, pc):
    """Decode only the JAL instruction word at a named site; do not follow it."""
    w = int.from_bytes(word, "little")
    _require(len(word) == 4 and w & 0x7F == 0x6F, f"not JAL at {pc:#x}")
    imm = (((w >> 31) & 1) << 20) | (((w >> 21) & 0x3FF) << 1)
    imm |= (((w >> 20) & 1) << 11) | (((w >> 12) & 0xFF) << 12)
    if imm & (1 << 20):
        imm -= 1 << 21
    return (w >> 7) & 31, (pc + imm) & 0xFFFFFFFF


def _pair(pair, images):
    build, loader = pair["build"], pair["loader"]
    _eq("PAIR selection/physical flags",
        [pair["production_selected"], loader["production_selected"], pair["physical"]],
        [False, False, False])
    _eq("PAIR build lineage", [build["parent"], build["parent_code"], build["code"]],
        [W26_PAIR_SHA, CODE_SHA["parent"], CODE_SHA["child"]])
    _eq("PAIR native mask location", build["preserved_native_mask"], 0x84004D5A)
    _eq("PAIR section names", sorted(build["sections"]), sorted(SECTIONS))
    parent, child = (images[s] for s in SIDES)
    spans = []
    for name, (pc, size, symbol) in SECTIONS.items():
        _eq(name + " loaded section", build["sections"][name],
            {"pc": pc, "bytes": size, "symbol": symbol,
             "sha256": _sha(_span(child, pc, size))})
        spans.append(range(pc - BASE, pc - BASE + size))
    changes = [i for i, (a, b) in enumerate(zip(parent, child)) if a != b]
    _eq("PAIR CODE delta count", [len(changes), build["different_code_bytes"]], [82, 82])
    _require(all(any(i in r for r in spans) for i in changes), "CODE delta outside W27 sections")
    pc = SECTIONS[".put_hook"][0]
    _eq("displaced parent word", _span(parent, pc, 4).hex(), "9387017e")
    _eq("loaded W27 return hook", _jal(_span(child, pc, 4), pc), (0, SECONDARY["secondary_select"]))

    # PAIR's loader control named 'parent' is the selected image, NOT cold W26.
    rows = loader["rows"]
    _eq("loader row names", sorted(rows),
        sorted(("candidate", "repeated", "parent", "mixed-code", "mixed-data", "corrupt-data-payload")))
    good = dict(checked_pair=True, copies=2, exposed=True, io_reads=19, io_writes=14,
                module_pins=1, published=True, random_calls=1, requests=2, result=0)
    refused = dict(checked_pair=False, copies=0, exposed=False, io_reads=0, io_writes=0,
                   module_pins=0, published=False, random_calls=0, requests=2, result=-22)
    for name, row in rows.items():
        counters = {k: v for k, v in row.items() if k not in ("code", "copied", "data", "runtime_data")}
        _eq("loader receipt counters: " + name, counters,
            good if name in ("candidate", "repeated", "parent") else refused)
    candidate, selected = rows["candidate"], rows["parent"]
    _eq("candidate loader CODE/DATA links", [candidate["code"], candidate["copied"], candidate["data"]],
        [CODE_SHA["child"], CODE_SHA["child"], build["data"]])
    _eq("candidate repeated loader receipt", rows["repeated"], candidate)
    _eq("selected loader CODE links", [selected["code"], selected["copied"]], [CODE_SHA["selected"]] * 2)
    _eq("mixed-code receipt links", [rows["mixed-code"][k] for k in ("code", "data")],
        [candidate["code"], selected["data"]])
    _eq("mixed-data receipt links", [rows["mixed-data"][k] for k in ("code", "data")],
        [selected["code"], candidate["data"]])
    _eq("PAIR mixed receipt summary", pair["mixed"],
        {"new-code-parent-data": refused, "parent-code-new-data": refused})
    return {"different_code_bytes": len(changes), "sections": build["sections"],
            "loader_parent_role": "selected, not cold W26 parent",
            "loader_rows_receipt_only": {name: row["result"] for name, row in rows.items()}}


def _arrivals(arrivals, edges):
    expected = {}
    for edge in edges:
        entry, site = edge["owner"], edge["pc"]
        if entry not in (0x8400BD96, 0x8400BEA8):
            continue
        _eq("public-arrival edge", [edge["rd"], edge["target"], site - entry], [1, POP, 12])
        for index in (0, 17, 1023):
            expected[f"{entry:x}:{index}"] = {
                "arrival": {"link": site + 4, "public": POP, "sp_delta": -16},
                "caller_pcs": list(range(entry, site + 1, 2)), "entry": entry,
                "index": index, "index_read_width": 4, "issued_ids": 0,
                "public_instructions_executed": 0, "site": site, "site_word": edge["word"],
                "source_link": 1179713544, "stack_stores": [[-8, 4], [-12, 4], [-4, 4]],
            }
    _eq("public arrival case count", len(expected), 6)
    _eq("public arrival case keys", sorted(arrivals), sorted(expected))
    for key, case in expected.items():
        _eq("public pre-instruction arrival: " + key, arrivals[key], case)


def _callers(callers, images):
    _eq("CALLERS metadata", [callers["code"], callers["pair"], callers["physical"]],
        [CODE_SHA, PAIR_SHA, False])
    edges = callers["edges"]
    _eq("listed owner/site/target/rd records", [[e[k] for k in ("owner", "pc", "target", "rd")] for e in edges],
        [[BASE + owner, BASE + site, target, rd] for owner, site, target, rd in EDGES])
    for side, image in images.items():
        for e in edges:
            label = f"{side} listed site {e['pc']:#x}"
            word = _span(image, e["pc"], 4)
            _eq(label + " bytes", word.hex(), e["word"])
            _eq(label + " JAL", _jal(word, e["pc"]), (e["rd"], e["target"]))

    hooks = callers["existing_hooks"]
    _eq("inherited hook spans", [[h["pc"], h["span"]] for h in hooks], [[POP, 6], [POP + 18, 4]])
    for h in hooks:
        for side in SIDES:
            _eq(f"{side} inherited hook at {h['pc']:#x}",
                _sha(_span(images[side], h["pc"], h["span"])), h["after"])
    arrivals = callers["public_arrivals"]
    _arrivals(arrivals, edges)
    for side, image in images.items():
        for row in arrivals.values():
            for pc in row["caller_pcs"][:-1]:
                _require(_span(image, pc, 2)[0] & 3 != 3, f"{side} caller prefix width at {pc:#x}")
    return {
        "historical_listing_receipt": callers["listing"], "listed_edges": len(edges),
        "loaded_edges_per_image": {side: len(edges) for side in images},
        "pop_jal_sites": [hex(e["pc"]) for e in edges if e["target"] == POP],
        "put_jal_sites": sum(e["target"] == PUT for e in edges),
        "nonlinking_put_sites": [hex(e["pc"]) for e in edges if e["rd"] == 0],
        "inherited_hooks": {"checked_in": list(SIDES), "spans": hooks},
        "separate_public_arrivals": {
            "cases_per_image_in_shared_receipt": len(arrivals), "images_in_receipt": list(CODE_SHA),
            "cases": sorted(arrivals), "stop_pc": POP, "public_instructions_executed": 0, "issued_ids": 0,
            "scope": callers["scope"],
        },
    }


def _capacity(capacity):
    _eq("W26 CAPACITY metadata", {k: v for k, v in capacity.items() if k != "cohorts"},
        {"boot": W26_BOOT_SHA, "pair": W26_PAIR_SHA, "cell": 0x3E900BC0, "physical": False,
         "scope": "Observed software limit on these checked-loader resets only; the fill-loop bound is independent."})
    _eq("W26 CAPACITY cohorts", sorted(capacity["cohorts"]), sorted(SIDES))
    report = {}
    for side, row in capacity["cohorts"].items():
        samples = dict.fromkeys(("published", "builder_entry", "builder_return", "parked"), 28672)
        _eq("W26 capacity samples/read group: " + side, row,
            {"samples": samples, "reads": [{"count": 2048, "hart": 0, "pc": 0x8405703A, "value": 28672}]})
        report[side] = {**row, "read_count": sum(r["count"] for r in row["reads"])}
    return {"cell": capacity["cell"], "scope": capacity["scope"], "w26_cohorts": report}


def _normalized_w26(previous, capacity):
    # Verify the fixed published digest, not just agreement between W27 sides.
    # Make the selected W26 object explicit: the receipt has digests, not JSON pointers.
    cohort = previous["cohorts"]["child"]
    choices = {
        "builder": [("BOOT.json#/initializer/child", previous["initializer"]["child"]),
                    ("BOOT.json#/initializer", previous["initializer"])],
        "inherited_cohort": [("BOOT.json#/cohorts/child", cohort),
                             ("BOOT.json#/cohorts/child excluding pre", {k: v for k, v in cohort.items() if k != "pre"}),
                             ("BOOT.json#/cohorts", previous["cohorts"])],
        "capacity": [("CAPACITY.json#/cohorts/child", capacity["cohorts"]["child"]),
                     ("CAPACITY.json#/cohorts", capacity["cohorts"]), ("CAPACITY.json#", capacity)],
    }
    result = {}
    for name, inputs in choices.items():
        recomputed = [(source, _sha(_json(obj).encode("utf-8"))) for source, obj in inputs]
        matches = [(source, digest) for source, digest in recomputed if digest == W26_NORMAL[name]]
        _require(len(matches) == 1, "W26 normalized " + name + " does not identify one input")
        source, digest = matches[0]
        result[name] = {"input": source, "sha256": digest}
    return result


def _cold_sites(edges):
    sites = {f"caller-{e['owner']:08x}": e["owner"] for e in edges}
    sites.update({f"edge-{e['pc']:08x}": e["pc"] for e in edges})
    sites.update(SECONDARY)
    first = [[hart, f"caller-{pc:08x}", pc, link] for hart, pc, link in COLD_ENTRIES]
    visits = dict.fromkeys(sites, 0)
    for _, label, _, _ in first:
        visits[label] += 1
    return sites, first, visits


def _boot(boot, previous, pair, callers, code, normal):
    sites, first, visits = _cold_sites(callers["edges"])
    _eq("W27 BOOT provenance and passive site map", {k: v for k, v in boot.items() if k != "cohorts"},
        {"caller_evidence": CALLERS_SHA, "observer_writes": False, "pair": PAIR_SHA,
         "physical": False, "previous": W26_BOOT_SHA, "schema": "w27-secondary-cold/v1",
         "scope": "two-fresh-checked-resets/passive-secondary-public-edges", "sites": sites})
    _eq("W26 BOOT baseline metadata",
        [previous[k] for k in ("schema", "pair", "observer_writes", "physical", "forced_ready")],
        ["w26-pool-cold/v1", W26_PAIR_SHA, False, False, False])
    _eq("cold cohort names", sorted(boot["cohorts"]), sorted(SIDES))
    for side in SIDES:
        _eq("W26 parking samples: " + side, previous["cohorts"][side]["parked_samples"], [PARK] * 5)
    inherited = previous["cohorts"]["child"]
    _eq("W26 cold builder counts", [inherited["allocated_id_count"], inherited["descriptor_count"]], [2048, 8192])
    _eq("W26 child CODE is the W27 parent", inherited["pre"]["code"], code["parent"])
    runtime = inherited["pre"]["runtime_data"]
    _eq("runtime DATA source extent", [runtime["base"], runtime["bytes"]], [DATA_BASE, DATA_BYTES])
    child_runtime = {**runtime, "sha256": pair["loader"]["rows"]["candidate"]["runtime_data"]}
    report = {}
    for side, data in (("parent", runtime), ("child", child_runtime)):
        row = boot["cohorts"][side]
        _eq("W27 cold cohort: " + side, row,
            {"pre": {"code": code[side], "runtime_data": data}, "park": PARK, "first": first,
             "visits": visits, "allocated_ids": inherited["allocated_id_count"],
             "descriptor_effects": inherited["descriptor_count"],
             **{name: v["sha256"] for name, v in normal.items()}})
        report[side] = {
            "pre": row["pre"], "park": row["park"], "enclosing_firsts_hart_label_pc_link": row["first"],
            "listed_edge_visits": sum(v for k, v in row["visits"].items() if k.startswith("edge-")),
            "secondary_site_visits": {k: row["visits"][k] for k in SECONDARY},
            "allocated_ids": row["allocated_ids"], "descriptor_effects": row["descriptor_effects"],
        }
    return report


def check():
    """Verify actual sandbox receipts/images; return a compact JSON-compatible report.

    Missing required inputs or inconsistent evidence raise rather than falling back
    to synthetic observations. The runtime DATA hashes are linked receipts only.
    """
    here, w26 = (Path(os.environ[name]) for name in ("W27_HERE", "W26_HERE"))
    pair, pair_sha = _record(here, "PAIR.json", PAIR_SHA)
    callers, callers_sha = _record(here, "CALLERS.json", CALLERS_SHA)
    boot, boot_sha = _record(here, "BOOT.json")
    previous, previous_sha = _record(w26, "BOOT.json", W26_BOOT_SHA)
    capacity, capacity_sha = _record(w26, "CAPACITY.json")
    images, code = {}, {}
    for side in CODE_SHA:
        path = (os.environ["W27_" + side.upper() + "_CODE"] if side in SIDES
                else os.environ.get("W27_SELECTED_CODE"))
        if path:
            images[side] = _read(Path(path))
            code[side] = {"base": BASE, "bytes": len(images[side]), "sha256": _sha(images[side])}
            _eq(side + " raw CODE SHA-256", code[side]["sha256"], CODE_SHA[side])
        if side in SIDES:
            _require(side in code, side + " raw CODE required")
            _eq(side + " raw CODE extent", code[side]["bytes"], CODE_BYTES)

    pair_report = _pair(pair, images)
    caller_report = _callers(callers, images)
    cap_report = _capacity(capacity)
    normal = _normalized_w26(previous, capacity)
    cold_report = _boot(boot, previous, pair, callers, code, normal)
    init = previous["initializer"]["child"]
    selectors = [["store", "secondary-pop-selector", 4, 28], ["store", "secondary-pop-companion", 4, 0],
                 ["store", "secondary-put-selector", 4, 29], ["store", "secondary-put-companion", 4, 0],
                 ["store", "regular-pop-selector", 4, 19], ["store", "regular-pop-companion", 4, 0],
                 ["store", "regular-put-selector", 4, 20], ["store", "regular-put-companion", 4, 0]]
    _eq("W26 initializer inherited selections", init["sequence"][:8], selectors)
    _eq("W26 source fill entries/counts", init["sources"], [
        {"loop": "small", "entry": 2214957700, "link": 2214957132, "count": 16384},
        {"loop": "regular", "entry": 2214957700, "link": 2214957292, "count": 28672},
        {"loop": "zero", "entry": 2214957728, "link": 2214957460, "count": 28672},
    ])
    report = {
        "physical": False, "production_selected": False,
        "receipt_sha256": {"w27/PAIR.json": pair_sha, "w27/BOOT.json": boot_sha,
                           "w27/CALLERS.json": callers_sha, "w26/BOOT.json": previous_sha,
                           "w26/CAPACITY.json": capacity_sha},
        "raw_code": code, "pair": pair_report, "callers": caller_report, "cold": cold_report,
        "w26": {"normalized": normal, "capacity": cap_report,
                "child_source_fills": init["sources"], "child_initializer_selections": init["sequence"][:8]},
        "limits": [
            "Only named static sites and host receipts; no execution, hardware or endpoint binding by this checker.",
            "Cold CODE is checked directly; runtime DATA and loader outcomes are receipt links, not byte captures checked here.",
            "W26 samples and grouped read counts are baseline observations linked by W27 hashes, not fresh per-event W27 records.",
            "Two cold enclosure entries per reset are not visits to the enclosed edges or secondary operations.",
            "Separate public caller prefixes stopped before the pop instruction: no full caller return, admission, completion or issued ID.",
        ],
    }
    if "selected" not in images:
        report["limits"].append("Selected-image static coverage is receipt-only: W27_SELECTED_CODE was not supplied.")
    _require(len(json.dumps(report).encode("utf-8")) < 12 * 1024, "actual report exceeds 12 KiB")
    return report
