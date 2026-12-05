"""Read-only qualification of the supplied W27/W28 hart-3 receipts and CODE.

The W28 input is a hook summary, not hart3.classify's retirement window.
No guest, loader, or device is run. At parking we check only the observed
call boundary and visit bookkeeping, never the parking body or predicates.
"""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import struct

import hart3 as h

END = 0x8400e7f0
PARK, PARK_LINK = 0x840400b2, 0x84045b44
SCOPE = "cold-pool-setup/actual-registers-and-worker-progress"
IMAGES = {
    "parent": h.CODES["child"],
    "child": "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c",
}
SOURCE_LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
SOURCES = {
    "routes.S": "3716d9eb4280fda72c1fba7d108cab01bc4bbb36ff59c7ce90f7e0794d9efe74",
    "setup.c": "580e43d7382634feb5b07ac38417f9e77c0f45100e40b6272d8316148cc926dc",
    "setup.ld": "10b6ce38f2b57fba8236966b85276ba8c0d3777146e3d6ecad1caaa1446e1804",
    "stationary.S": "dafc2b79f2f851351cf0d31729c249a9e6fe4f22fa4d47012fe242fdc7bdb536",
}
SECTIONS = {
    ".setup_leaf": (2214612172, 66),
    ".setup_builder": (2214612598, 212),
    ".setup_routes": (2214965248, 952),
    ".setup_text": (2214966200, 82),
}
PARK_FIELDS = {"park_call", "park_entry", "park_link_visits"}


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _env(name):
    path = os.environ.get(name)
    h.need(bool(path), f"missing supplied path: {name}")
    return Path(path)


def _ref_encoding(ref, raw, obj):
    if ref == _sha(raw):
        return "raw"
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if ref == _sha(canonical):
        return "normalized-json"
    return None


def _code(side):
    image = h.read_local(_env(f"W28_{side.upper()}_CODE"))
    h.need(len(image) == h.CODE_BYTES and _sha(image) == IMAGES[side],
           f"W28 {side} CODE pin mismatch")
    return image


def _build_pins(here, build, child):
    h.need(build["code"] == IMAGES["child"] and build["parent_code"] == IMAGES["parent"]
           and build["parent"] == h.PAIR, "W28 build/parent pins disagree")
    h.need(build["source_lock"] == SOURCE_LOCK and build["sources"] == SOURCES,
           "W28 build source pins disagree")
    for name, (pc, size) in SECTIONS.items():
        obs = build["sections"][name]
        start = pc - h.BASE
        h.need(obs["pc"] == pc and obs["bytes"] == size
               and start + size <= len(child) and obs["sha256"] == _sha(child[start:start + size]),
               f"W28 child CODE section mismatch: {name}")
    # The receipt declarations are pinned above. Report byte checks separately
    # when the named source artifacts are in this sandbox's receipt/repo tree.
    lock = here.parents[2] / "firmware" / "source-lock.json"
    lock_verified = lock.is_file()
    if lock_verified:
        h.need(_sha(h.read_local(lock)) == SOURCE_LOCK, "source-lock file pin mismatch")
    verified = []
    for name, pin in SOURCES.items():
        file = here / name
        if file.is_file():
            h.need(_sha(h.read_local(file)) == pin, f"source file pin mismatch: {name}")
            verified.append(name)
    return dict(source_lock_file_verified=lock_verified, source_files_verified=verified,
                source_lock_pin=SOURCE_LOCK, source_pins=dict(SOURCES),
                child_code_sections_verified=dict((name, size) for name, (_, size) in SECTIONS.items()))


def _in_code(code, pc, size=2):
    return h.pc_ok(pc) and h.BASE <= pc and pc - h.BASE + size <= len(code)


def _word(code, pc):
    h.need(_in_code(code, pc), "observed PC outside CODE")
    off = pc - h.BASE
    half = int.from_bytes(code[off:off + 2], "little")
    size = 4 if half & 3 == 3 else 2
    h.need(half & 0x1f != 0x1f and _in_code(code, pc, size), "unsupported/truncated instruction")
    return int.from_bytes(code[off:off + size], "little"), size


def _jal(pc, word, size):
    h.need(size == 4 and word & 127 == 0x6f, "expected a direct JAL in CODE")
    return (word >> 7 & 31, (pc + h.jal_offset(word)) & 0xffffffff, pc + size)


def _uvec(row, size, label):
    h.need(type(row) is list and len(row) == size and all(h.uint(v, 32) for v in row),
           f"invalid {label} row")
    return row


def _one(rows, size, label):
    h.need(type(rows) is list and len(rows) == 1, f"expected one {label} observation")
    return _uvec(rows[0], size, label)


def _owner_stream(code, counts, prefix, last, recorded):
    """Use measured order where given; otherwise require one byte-consistent order.

    Counts are a multiset, not an ordering. The digest is used only after an
    order has been obtained, never to choose amongst candidate orders.
    """
    visits = sum(counts.values())
    summary = dict(visits=visits, recorded_sha256=recorded, recomputed_sha256=None,
                   order_source="not-reconstructible")
    h.need(h.hex_id(recorded, r"[0-9a-f]{64}"), "invalid owner stream digest")
    if len(prefix) == visits:
        h.need(prefix[-1] == last, "last PC disagrees with complete measured order")
        order, source = prefix, "measured-prefix-is-complete"
    else:
        # Specialized to the once-per-PC W28 observation. Do not turn repeated
        # preinstruction samples into invented executions or order them by PC.
        if any(count != 1 for count in counts.values()):
            return summary
        h.need(last not in prefix, "once-visited final PC in incomplete prefix")
        edges = {}
        try:
            for pc in counts.keys() - {last}:
                word, size = _word(code, pc)
                # No RA or rs1 is invented. If an indirect transfer needs a
                # missing operand, do not infer order from that instruction.
                _, targets, _ = h.flow(dict(pc=pc, word=word.to_bytes(size, "little").hex()), 32)
                edges[pc] = set(targets) & counts.keys()
        except (KeyError, h.EvidenceError):
            return summary
        h.need(all(b in edges[a] for a, b in zip(prefix, prefix[1:])),
               "owner prefix contradicts CODE successors")
        todo, order = [tuple(prefix)], None
        for _ in range(8192):
            if not todo:
                break
            path = todo.pop()
            if len(path) == visits:
                if order is not None:
                    return dict(summary, order_source="ambiguous")
                order = path
                continue
            todo.extend(path + (pc,) for pc in edges[path[-1]] if pc not in path
                        and (pc == last) == (len(path) + 1 == visits))
        if todo:
            return dict(summary, order_source="search-bound")
        h.need(order is not None, "no CODE-consistent order for observed owner visits")
        source = "unique-from-prefix-counts-last-and-CODE"
    sha = hashlib.sha256()
    for pc in order:
        word, size = _word(code, pc)
        sha.update(struct.pack("<IIB", pc, word, size))
    computed = sha.hexdigest()
    h.need(computed == recorded, "owner stream hash mismatch")
    return dict(summary, recomputed_sha256=computed, order_source=source)


def _parking(row, code):
    pc, ra, _, n, last = _one(row["first_park"], 5, "first park")
    h.need((pc, ra, n, last) == (PARK, PARK_LINK, row["owner_instruction_visits"], row["last_owner_pc"])
           and row["terminal_pc"] == pc and h.uint(row["park_visits"], 32) and row["park_visits"] > 0,
           "park observation does not join the W28 owner summary")
    site = PARK_LINK - 4  # the fixed source hook in work_trace.py
    word, size = _word(code, site)
    h.need(size == 4 and word >> 7 & 31 == 1 and site + size == ra,
           "parking source is not a linked instruction at the recorded link")
    if word & 127 == 0x6f:
        _, static_target, _ = _jal(site, word, size)
    else:
        h.need(word & 127 == 0x67 and word >> 12 & 7 == 0, "unsupported parking call encoding")
        # No indirect base operand is in this receipt.
        static_target = None
    summary = dict(first_park_pc=pc, terminal_pc=row["terminal_pc"], park_visits=row["park_visits"],
                   callsite=site, source_link=ra, decoded_direct_target=static_target,
                   callsite_fetches=None, confirmed_arrivals=None, last_confirmed_target=None,
                   park_link_visits=None, resume_status="unmeasured")
    fields = PARK_FIELDS & row.keys()
    h.need(not fields or fields == PARK_FIELDS, "incomplete parking hook fields")
    if not fields:
        return summary  # the static call plus observed park RA do not prove traversal or non-resumption

    calls, arrivals, resumes = (row[k] for k in ("park_call", "park_entry", "park_link_visits"))
    h.need(type(calls) is list and 1 <= len(calls) <= 2048 and type(arrivals) is list
           and 1 <= len(arrivals) <= len(calls) and type(resumes) is list and len(resumes) <= h.MAX_ROWS,
           "missing or unbounded parking hook observations")
    for call in calls:
        src, encoded, target, link, _ = _uvec(call, 5, "parking callsite")
        h.need((src, encoded, link) == (site, word, ra) and _in_code(code, target)
               and (static_target is None or target == static_target), "parking callsite contradicts CODE")
    prev = -1
    for arrival in arrivals:
        target, observed_ra, sp, index = _uvec(arrival, 4, "parking arrival")
        h.need(prev < index < len(calls), "invalid parking arrival issue index")
        h.need([target, observed_ra, sp] == calls[index][2:],
               "parking arrival does not match its indexed call/link/SP")
        prev = index
    h.need(arrivals[-1][1] == ra, "last confirmed parking call has the wrong link")
    for resume in resumes:
        link_pc, _, _ = _uvec(resume, 3, "parking link visit")
        h.need(link_pc == ra, "parking link visit is not at the source link")
    # A callsite fetch may not have an arrival; an arrival is not a link visit.
    # A positive link-hook observation would not by itself be a retired return.
    return dict(summary, callsite_fetches=len(calls), confirmed_arrivals=len(arrivals),
                last_confirmed_target=arrivals[-1][0], park_link_visits=len(resumes),
                resume_status="source-link-visit-observed" if resumes else "not-observed")


def _worker(row, code):
    h.keys(row, "before_first_park_blocks caller end entry first_park first_pcs hart last_owner_pc "
           "original_link_visits outgoing owner owner_instruction_visits owner_stream park_visits pc_counts "
           "pending registration_observed terminal_pc", "park_call park_entry park_link_visits")
    h.need((row["hart"], row["owner"], row["end"]) == (h.HART, h.ENTRY, END), "wrong hart-3 owner extent")
    cpc, cword, csp = _one(row["caller"], 3, "incoming instruction")
    epc, era, esp = _one(row["entry"], 3, "owner entry")
    word, size = _word(code, cpc)
    h.need(cword == word and _jal(cpc, word, size) == (1, h.ENTRY, h.LINK)
           and (epc, era, esp) == (h.ENTRY, h.LINK, csp), "incoming call/entry link or SP mismatch")
    h.need(row["original_link_visits"] == [] and row["registration_observed"] is False,
           "unexpected original-link visit or registration evidence")

    rows, counts, prev = row["pc_counts"], {}, h.ENTRY - 2
    h.need(type(rows) is list and 1 <= len(rows) <= (END - h.ENTRY) // 2, "invalid owner PC counts")
    for item in rows:
        pc, count = _uvec(item, 2, "owner PC count")
        h.need(h.ENTRY <= pc < END and h.pc_ok(pc) and prev < pc and 0 < count <= h.MAX_ROWS,
               "invalid owner PC/count ordering")
        counts[pc], prev = count, pc
    n, prefix, last = (row[k] for k in ("owner_instruction_visits", "first_pcs", "last_owner_pc"))
    h.need(h.uint(n, 32) and 1 <= n <= h.MAX_ROWS and sum(counts.values()) == n
           and counts.get(h.ENTRY) == 1 and h.SITE not in counts, "owner visit counts disagree")
    h.need(type(prefix) is list and len(prefix) == min(12, n) and prefix[0] == h.ENTRY
           and all(h.pc_ok(pc) for pc in prefix) and all(k <= counts.get(pc, 0) for pc, k in Counter(prefix).items())
           and h.pc_ok(last) and last in counts, "invalid measured owner prefix or last PC")

    outgoing = row["outgoing"]
    h.need(type(outgoing) is list and len(outgoing) == 1, "expected one outgoing transfer record")
    out = outgoing[0]
    h.keys(out, "arrivals first_ordinal issued link link_visits pc rd sp target word")
    h.need(all(h.uint(v, 32) for v in out.values()), "invalid outgoing fields")
    pc = out["pc"]
    word, size = _word(code, pc)
    h.need(pc == last and out["first_ordinal"] == n and out["word"] == word
           and out["rd"] == 0 and _jal(pc, word, size) == (0, out["target"], out["link"])
           and _in_code(code, out["target"]) and not h.ENTRY <= out["target"] < END,
           "outgoing transfer is not the recorded final-owner JAL x0")
    h.need(out["arrivals"] == out["issued"] == counts[pc] == 1
           and out["link_visits"] == 0 and row["pending"] is None, "missing confirmed outgoing arrival")
    return dict(incoming_call=dict(pc=cpc, target=epc, link=era, rd=1, sp_matches_entry=True),
                outgoing=dict(pc=pc, target=out["target"], rd=0, writes_link=False,
                              encoded_fallthrough=out["link"], issues=out["issued"], arrivals=out["arrivals"]),
                owner_stream=_owner_stream(code, counts, prefix, last, row["owner_stream"]),
                original_link_visits=0, parking=_parking(row, code), registration_observed=False)


def check():
    """Validate the supplied receipts; return a small JSON-ready summary."""
    here, prev = _env("W28_HERE").resolve(), _env("W27_HERE").resolve()
    old_raw = h.read_local(prev / "BOOT.json")
    callers_raw = h.read_local(prev / "CALLERS.json")
    history = h.history(old_raw, callers_raw)
    old, callers = h.parse(old_raw), h.parse(callers_raw)
    boot = h.parse(h.read_local(here / "BOOT.json"))
    pair_raw = h.read_local(here / "PAIR.json")
    pair = h.parse(pair_raw)
    h.need(boot["schema"] == "w28-pool-setup/v1" and boot["scope"] == SCOPE
           and boot["physical"] is False and boot["observer_writes"] is False and pair["physical"] is False,
           "W28 receipt/scope mismatch")
    pair_mode = _ref_encoding(boot["pair"], pair_raw, pair)
    h.need(pair_mode is not None, "W28 BOOT does not pin the supplied PAIR")
    images = {side: _code(side) for side in IMAGES}
    pins = _build_pins(here, pair["build"], images["child"])
    pins.update(w27_callers=h.CALLERS_SHA, w27_pair=h.PAIR, w28_pair=boot["pair"],
                w28_pair_encoding=pair_mode, w28_previous_matches_w27_boot_as=
                _ref_encoding(boot.get("previous"), old_raw, old))

    archive = {}
    raw_parent = os.environ.get("W28_SELECTED_CODE")
    w27_parent_bytes = False
    if raw_parent:
        selected = h.read_local(Path(raw_parent))
        # 'Selected' need not mean W27 parent. Only join on exact CODE identity.
        w27_parent_bytes = len(selected) == h.CODE_BYTES and _sha(selected) == h.CODES["parent"]
        if w27_parent_bytes:
            for edge in callers["edges"]:
                h.need(_word(selected, edge["pc"]) == (int.from_bytes(bytes.fromhex(edge["word"]), "little"), 4),
                       "W27 parent CODE disagrees with pinned caller listing")
    for side, cohort in history["cohorts"].items():
        archive[side] = dict(code_sha256=cohort["code_sha256"],
                             code_bytes_verified=side == "child" or w27_parent_bytes,
                             first_hit=cohort["hart3_first_hit"], listed_producer_visits=0,
                             public_marker_visits=cohort["public_marker_visits_all_harts"])

    workers = {}
    for side, code in images.items():
        cohort = boot["cohorts"][side]
        h.need(cohort["pre"]["code"] == dict(base=h.BASE, bytes=h.CODE_BYTES, sha256=IMAGES[side]),
               "W28 cohort CODE pin disagrees with image")
        counts = cohort["secondary_visits"]
        expected = old["cohorts"][side]["visits"]
        h.need(type(counts) is dict and counts == expected and all(h.uint(v, 32) for v in counts.values()),
               "W28 secondary marker counts disagree with scoped cold observations")
        for edge in callers["edges"]:
            # W28 parent is W27 child by SHA; W28 child retains the listed sites.
            h.need(_word(code, edge["pc"]) == (int.from_bytes(bytes.fromhex(edge["word"]), "little"), 4),
                   "CODE disagrees with pinned secondary caller listing")
        worker = _worker(boot["workers"][side]["3"], code)
        first = archive[side]["first_hit"]
        h.need((worker["incoming_call"]["target"], worker["incoming_call"]["link"]) == (first["pc"], first["ra"]),
               "W28 call boundary disagrees with independent W27 first hit")
        workers[side] = dict(worker, code_sha256=IMAGES[side], listed_producer_visits=counts[f"edge-{h.SITE:08x}"],
                             public_marker_visits={name: counts[name] for name in h.PUBLIC})

    return dict(schema="w28-hart3-review/v1", hart=h.HART, physical=False, observer_writes=False, pins=pins,
                w27=dict(scope=history["scope"], cohorts=archive, incoming_call=None, return_status="unproven"),
                w28=dict(scope=SCOPE, cohorts=workers),
                listed_producer=dict(pc=h.SITE, target=h.PUT, status="listed-not-visited"),
                device_handoff="not-observed",
                observation_limit="Passive hooks only; no retirement window, device-delivery evidence or hardware claim.")
