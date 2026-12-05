"""Read-only classification of W27 hook summaries and bounded retirement evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat

BASE, CODE_BYTES = 0x84000000, 1099244
HART, ENTRY, LINK = 3, 0x8400e3fc, 0x84000a6c
SITE, PUT, SITE_WORD = 0x8400e680, 0x84004d0e, "ef60efe8"
PUBLIC = dict(secondary_put=PUT, secondary_pop=0x84004d80,
              secondary_select=0x84059800, secondary_C=0x8405981c)
CALLERS_SHA = "64a904d060984bbd72bb06c79e55647c3a1bace613efebcc5f2e7b5374c044ac"
PAIR = "383c7f15e0180b6d2f443a006e8fe09e595a773747313f91d84fee52ea7cc9a3"
CODES = {
    "child": "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71",
    "parent": "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a",
}
COLD_SCOPE = "two-fresh-checked-resets/passive-secondary-public-edges"
MAX_BYTES, MAX_ROWS, MAX_SPANS, MAX_DEPTH = 8 << 20, 32768, 128, 32


class EvidenceError(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise EvidenceError(reason)


def keys(obj, required, optional=""):
    need(type(obj) is dict, "expected object")
    want = set(required.split())
    need(want <= obj.keys() <= want | set(optional.split()),
         "missing or unsupported fields (required: " + required + ")")


def uint(x, bits):
    return type(x) is int and 0 <= x < (1 << bits)


def pc_ok(x, bits=32):
    return uint(x, bits) and x % 2 == 0


def hex_id(s, regex):
    return type(s) is str and re.fullmatch(regex, s) is not None


def read_local(path):
    info = path.stat()
    need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_BYTES,
         "expected a bounded regular JSON file")
    with path.open("rb") as f:
        raw = f.read(MAX_BYTES + 1)
    need(len(raw) <= MAX_BYTES, "JSON file exceeds limit")
    return raw


def parse(raw):
    def pairs(items):
        obj = dict(items)
        need(len(obj) == len(items), "duplicate JSON key")
        return obj

    def bad_number(_):
        raise EvidenceError("expected integer JSON numbers")

    need(len(raw) <= MAX_BYTES, "JSON exceeds limit")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_float=bad_number, parse_constant=bad_number)
    except (ValueError, RecursionError) as exc:
        raise EvidenceError(f"invalid JSON: {exc}") from None


def machine(word):
    need(hex_id(word, r"(?:[0-9a-f]{4}|[0-9a-f]{8})"), "bad instruction bytes")
    v = int.from_bytes(bytes.fromhex(word), "little")
    n = 4 if v & 3 == 3 else 2
    need(len(word) == 2 * n and v & 0x1f != 0x1f, "unsupported instruction length")
    return v, n


def signed(v, bits):
    sign = 1 << (bits - 1)
    return (v ^ sign) - sign


def jal_offset(v):
    return signed(((v >> 31) << 20) | ((v >> 12 & 255) << 12)
                  | ((v >> 20 & 1) << 11) | ((v >> 21 & 1023) << 1), 21)


def indirect(row, xlen, fall, rd, reg, imm):
    is_ret = rd == 0 and reg == 1 and imm == 0
    need(is_ret or rd == 1, "unsupported indirect jump or link register")
    if reg in (0, 1):
        need("rs1" not in row, "unexpected rs1 sample")
        base = row["ra"] if reg == 1 else 0
    else:
        sample = row.get("rs1")
        need(type(sample) is list and len(sample) == 2 and type(sample[0]) is int
             and sample[0] == reg and uint(sample[1], xlen), "missing/mismatched rs1 sample")
        base = sample[1]
    target = (base + imm) & ((1 << xlen) - 2)
    return ("ret" if is_ret else "call"), (target,), fall


def flow(row, xlen):
    """Decode bounded control flow, not branch predicates or ordinary data effects."""
    v, n = machine(row["word"])
    pc, mask = row["pc"], (1 << xlen) - 1
    fall = (pc + n) & mask
    if n == 4 and v & 127 == 0x67:
        need(v >> 12 & 7 == 0, "unsupported JALR encoding")
        return indirect(row, xlen, fall, v >> 7 & 31, v >> 15 & 31, signed(v >> 20, 12))
    if n == 2 and v & 0xf07f in (0x8002, 0x9002):
        reg = v >> 7 & 31
        need(reg != 0, "reserved compressed jump or breakpoint")
        return indirect(row, xlen, fall, v >> 12 & 1, reg, 0)
    need("rs1" not in row, "unexpected rs1 sample")
    if n == 4:
        op, rd, f = v & 127, v >> 7 & 31, v >> 12 & 7
        if op == 0x6f:
            need(rd in (0, 1), "unsupported JAL link register")
            return ("call" if rd else "jump"), ((pc + jal_offset(v)) & mask,), fall
        if op == 0x63:
            need(f in (0, 1, 4, 5, 6, 7), "reserved branch")
            off = ((v >> 31) << 12) | ((v >> 7 & 1) << 11) | ((v >> 25 & 63) << 5) | ((v >> 8 & 15) << 1)
            return "branch", (fall, (pc + signed(off, 13)) & mask), fall
        # Ordinary fall-through groups; no exception/privilege returns or custom opcodes.
        need(op in (0x03, 0x0f, 0x13, 0x17, 0x23, 0x2f, 0x33, 0x37)
             or (xlen == 64 and op in (0x1b, 0x3b))
             or (op == 0x73 and (f in (1, 2, 3, 5, 6, 7) or v == 0x10500073)),
             "unsupported 32-bit instruction group")
    else:
        q, f = v & 3, v >> 13
        if q == 1 and (f == 5 or (f == 1 and xlen == 32)):
            off = (((v >> 12 & 1) << 11) | ((v >> 11 & 1) << 4) | ((v >> 9 & 3) << 8)
                   | ((v >> 8 & 1) << 10) | ((v >> 7 & 1) << 6) | ((v >> 6 & 1) << 7)
                   | ((v >> 3 & 7) << 1) | ((v >> 2 & 1) << 5))
            return ("call" if f == 1 else "jump"), ((pc + signed(off, 12)) & mask,), fall
        if q == 1 and f in (6, 7):
            off = (((v >> 12 & 1) << 8) | ((v >> 10 & 3) << 3) | ((v >> 5 & 3) << 6)
                   | ((v >> 3 & 3) << 1) | ((v >> 2 & 1) << 5))
            return "branch", (fall, (pc + signed(off, 9)) & mask), fall
        need(f in ((0, 2, 3, 6, 7), (0, 1, 2, 3, 4), (0, 2, 3, 4, 6, 7))[q]
             and not (q == 0 and f == 0 and not (v & 0x1fe0)),
             "unsupported compressed instruction group")
    return "linear", (fall,), fall


def listed(status):
    return dict(owner=ENTRY, pc=SITE, target=PUT, rd=1, word=SITE_WORD,
                link=SITE + 4, status=status)


def history(boot_raw, callers_raw):
    """Validate just the scoped, known W27 cold observations from native JSON."""
    need(len(callers_raw) <= MAX_BYTES and hashlib.sha256(callers_raw).hexdigest() == CALLERS_SHA,
         "CALLERS.json is not the referenced W27 artifact")
    boot, callers = parse(boot_raw), parse(callers_raw)
    keys(boot, "caller_evidence cohorts observer_writes pair physical previous schema scope sites")
    keys(callers, "code edges existing_hooks listing pair physical public_arrivals scope")
    need(boot["schema"] == "w27-secondary-cold/v1" and boot["scope"] == COLD_SCOPE
         and boot["observer_writes"] is False and boot["physical"] is False
         and callers["physical"] is False and boot["caller_evidence"] == CALLERS_SHA
         and callers["pair"] == boot["pair"] == PAIR, "W27 reference/scope mismatch")
    edges, sites = {}, dict(PUBLIC)
    need(type(callers["edges"]) is list and len(callers["edges"]) == 19, "incomplete W27 edge list")
    for edge in callers["edges"]:
        keys(edge, "owner pc rd target word")
        owner, pc, rd, target = (edge[k] for k in ("owner", "pc", "rd", "target"))
        v, n = machine(edge["word"])
        need(pc_ok(owner) and pc_ok(pc) and owner <= pc and pc not in edges
             and uint(rd, 1) and n == 4 and v & 127 == 0x6f and (v >> 7 & 31) == rd
             and pc + jal_offset(v) == target and target in (PUT, PUBLIC["secondary_pop"]),
             "invalid W27 listed producer edge")
        edges[pc] = edge
        sites.update({f"edge-{pc:08x}": pc, f"caller-{owner:08x}": owner})
    need(edges.get(SITE) == dict(owner=ENTRY, pc=SITE, rd=1, target=PUT, word=SITE_WORD)
         and sites == boot["sites"] and len(sites) == 35, "W27 watch-set mismatch")
    first = [[HART, f"caller-{ENTRY:08x}", ENTRY, LINK],
             [5, "caller-8400cb0e", 0x8400cb0e, 0x8400e800]]
    keys(boot["cohorts"], "parent child")
    keys(callers["code"], "parent child selected")
    cohorts = {}
    for side, sha in CODES.items():
        row = boot["cohorts"][side]
        keys(row, "allocated_ids builder capacity descriptor_effects first inherited_cohort park pre visits")
        keys(row["pre"], "code runtime_data")
        need(row["pre"]["code"] == dict(base=BASE, bytes=CODE_BYTES, sha256=sha)
             and callers["code"][side] == sha, "unexpected W27 code identity")
        counts = row["visits"]
        need(type(counts) is dict and counts.keys() == sites.keys() and row["first"] == first
             and all(type(counts[k]) is int and counts[k] == int(k in (first[0][1], first[1][1]))
                     for k in sites), "missing or inconsistent W27 first hits/counters")
        cohorts[side] = dict(code_sha256=sha, hart3_first_hit=dict(pc=ENTRY, ra=LINK, visits=1),
                             producer_site_visits_all_harts={k: counts[k] for k in sites if k.startswith("edge-")},
                             public_marker_visits_all_harts={k: counts[k] for k in PUBLIC})
    return dict(hart=HART, scope=COLD_SCOPE, cohorts=cohorts, listed_producer_edge=listed("listed-only"),
                incoming_call=None, own_pcs=None, child_calls=None, return_status="unproven",
                registration="not-established")


def classify(capture, layout):
    """Classify one invocation from an incoming retirement to a same-hart snapshot."""
    keys(capture, "schema capture_id code_sha256 xlen physical observer_writes retired snapshot")
    keys(layout, "schema code_sha256 spans")
    xlen, run, sha = (capture[k] for k in ("xlen", "capture_id", "code_sha256"))
    need(capture["schema"] == "hart3-retire/v1" and layout["schema"] == "hart3-layout/v1"
         and type(xlen) is int and xlen in (32, 64) and hex_id(run, r"[a-zA-Z0-9_.-]{1,64}")
         and hex_id(sha, r"[0-9a-f]{64}") and layout["code_sha256"] == sha
         and capture["physical"] is False and capture["observer_writes"] is False, "capture/layout mismatch")
    spans, ends, last = layout["spans"], {}, BASE
    need(type(spans) is list and 1 <= len(spans) <= MAX_SPANS, "layout span limit")
    for span in spans:
        need(type(span) is list and len(span) == 2, "expected [entry, end] span")
        lo, hi = span
        need(pc_ok(lo) and pc_ok(hi) and last <= lo < hi <= BASE + CODE_BYTES,
             "unordered, overlapping or out-of-scope span")
        ends[lo], last = hi, hi
    need(ENTRY in ends, "layout lacks hart 3 entry")

    def fits(start, pc, size=2):
        return start <= pc and pc + size <= ends[start]

    def state(row):
        need(uint(row["hart"], 3) and uint(row["seq"], 64) and pc_ok(row["pc"], xlen)
             and uint(row["ra"], xlen), "invalid hart retirement state")

    snap = capture["snapshot"]
    keys(snap, "capture_id hart seq pc ra")
    state(snap)
    need(snap["hart"] == HART and snap["capture_id"] == run, "snapshot is not from the same hart/capture")
    rows = capture["retired"]
    need(type(rows) is list and 1 <= len(rows) <= MAX_ROWS, "trace row limit")
    h3 = []
    for row in rows:
        keys(row, "hart seq pc ra word next_pc next_ra", "rs1")
        state(row)
        machine(row["word"])
        need(pc_ok(row["next_pc"], xlen) and uint(row["next_ra"], xlen), "invalid post-state")
        if "rs1" in row:
            reg = row["rs1"]
            need(type(reg) is list and len(reg) == 2 and uint(reg[0], 5) and uint(reg[1], xlen),
                 "invalid rs1 sample")
        if row["hart"] == HART:
            h3.append(row)
    need(h3, "no hart 3 retirement evidence")
    for row, nxt in zip(h3, h3[1:] + [snap]):
        need((row["seq"] + 1, row["next_pc"], row["next_ra"]) == (nxt["seq"], nxt["pc"], nxt["ra"]),
             "gap, reorder or discontinuous hart 3 boundary")

    seen = {}

    def check(row, owner):
        pc, word = row["pc"], row["word"]
        need(fits(owner, pc, len(word) // 2), "retirement outside active frame span")
        need(seen.setdefault(pc, word) == word, "instruction bytes changed within capture")
        if sha in CODES.values() and pc == SITE:
            need(owner == ENTRY and word == SITE_WORD, "W27 producer instruction mismatch")
        kind, targets, fall = flow(row, xlen)
        need(row["next_pc"] in targets, "successor contradicts retired encoding")
        if kind != "linear":
            need(row["next_ra"] == (fall if kind == "call" else row["ra"]), "incorrect link/RA transition")
        return kind, fall

    start = h3[0]
    caller = next((lo for lo in ends if fits(lo, start["pc"])), None)
    need(caller is not None and caller != ENTRY and fits(caller, LINK), "unscoped original caller")
    kind, fall = check(start, caller)
    need(kind == "call" and fall == LINK and start["next_pc"] == ENTRY, "no witnessed incoming call/link")
    incoming = dict(pc=start["pc"], seq=start["seq"], word=start["word"], target=ENTRY, link=LINK)

    frames = [(ENTRY, LINK, None)]  # (entry, expected return link, direct-child result if applicable)
    own, children = [], []
    ret, resume_seq = None, None
    for i, row in enumerate(h3[1:], 1):
        owner, link, direct = frames[-1]
        kind, fall = check(row, owner)
        dst, pc = row["next_pc"], row["pc"]
        if len(frames) == 1:
            own.append(pc)
        if direct is not None:
            direct["own_instruction_count"] += 1
        if kind == "call":
            need(dst in ends and fits(owner, fall) and len(frames) < MAX_DEPTH,
                 "unscoped child/continuation or call-depth limit")
            child = None
            if len(frames) == 1:
                child = dict(site=pc, seq=row["seq"], word=row["word"], target=dst, link=fall,
                             own_instruction_count=0, return_edge=None)
                children.append(child)
            frames.append((dst, fall, child))
        elif kind == "ret":
            need(row["ra"] == link and dst == link, "return does not match active frame link")
            edge = dict(pc=pc, seq=row["seq"], target=dst)
            frames.pop()
            if direct is not None:
                direct["return_edge"] = edge
            if not frames:
                ret = edge
                if i + 1 < len(h3):
                    resume = h3[i + 1]  # already joined to this exact post-return PC/RA
                    check(resume, caller)
                    resume_seq = resume["seq"]
                break
        else:
            need(fits(owner, dst), "unlinked transfer outside active frame")

    if frames:
        need(fits(frames[-1][0], snap["pc"]), "snapshot outside active frame")
    status = ("pending-at-snapshot" if ret is None else
              "returned-to-link-only" if resume_seq is None else "returned-and-resumed")
    for child in children:
        child["status"] = "pending-at-snapshot" if child["return_edge"] is None else "returned-to-parent-link"
    hits = sum((c["site"], c["word"], c["target"]) == (SITE, SITE_WORD, PUT) for c in children)
    return dict(hart=HART, capture_id=run, code_sha256=sha, incoming_call=incoming, own_pcs=own,
                child_calls=children, return_status=status, return_edge=ret, caller_resume_seq=resume_seq,
                snapshot=dict(snap), active_frames=[e for e, _, _ in frames],
                listed_producer_edge=listed("matched-in-window" if hits else "listed-not-seen-in-window"),
                matching_listed_calls=hits, registration="not-established")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_subparsers(dest="mode", required=True)
    ref = mode.add_parser("history", help="native W27 cold BOOT/CALLERS summaries")
    ref.add_argument("w27_dir", type=Path)
    dyn = mode.add_parser("trace", help="local normalized retirements and independent code spans")
    dyn.add_argument("capture", type=Path)
    dyn.add_argument("layout", type=Path)
    a = parser.parse_args(argv)
    try:
        if a.mode == "history":
            result = history(read_local(a.w27_dir / "BOOT.json"), read_local(a.w27_dir / "CALLERS.json"))
        else:
            result = classify(parse(read_local(a.capture)), parse(read_local(a.layout)))
    except (EvidenceError, OSError) as exc:
        parser.exit(2, f"evidence rejected: {exc}\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
