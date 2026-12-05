"""Read-only W27 role 05 review of the 24 completed single secondary returns.

The source-operation reference, static instruction checks, and observations
are separate. No guest code is run; in particular this is not a replay runner.
"""

import hashlib
import json
import os
from pathlib import Path
import re


BASE = 0x84000000
PUBLIC, SITE, MASK, CURSOR_SH, TAIL, POP = (
    0x84004D0E, 0x84004D22, 0x84004D5A, 0x84004D6E, 0x84004D7C, 0x84004D80
)
ACQUIRE, STATUS_PC, RELEASE, HELPERS_END = 0x840064B4, 0x840064F4, 0x8400651C, 0x8400655C
SELECT, BODY, BODY_SIZE = 0x84059800, 0x8405981C, 56
LINK = 0x46510010
RAM, SEM, GP = 0x3E900000, 0x1EC03000, 0x3E9013A8
PROD, TAB, TOTAL, REG_PROD, LOCK = (GP + x for x in (0x7D8, 0x7E0, 0x7E4, 0x7EC, 0x800))
CONS, STATS_PTR, STATS = 0x3E901BA4, 0x3E901F08, 0x3E904000
N, R = 0x4000, 0x7000
PAIR_PIN = "383c7f15e0180b6d2f443a006e8fe09e595a773747313f91d84fee52ea7cc9a3"
PARENT_PIN = "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a"
CHILD_PIN = "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71"
SOURCE_PIN = "d4a67a21e46fc163ac40ae830a656d7d8e68d35ae2dfa295a417901632d4edbb"
HARTS = (0, 1, 2, 3, 4, 7)
# (old slot, resident count INCLUDING held-back entry, returned ID)
CASES = {"empty": (33, 1, 0), "middle": (16, 7, 257),
         "last": (N - 1, 5, N - 1), "last-room": (N - 2, N - 1, N - 2)}


class ReviewError(ValueError):
    pass


def _need(ok, reason):
    if not ok:
        raise ReviewError(reason)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _pin(value):
    _need(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), "invalid SHA-256 pin")
    return value


def _read(path, digest=None):
    data = path.read_bytes()
    if digest is not None:
        _need(_sha(data) == _pin(digest), f"SHA-256 mismatch: {path.name}")
    return data


def _receipt(here, name, digest=None):
    return json.loads(_read(here / name, digest))


def _read_index(replay, pin):
    return _receipt(replay, "index.json", _pin(pin))


def _env(name):
    _need(bool(os.environ.get(name)), f"missing {name}")
    return Path(os.environ[name])


def _slice(code, pc, size):
    off = pc - BASE
    _need(0 <= off and off + size <= len(code), "PC outside pinned CODE")
    return code[off:off + size]


def _insn(code, pc):
    _need(pc % 2 == 0, "unaligned instruction PC")
    word = int.from_bytes(_slice(code, pc, 2), "little")
    if word & 3 != 3:
        return word, 2
    _need(word & 31 != 31, "unexpected instruction length")
    return int.from_bytes(_slice(code, pc, 4), "little"), 4


def _block(code, pc, end):
    out = {}
    while pc < end:
        out[pc] = insn = _insn(code, pc)
        pc += insn[1]
    _need(pc == end, "misaligned block extent")
    return out


def _mem(insn):
    """Return (direction, byte width, base register) for integer loads/stores."""
    w, n = insn
    if n == 4:
        op, f = w & 127, (w >> 12) & 7
        if op == 3 and f in (0, 1, 2, 4, 5):
            return "r", 1 << (f & 3), (w >> 15) & 31
        if op == 0x23 and f < 3:
            return "w", 1 << f, (w >> 15) & 31
    elif w & 3 in (0, 2) and w >> 13 in (2, 6):  # C.LW/SW and SP forms
        return ("r" if w >> 13 == 2 else "w", 4,
                2 if w & 3 == 2 else 8 + ((w >> 7) & 7))
    return None


def _signed(x, bits):
    sign = 1 << (bits - 1)
    return (x ^ sign) - sign


def _jal(insn, pc):
    w, n = insn
    _need(n == 4 and w & 127 == 0x6F, "expected a 32-bit JAL")
    imm = ((w >> 31) << 20) | ((w >> 21 & 1023) << 1) | ((w >> 20 & 1) << 11) | (w & 0xFF000)
    return (w >> 7) & 31, pc + _signed(imm, 21)


def _fixed_call_or_tail(code, pc):
    insn = _insn(code, pc)
    word, n = insn
    if n == 4 and word & 127 == 0x6F:
        return _jal(insn, pc)
    # An unrelaxed static call/tail can use AUIPC immediately before JALR.
    upper, m = _insn(code, pc - 4)
    rs1 = (word >> 15) & 31
    _need(n == m == 4 and word & 0x707F == 0x67 and upper & 127 == 0x17
          and rs1 != 0 and rs1 == (upper >> 7) & 31, "expected a fixed call or tail target")
    target = pc - 4 + _signed(upper & 0xFFFFF000, 32) + _signed(word >> 20, 12)
    return (word >> 7) & 31, target & 0xFFFFFFFE


def _edges(insn, pc):
    """Static control-flow edges only. None is fallthrough, () is return."""
    w, n = insn
    if n == 4:
        op = w & 127
        if op == 0x63:
            imm = ((w >> 31) << 12) | ((w >> 7 & 1) << 11) | ((w >> 25 & 63) << 5) | ((w >> 8 & 15) << 1)
            return pc + 4, pc + _signed(imm, 13)
        if op == 0x6F:
            rd, target = _jal(insn, pc)
            _need(rd == 0, "unexpected call in static block")
            return (target,)
        if w == 0x8067:  # ret
            return ()
        _need(op not in (0x67, 0x73), "unexpected indirect/system transfer in static block")
    else:
        q, f = w & 3, w >> 13
        if q == 1 and f in (6, 7):
            imm = ((w >> 12 & 1) << 8) | ((w >> 10 & 3) << 3) | ((w >> 5 & 3) << 6) | ((w >> 3 & 3) << 1) | ((w >> 2 & 1) << 5)
            return pc + 2, pc + _signed(imm, 9)
        if q == 1 and f == 5:
            imm = ((w >> 12 & 1) << 11) | ((w >> 11 & 1) << 4) | ((w >> 9 & 3) << 8) | ((w >> 8 & 1) << 10) | ((w >> 7 & 1) << 6) | ((w >> 6 & 1) << 7) | ((w >> 3 & 7) << 1) | ((w >> 2 & 1) << 5)
            return (pc + _signed(imm, 12),)
        if w == 0x8082:  # C.JR ra
            return ()
        _need(not (q == 1 and f == 1 or q == 2 and f == 4 and w & 0x7C == 0),
              "unexpected compressed transfer in static block")
    return None


def _c_paths(code):
    """Non-stack access sites on the static body paths, without evaluating branches.

    The actual pointer read and trace select a matching path later. No register
    values, effective addresses, data, or guest events are generated here.
    """
    block = _block(code, BODY, BODY + BODY_SIZE)
    paths = set()
    todo = [(BODY, frozenset(), ())]
    visits = 0
    while todo:
        pc, seen, accesses = todo.pop()
        visits += 1
        _need(visits <= 128 and pc in block and pc not in seen, "unexpected C control-flow extent")
        insn = block[pc]
        mem = _mem(insn)
        if mem and mem[2] != 2:
            accesses += ((pc, *mem[:2]),)
        edges = _edges(insn, pc)
        if edges == ():
            paths.add(accesses)
        else:
            for nxt in ((pc + insn[1],) if edges is None else edges):
                todo.append((nxt, seen | {pc}, accesses))
    _need(len(paths) == 2, "expected two static C access paths")
    return paths


def _moves_return(insn):
    w, n = insn
    if n == 2:
        return w >> 12 == 8 and w & 3 == 2 and (w >> 7 & 31, w >> 2 & 31) == (15, 10)
    if (w >> 7) & 31 != 15:
        return False
    if w & 127 == 0x13:
        return (w >> 20, w >> 15 & 31, w >> 12 & 7) == (0, 10, 0)
    return (w & 127 == 0x33 and w >> 25 == 0 and w >> 12 & 7 in (0, 6)
            and {w >> 15 & 31, w >> 20 & 31} == {0, 10})


def _static(here, build, parent, child):
    linked = _receipt(here, "LINKED.json")
    _need(linked["pair"] == PAIR_PIN and linked["elf"] == build["elf"] and linked["physical"] is False,
          "linked receipt is not for this pair")
    for section, symbol, pc, size in (
        (".put_hook", "w27_hook", SITE, 4), (".put_select", "w27_select", SELECT, 28),
        (".put_text", "w27_put_owned", BODY, BODY_SIZE),
    ):
        rec, listing = build["sections"][section], linked["ghidra"][symbol]
        _need((rec["symbol"], rec["pc"], rec["bytes"]) == (symbol, pc, size)
              and (listing["pc"], listing["bytes"]) == (pc, size)
              and _sha(_slice(child, pc, size)) == rec["sha256"], f"wrong extent/content for {symbol}")
    for pc, size in ((MASK, POP - MASK), (ACQUIRE, HELPERS_END - ACQUIRE)):
        _need(_slice(child, pc, size) == _slice(parent, pc, size), "native tail or helpers changed")
    for pc, target in ((SITE, SELECT), (SELECT + 16, MASK)):
        _need(_jal(_insn(child, pc), pc) == (0, target), "wrong static hook or rejoin")
    for pc, rd, target in ((SELECT + 8, 1, BODY), (SITE - 4, 1, ACQUIRE), (TAIL, 0, RELEASE)):
        _need(_fixed_call_or_tail(child, pc) == (rd, target), "wrong static C/native call or tail")
    moves = [insn for insn in _block(child, SELECT + 12, SELECT + 16).values() if insn != (1, 2)]
    _need(len(moves) == 1 and _moves_return(moves[0]), "missing C return-value handoff to a5")
    tail = _block(child, MASK, CURSOR_SH + 4)
    store = _mem(tail[CURSOR_SH])
    _need(build["preserved_native_mask"] == MASK and store and store[:2] == ("w", 2)
          and all(_edges(insn, pc) is None for pc, insn in tail.items()),
          "expected original straight-line mask-to-SH suffix")
    return _c_paths(child), _block(parent, SITE + 4, MASK)


def _loc(regions, at, size):
    for base, blob in regions.items():
        off = at - base
        if 0 <= off and off + size <= len(blob):
            return blob, off
    raise ReviewError("access outside complete photographed regions")


def _value(regions, at, size):
    blob, off = _loc(regions, at, size)
    return int.from_bytes(blob[off:off + size], "little")


def _photos(replay, refs, sizes, cache):
    _need(set(refs) == {hex(base) for base in sizes}, "wrong photographed region bases")
    out = {}
    for base, length in sizes.items():
        digest = _pin(refs[hex(base)])
        if digest not in cache:
            cache[digest] = _read(replay / "blobs" / digest, digest)
        blob = cache[digest]
        _need(bool(blob) and (length is None or len(blob) == length), "wrong photographed region length")
        out[base] = blob
    end = 0
    for base, blob in sorted(out.items()):
        _need(end <= base and base + len(blob) <= 2**32, "overlapping/out-of-range regions")
        end = base + len(blob)
    return out


def _source_ops(before, held):
    """Ordered C-source reference operations from the before image, not the trace.

    No locking, cursor publication, or native wrap is part of this C model.
    The uint16_t result is the *pre-wrap* next slot.
    """
    table, slot, total, stats = (_value(before, at, n) for at, n in
                                ((TAB, 4), (PROD, 2), (TOTAL, 4), (STATS_PTR, 4)))
    out = [
        ("table-pointer", ["r", TAB, 4, table]),
        ("old-cursor", ["r", PROD, 2, slot]),
        ("old-total", ["r", TOTAL, 4, total]),
        ("statistics-pointer", ["r", STATS_PTR, 4, stats]),
        ("table-token", ["w", table + 2 * slot, 2, held & 0xFFFF]),
        ("new-total", ["w", TOTAL, 4, (total + 1) & 0xFFFFFFFF]),
    ]
    if stats:
        addr = stats + 0x18
        old = _value(before, addr, 4)
        out += [("old-secondary-stat", ["r", addr, 4, old]),
                ("new-secondary-stat", ["w", addr, 4, (old + 1) & 0xFFFFFFFF])]
    return out, (slot + 1) & 0xFFFF


def _detail(rows):
    _need(isinstance(rows, list), "missing ordered PC-bearing detail")
    for item in rows:
        _need(isinstance(item, list) and len(item) == 5, "invalid detail row")
        pc, mode, at, width, value = item
        _need(type(pc) is int and mode in ("r", "w") and type(at) is int and at >= 0
              and type(width) is int and width in (2, 4) and type(value) is int
              and 0 <= value < (1 << (8 * width)), "invalid observed memory access")
    return rows


def _native(detail, cursor, hart, before, image):
    _need(detail[-3] == [CURSOR_SH, "w", PROD, 2, cursor], "native cursor SH PC/width/value")
    desc, req, status, read_desc, release = detail[:3] + detail[-2:]
    _need(desc[1:] == read_desc[1:] == ["r", LOCK, 4, 0x1D], "native descriptor reads")
    for item, mode, val in ((req, "w", (hart << 8) | 0x40), (status, "r", 0x10000 | (hart << 8)),
                            (release, "w", hart << 8)):
        _, rw, at, n, v = item
        _need((rw, n, v) == (mode, 4, val) and at % 4 == 0
              and SEM <= at <= SEM + len(before[SEM]) - 4, "unexpected isolated semaphore access")
    if hart in (0, 7):  # PC also named by the documented passive status cut for these harts.
        _need(status[0] == STATUS_PC, "native matching-status PC")
    for group, lo, hi in ((detail[:3], ACQUIRE, RELEASE), (detail[-2:], RELEASE, HELPERS_END)):
        for pc, mode, _, n, _ in group:
            m = _mem(_insn(image, pc)) if lo <= pc < hi else None
            _need(m and m[:2] == (mode, n), "native helper PC/width mismatch")
    return detail[:3] + detail[-3:]


def _check_snapshot(before, detail, after):
    # Reconcile the actual non-stack trace with the actual photos. This copy is
    # an expectation to compare, never a substitute for either photo or trace.
    expect = {base: bytearray(b) for base, b in before.items()}
    for _, mode, at, n, val in detail:
        blob, off = _loc(expect, at, n)
        encoded = val.to_bytes(n, "little")
        if mode == "r":
            _need(blob[off:off + n] == encoded, "trace read disagrees with photographed bytes")
        else:
            blob[off:off + n] = encoded
    _need(expect == after, "whole non-stack regions at return disagree with trace")


def _single(replay, case, pub, spec, hart, placement, stats, parent, static):
    slot, occupied, held = spec
    _need((case["ops"], case["stop"]) == ("S", None) and set(case["raw"]) == {"parent", "child"}
          and (case["slot"], case["occupied"], case["held"]) == spec
          and (pub["old_slot"], pub["resident"], pub["held_id"], pub["hart"]) == (*spec, hart)
          and pub["placement"] is placement and pub["statistics"] is stats
          and 0 <= held < N, "not the registered valid single return")
    small, regular = case["small"], case["regular"]
    sizes = {RAM: None, SEM: None, small - 256: 0x9000, regular - 256: 0xF000}
    cache = {}
    _need(len(sizes) == 4 and case["before"] == pub["before"], "before-photo binding")
    before = _photos(replay, case["before"], sizes, cache)
    sizes = {base: len(blob) for base, blob in before.items()}
    consumer = _value(before, CONS, 2)
    _need(_value(before, PROD, 2) == slot and _value(before, TAB, 4) == small
          and _value(before, REG_PROD, 2) == case["regular_slot"]
          and _value(before, STATS_PTR, 4) == (STATS if stats else 0)
          and 0 <= consumer < N and (slot - consumer) % N == occupied and 0 < occupied < N,
          "before bytes do not describe the registered fixture")
    tokens = {_value(before, small + 2 * ((consumer + i) % N), 2) for i in range(occupied)}
    _need(len(tokens) == occupied and max(tokens) < N and held not in tokens,
          "invalid resident arc or returned ID already resident")

    model, prewrap = _source_ops(before, held)
    events = [op for _, op in model]
    cursor = prewrap & (N - 1)
    marks = [["S", "public", PUBLIC, LINK], ["S", "acquire", ACQUIRE, SITE],
             ["S", "acquired", SITE, SITE], ["S", "release", RELEASE, LINK],
             ["S", "returned", LINK, LINK]]
    total_events = len(events) + 6
    _need(pub["halts"] == [None, None] and pub["marks"] == marks
          and pub["returns"] == [{"events": total_events, "regions": pub["after"]}],
          "public return boundaries")
    paths, parent_block = static
    shape = tuple((op[0], op[2]) for op in events)
    candidates = [path for path in paths if tuple(site[1:] for site in path) == shape]
    _need(len(candidates) == 1, "C operation model has no unique compiled memory path")

    natives = {}
    for side in ("parent", "child"):
        raw = case["raw"][side]
        source = [["S", BODY, SELECT + 12]] if side == "child" else []
        _need(raw["halt"] is None and raw["marks"] == marks and raw["source"] == source
              and pub[side + "_source"] == source and raw["program"] == _pin(pub["program"])
              and raw["after"] == pub["after"] and raw["stages"] == [[total_events, raw["after"]]],
              f"{side} return/entry/caller or stage photo differs")
        detail = _detail(raw["detail"])
        _need(len(detail) == total_events and [row[1:] for row in detail] == pub["events"],
              f"{side} detail differs from published non-PC projection")
        body = detail[3:-3]
        _need([row[1:] for row in body] == events, f"{side} source access order/width/value differs")
        if side == "child":
            joined = tuple((pc, mode, width) for pc, mode, _, width, _ in body)
            _need(joined == candidates[0], "child C access PC order differs from compiled path")
        else:
            for pc, mode, _, width, _ in body:
                decoded = _mem(parent_block[pc]) if pc in parent_block else None
                _need(decoded and decoded[:2] == (mode, width) and decoded[2] != 2,
                      "parent native critical-access PC/width differs")
        natives[side] = _native(detail, cursor, hart, before, parent)  # identical helper bytes
        after = _photos(replay, raw["after"], sizes, cache)  # also the pinned actual return-stage map
        _check_snapshot(before, detail, after)
        _need(pub["final_secondary"] == [_value(after, at, n) for at, n in
                ((PROD, 2), (TOTAL, 4), (small + 2 * slot, 2), (STATS + 0x18, 4))],
              "public final values differ from photographed bytes")
    _need(natives["parent"] == natives["child"], "paired native PC-bearing events differ")
    # Paths have just been matched to ordered observations, not filled from the model.
    roles = [{"operation": role, "pc": hex(pc), "mode": mode, "width": n}
             for (role, _), (pc, mode, n) in zip(model, joined)]
    return roles, cursor == 0


def check():
    """Validate host-supplied evidence; return a compact JSON-compatible report."""
    here, replay = _env("W27_HERE"), _env("W27_REPLAY")
    pair = _receipt(here, "PAIR.json", PAIR_PIN)
    build = pair["build"]
    _need(pair["physical"] is False and (build["parent_code"], build["code"], build["source"]["put.c"])
          == (PARENT_PIN, CHILD_PIN, SOURCE_PIN), "wrong build/source receipt")
    histories = _receipt(here, "HISTORIES.json")
    counts = {"return": 24, "prefix": 12, "dual": 12}
    _need(histories["pair"] == PAIR_PIN and histories["physical"] is False and histories["cases"] == counts,
          "wrong histories receipt")
    index = _read_index(replay, histories["index"])
    _need({kind: len(rows) for kind, rows in index.items()} == counts, "wrong replay index kinds/counts")
    pub = _receipt(here, "RETURN.json")
    _need(pub["kind"] == "return" and pub["pair"] == PAIR_PIN and pub["physical"] is False
          and pub["device_owned_ids"] == 0 and pub["modeled_callees"] == []
          and pub["capacity"] == {"secondary": N, "regular": R}, "wrong public single-return receipt")
    _need(set(index["return"]) == set(pub["cases"]) == {f"h{h}:{k}" for h in HARTS for k in CASES},
          "missing or unexpected single case")
    parent = _read(_env("W27_PARENT_CODE"), PARENT_PIN)
    child = _read(_env("W27_CHILD_CODE"), CHILD_PIN)
    static = _static(here, build, parent, child)
    summary = {"single_histories": 0, "stats_null": 0, "stats_present": 0, "wrap": 0, "wrap_with_stats": 0}
    observed_paths = {}
    for hart in HARTS:
        for i, (name, spec) in enumerate(CASES.items()):
            key, placement, stats = f"h{hart}:{name}", bool(i % 2), bool((hart + i) % 2)
            try:
                roles, wrap = _single(replay, index["return"][key], pub["cases"][key], spec,
                                      hart, placement, stats, parent, static)
                _need(observed_paths.setdefault(stats, roles) == roles, "C PC roles changed between singles")
            except ReviewError as error:
                raise ReviewError(f"{key}: {error}") from error
            summary["single_histories"] += 1
            summary["stats_present" if stats else "stats_null"] += 1
            summary["wrap"] += wrap
            summary["wrap_with_stats"] += wrap and stats
    return {
        "scope": "Completed paired single S histories, valid zero-extended CPU-held IDs, full guarded tables.",
        "inputs": {"pair": PAIR_PIN, "index": histories["index"], "parent_code": PARENT_PIN,
                   "child_code": CHILD_PIN, "put_c_receipt": SOURCE_PIN},
        "counts": summary,
        "child_c": {"entry": hex(BODY), "null_stats": observed_paths[False], "present_stats": observed_paths[True]},
        "native": {"mask_join_static": hex(MASK), "cursor_sh_observed": hex(CURSOR_SH), "cursor_width": 2,
                   "mask_basis": "Unchanged straight-line suffix from the static join, observed native SH, "
                                 "and photographed cursor including 16383 to 0. No ALU PC or pre-wrap register sample in detail."},
        "snapshots": "Shared before and both return/after photos hash-checked and reconciled in full, including guards and sibling bytes.",
        "physical": False,
        "device_owned_ids": 0,
        "limits": "No prefix/dual history validation beyond index inventory; no hardware, redirected path, "
                  "failed acquisition, or device-owned ID exercise. Nonzero hart identity is modeled by the host. "
                  "High-bit ID experiments stay model-only; no source rebuild or guest execution in this check.",
    }
