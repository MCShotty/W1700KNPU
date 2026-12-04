#!/usr/bin/env python3
"""Offline, fixed-scope PPE deinit verifier. Python 3.8+, standard library only."""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct

CODE_BASE, DATA_BASE = 0x84000000, 0x3E900000
MASK = 0xFFFFFFFF
TABLE = (0x3E90012C, 0x3E900140)
WORDS = (0, 0x84005EBE, 0x84005EAE, 0x84005F28, 0x84005DF2)
OPERATION = (5, 1, 2)
REGISTER = (0x84003F00, 0x84003FB8)
REG_SITE, REG_RESUME, LEGACY_STUB = 0x84003F2E, 0x84003F32, 0x84044F70
GATE_SITE, GATE_TARGET = 0x8400E37A, 0x84047000

TX7_ROLE = "selected-tx7"
PRIMARY_ROLE = "experimental-primary"
W20_ROLE = "experimental-w20"
CANDIDATES = (TX7_ROLE, "historical-q9", PRIMARY_ROLE, W20_ROLE)

# Whole-file raw (CODE, initialized DATA) identities, never a cross product.
PAIR_PINS = {
    # s6: pristine baseline and historical replay (not the production selection).
    "retail": (
        "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643",
        "61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1",
    ),
    "historical-q9": (
        "e6bc914ccc087e963a431279fc5759006e7449183da63b97a4c4f9770ae6e525",
        "ad905cb06b54b4f3f84308895c8de1bf9296ccec799bc20ef5aef0d14e000512",
    ),
    # s10 loader.rows.parent; s11 corroborates selected CODE. Not s10 build.parent.
    TX7_ROLE: (
        "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
        "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
    ),
    # s9 build.parent_code/parent_data: earlier experimental primary, not the cold build.
    PRIMARY_ROLE: (
        "9abef96dc13eb115d31989f3c363b54bae2d818941f16eb4724f204c7338e47b",
        "00cd54d81c44575e747e75cb3463fe179fd4ab29655f4346612353e7fb3b4cf0",
    ),
    # s10 build.code/raw_data, also loader.rows.candidate.code/data. Never runtime_data.
    W20_ROLE: (
        "9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e",
        "8544957cbfb079b4e904a2dcfe7344cdf7f99b9fee62f0e817751752bf21adce",
    ),
}
PRIMARY_PAIR_SHA = "217750e3af23df6bb2f9c1a329c1b5d6c7bcecb38bafeb613ff2aac3ef63c082"
PRODUCTION_LOCK_SHA = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
Q9_MANIFEST_SHA = "d0eddf16148c9a087bc299d166c242649314f8f86c2a4e7d0451baeb35d7209a"

# [start, end) including every byte, not just the instructions carrying calls.
SPANS = {
    0x84003CD6: (0x84003E46, "bc09dcfce72582bcc6348506dc2f42940481949b176d65756ed3295fcc5d4ae7"),
    0x84005EAE: (0x84005EBE, "875e47b71732ad2afc0501d59fe1a8a208401b8206bce64f90eb3f2c20f09136"),
    0x840060A8: (0x84006170, "418b6257916480d524aa8d5d1878e4928dca8e90bc5caff6f83fcc36685f9346"),
    0x840075D6: (0x8400762C, "1958cab128e1c318d5c12a6c667c9479a32404e1eaaf5f3c23bde440b02dcafc"),
    0x84007C08: (0x84007E6C, "b2651750a54be3511135837522aac65bfb59dc9c484a515b21121c648b6971a2"),
    0x84008C94: (0x84008F6E, "5ae392c5453a4780413fee93b4399f95f85fc14294629aea76643ade47b3ddd9"),
}
# Instruction counts, ordered (site, target) pairs, return sites; s2–s6.
STOP = {
    0x84005EAE: (7, ((0x84005EB2, 0x84008C94),), (0x84005EBC,)),
    0x84008C94: (231, ((0x84008C9A, 0x84007C08), (0x84008CA0, 0x840075D6)),
                 (0x84008E70, 0x84008EE0)),
    0x84007C08: (197, (), (0x84007D94, 0x84007E30)),
    0x840075D6: (31, (), (0x8400761A, 0x8400762A)),
}
HOST_BASELINE = {
    "eth_source_sha256": "8b884862cbfce17d0e515334a90f143aad549819dbdc6c7d5f9e8baae5ac9517",
    "locked_npu_provider_sha256": "7162cec0d0483d5f2228aed5fc794b389fd68b8451b325b0c4b25d04e67c8544",
    "ppe_result_discarded": True,
    "ppe_source_sha256": "476ccc884f0a66ae35ffa2b8535d587fe9b697b0654877b8a9c114615def6f03",
    "prepared_ethernet_sha256": "dc9e5cdcd738811160725ba049cc44e24f674d5b59e08be1b772332dd551c12c",
    "qdma_busy_mask": "0xa",
    "qdma_timeout_reaches_tx_cleanup": True,
    "same_as_newly_linked_candidate_proven": False,
}


class Reject(ValueError):
    """Unrecognized identity, layout, instruction, or assertion."""


def need(condition, message):
    if not condition:
        raise Reject(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def interval(lo, hi):
    return [hex(lo), hex(hi)]


def fragment(data, base, lo, hi):
    need(base <= lo < hi <= base + len(data),
         f"layout: [{lo:#x},{hi:#x}) out of bounds at base {base:#x}")
    return data[lo - base:hi - base]


def check_pair(name, code, data):
    pins = sha(code), sha(data)
    need(PAIR_PINS.get(name) == pins, f"whole-file CODE/DATA digest pair not allowlisted as {name}")
    return dict(zip(("code_sha256", "data_sha256"), pins))


def pair_reference(name):
    code, data = PAIR_PINS[name]
    return {"role": name, "code_sha256": code, "data_sha256": data,
            "production_selected": name == TX7_ROLE}


def signed(x, bits):
    return (x ^ (1 << (bits - 1))) - (1 << (bits - 1))


BR32 = {0: "beq", 1: "bne", 4: "blt", 5: "bge", 6: "bltu", 7: "bgeu"}
BRANCH = set(BR32.values()) | {"c.beqz", "c.bnez"}
ALU = ("add", "sll", "slt", "sltu", "xor", "srl", "or", "and")
IMM = {0: "addi", 2: "slti", 3: "sltiu", 4: "xori", 6: "ori", 7: "andi"}


def rv32(pc, w):
    op, rd, f3 = w & 127, (w >> 7) & 31, (w >> 12) & 7
    rs1, rs2, f7 = (w >> 15) & 31, (w >> 20) & 31, w >> 25
    imm = signed(w >> 20, 12)
    if op == 0x6F:
        j = ((w >> 31) << 20) | (((w >> 21) & 1023) << 1)
        j |= (((w >> 20) & 1) << 11) | (w & 0xFF000)
        return "jal", rd, (pc + signed(j, 21)) & MASK
    if op == 0x67 and f3 == 0:
        return "jalr", rd, rs1, imm
    if op == 0x63 and f3 in BR32:
        b = ((w >> 31) << 12) | (((w >> 7) & 1) << 11)
        b |= (((w >> 25) & 63) << 5) | (((w >> 8) & 15) << 1)
        return BR32[f3], rs1, rs2, (pc + signed(b, 13)) & MASK
    if op in (0x17, 0x37):
        return ("auipc" if op == 0x17 else "lui"), rd, w & 0xFFFFF000
    if op == 0x03 and f3 == 2:
        return "lw", rd, rs1, imm
    if op == 0x23 and f3 == 2:
        return "sw", rs2, rs1, signed((f7 << 5) | rd, 12)
    if op == 0x13:
        if f3 in IMM:
            return IMM[f3], rd, rs1, imm
        if (f3, f7) in ((1, 0), (5, 0), (5, 0x20)):
            return ("slli" if f3 == 1 else ("srli" if f7 == 0 else "srai")), rd, rs1, rs2
    if op == 0x33:
        if f7 == 0:
            return ALU[f3], rd, rs1, rs2
        if f7 == 0x20 and f3 in (0, 5):
            return ("sub" if f3 == 0 else "sra"), rd, rs1, rs2
    return None


def rv16(pc, w):
    q, f3, bit12 = w & 3, w >> 13, (w >> 12) & 1
    rd, rs2 = (w >> 7) & 31, (w >> 2) & 31
    rp, sp = 8 + (rd & 7), 8 + (rs2 & 7)
    imm = signed((bit12 << 5) | rs2, 6)
    if q == 0 and f3 in (2, 6):
        offset = (((w >> 10) & 7) << 3) | (((w >> 6) & 1) << 2) | (((w >> 5) & 1) << 6)
        return ("c.lw" if f3 == 2 else "c.sw"), sp, rp, offset
    if q == 1:
        if f3 == 0 and rd and imm:
            return "c.addi", rd, imm
        if f3 == 0 and rd == 0 and imm == 0:
            return ("c.nop",)
        if f3 == 2 and rd:
            return "c.li", rd, imm
        if f3 == 3 and rd not in (0, 2) and imm:
            return "c.lui", rd, (imm << 12) & MASK
        if f3 in (1, 5):
            j = (bit12 << 11) | (((w >> 11) & 1) << 4) | (((w >> 9) & 3) << 8)
            j |= (((w >> 8) & 1) << 10) | (((w >> 7) & 1) << 6) | (((w >> 6) & 1) << 7)
            j |= (((w >> 3) & 7) << 1) | (((w >> 2) & 1) << 5)
            return ("c.jal" if f3 == 1 else "c.j"), (pc + signed(j, 12)) & MASK
        if f3 in (6, 7):
            b = (bit12 << 8) | (((w >> 10) & 3) << 3) | (((w >> 5) & 3) << 6)
            b |= (((w >> 3) & 3) << 1) | (((w >> 2) & 1) << 5)
            return ("c.beqz" if f3 == 6 else "c.bnez"), rp, (pc + signed(b, 9)) & MASK
        if f3 == 4:
            mode = (w >> 10) & 3
            if mode in (0, 1) and not bit12 and rs2:
                return ("c.srli" if mode == 0 else "c.srai"), rp, rs2
            if mode == 2:
                return "c.andi", rp, imm
            if mode == 3 and not bit12:
                return ("c.sub", "c.xor", "c.or", "c.and")[(w >> 5) & 3], rp, sp
    if q == 2:
        if f3 == 0 and rd and rs2 and not bit12:
            return "c.slli", rd, rs2
        if f3 == 2 and rd:
            offset = (bit12 << 5) | (((w >> 4) & 7) << 2) | (((w >> 2) & 3) << 6)
            return "c.lwsp", rd, 2, offset
        if f3 == 6:
            offset = (((w >> 9) & 15) << 2) | (((w >> 7) & 3) << 6)
            return "c.swsp", rs2, 2, offset
        if f3 == 4 and rd:
            if not rs2:
                return ("c.jalr" if bit12 else "c.jr"), rd
            return ("c.add" if bit12 else "c.mv"), rd, rs2
    return None


@dataclass(frozen=True)
class Insn:
    pc: int
    width: int
    form: tuple


def decode(data, pc, base=CODE_BASE, end=None):
    end = base + len(data) if end is None else end
    need(pc % 2 == 0 and pc + 2 <= end, f"layout: unaligned or truncated instruction at {pc:#x}")
    w = int.from_bytes(fragment(data, base, pc, pc + 2), "little")
    width = 2
    if w & 3 == 3:
        width = 4
        need(w & 31 != 31, f"unsupported longer instruction at {pc:#x}")
        need(pc + width <= end, f"layout: truncated RV32 instruction at {pc:#x}")
        w = int.from_bytes(fragment(data, base, pc, pc + width), "little")
        form = rv32(pc, w)
    else:
        form = rv16(pc, w)
    need(form is not None, f"unsupported RV instruction at {pc:#x}")
    return Insn(pc, width, form)


def anchor(code, pc, *form):
    row = decode(code, pc)
    need(row.form == form, f"instruction/operand anchor differs at {pc:#x} (expected {form[0]})")
    return row


def walk_cfg(data, base, start, end, calls_at):
    """Linear-sweep instruction boundaries, then both sides of every branch."""
    rows = {}
    cursor = start
    while cursor < end:
        row = decode(data, cursor, base, end)
        rows[cursor] = row
        cursor += row.width
    need(cursor == end, "layout: instruction coverage differs")
    expected = dict(calls_at)
    active, done, returns, seen_calls = set(), set(), set(), {}

    def visit(pc):
        need(pc in rows, f"layout: edge escapes or lands inside an instruction at {pc:#x}")
        need(pc not in active, f"control-flow cycle at {pc:#x} (not the no-poll shape)")
        if pc in done:
            return
        active.add(pc)
        row = rows[pc]
        op, *args = row.form
        edges = (pc + row.width,)
        if row.form in (("c.jr", 1), ("jalr", 0, 1, 0)):
            returns.add(pc)
            edges = ()
        elif op in BRANCH:
            edges = (*edges, args[-1])
        elif op == "c.j" or (op == "jal" and args[0] == 0):
            edges = (args[-1],)
        elif op == "c.jal" or (op == "jal" and args[0] == 1):
            target = args[-1]
            need(expected.get(pc) == target, f"changed call site/target at {pc:#x} -> {target:#x}")
            seen_calls[pc] = target
        else:
            need(op not in {"jal", "jalr", "c.jr", "c.jalr"}, f"unresolved transfer at {pc:#x}")
        for nxt in edges:
            visit(nxt)
        active.remove(pc)
        done.add(pc)

    visit(start)
    need(seen_calls == expected and returns, "missing expected call or return")
    need(len(done) == len(rows), "layout: unreachable instructions in closed scope")
    return cfg_entry(end, len(done), seen_calls.items(), returns)


def cfg_entry(end, count, calls, returns):
    return {"end": hex(end), "reachable_instructions": count,
            "calls": sorted({hex(dst) for _, dst in calls}),
            "returns": [hex(pc) for pc in sorted(returns)]}


def catalogued_cfg():
    return {hex(lo): cfg_entry(SPANS[lo][0], count, calls, returns)
            for lo, (count, calls, returns) in STOP.items()}


def stop_graph(code):
    out = {hex(lo): walk_cfg(code, CODE_BASE, lo, SPANS[lo][0], calls)
           for lo, (_, calls, _) in STOP.items()}
    check_json(out, catalogued_cfg(), "decoded CFG")
    # Prove the normal return value from the entire straight-line wrapper,
    # not from a textual `li` search or from a helper's a0.
    for pc, form in (
        (0x84005EAE, ("c.addi", 2, -16)), (0x84005EB0, ("c.swsp", 1, 2, 12)),
        (0x84005EB2, ("jal", 1, 0x84008C94)), (0x84005EB6, ("c.lwsp", 1, 2, 12)),
        (0x84005EB8, ("c.li", 10, 1)), (0x84005EBA, ("c.addi", 2, 16)),
        (0x84005EBC, ("c.jr", 1)),
        (0x84008C94, ("c.addi", 2, -16)), (0x84008C96, ("c.li", 10, 0)),
        (0x84008C98, ("c.swsp", 1, 2, 12)), (0x84008C9E, ("c.li", 10, 0)),
        # Representative shutdown-arm / configuration anchors; not a bus model.
        (0x84008CA4, ("lui", 15, 0x1FB51000)), (0x84008CB0, ("sw", 14, 15, -0x200)),
        (0x84007C14, ("beq", 10, 0, 0x84007E32)), (0x84007C46, ("lui", 15, 0x1FB50000)),
        (0x84007C5C, ("sw", 16, 15, 0x500)),
        (0x8400760C, ("c.beqz", 10, 0x8400761C)), (0x8400761C, ("lui", 14, 0x1FB51000)),
        (0x84007626, ("sw", 15, 14, -0xCC)),
    ):
        anchor(code, pc, *form)
    return out


def initialized_table(data):
    part = fragment(data, DATA_BASE, *TABLE)
    words = struct.unpack("<5I", part)
    need(words[:2] + words[3:] == WORDS[:2] + WORDS[3:], "initialized table layout/neighbours differ")
    need(words[2] == WORDS[2], "initialized deinit slot has a changed target")
    return part


def dispatch_slot(code):
    anchor(code, 0x840060C2, "c.li", 15, 1)
    anchor(code, 0x840060C8, "c.lw", 12, 9, 4)
    upper = anchor(code, 0x840060D4, "auipc", 15, 0xBA8FA000)
    lower = anchor(code, 0x840060D8, "addi", 15, 15, 72)
    scale = anchor(code, 0x840060DC, "c.slli", 12, 2)
    anchor(code, 0x840060DE, "c.add", 12, 15)
    load = anchor(code, 0x840060E0, "c.lw", 15, 12, 16)
    anchor(code, 0x840060E6, "c.jalr", 15)
    origin = (upper.pc + upper.form[-1] + lower.form[-1] + load.form[-1]) & MASK
    slot = origin + (OPERATION[2] << scale.form[-1])
    need(origin == TABLE[0] and slot == 0x3E900134, "dispatch table layout differs")
    return slot


def interval_view():
    return {hex(lo): {"end": hex(hi), "sha256": value} for lo, (hi, value) in SPANS.items()}


def compare_spans(before, after):
    for lo, (hi, expected) in SPANS.items():
        old, new = (fragment(image, CODE_BASE, lo, hi) for image in (before, after))
        need(old == new, f"code interval differs [{lo:#x},{hi:#x})")
        need(sha(new) == expected, f"code interval [{lo:#x},{hi:#x}) differs from s6")
    return interval_view()


def diff_runs(before, after, base):
    need(len(before) == len(after), "layout: unequal comparison windows")
    runs = []
    for i, (a, b) in enumerate(zip(before, after), base):
        if a != b:
            if runs and runs[-1][1] == i:
                runs[-1][1] = i + 1
            else:
                runs.append([i, i + 1])
    return [interval(lo, hi) for lo, hi in runs]


def direct_at(code, pc):
    try:
        form = decode(code, pc).form
    except Reject:
        return None
    return form if form[0] in {"jal", "c.jal", "c.j"} else None


def direct_view(form):
    if form is None:
        return None
    rd = form[1] if form[0] == "jal" else int(form[0] == "c.jal")
    return {"op": form[0], "rd": rd, "target": hex(form[-1])}


def legacy_stub(code):
    anchor(code, REG_SITE, "jal", 0, LEGACY_STUB)
    upper = anchor(code, 0x84044F80, "lui", 1, 0x84004000)
    lower = anchor(code, 0x84044F84, "addi", 1, 1, -206)
    tail = anchor(code, 0x84044F88, "jal", 0, 0x84003254)
    need(upper.form[-1] + lower.form[-1] == REG_RESUME, "legacy continuation differs")
    return {"continuation": hex(REG_RESUME), "tail_target": hex(tail.form[-1])}


def compare_hooks(retail, candidate, name):
    for code in (retail, candidate):
        anchor(code, 0x84003FA0, "auipc", 15, 0x2000)
        anchor(code, 0x84003FA4, "addi", 15, 15, 264)
        anchor(code, 0x84003FA8, "sw", 15, 3, -1640)
    old, new = (fragment(image, CODE_BASE, *REGISTER) for image in (retail, candidate))
    runs = diff_runs(old, new, REGISTER[0])
    old_site, new_site = (direct_at(image, REG_SITE) for image in (retail, candidate))
    if name == "historical-q9":
        need(runs == [interval(REG_SITE, REG_RESUME)], "historical registration edit differs")
        stub = legacy_stub(candidate)
    else:
        # Other roles must not inherit the Q9 rejoin claim by name.
        try:
            stub = legacy_stub(candidate)
        except Reject:
            stub = None
    gate = direct_at(candidate, GATE_SITE)
    gate_range = GATE_SITE, GATE_SITE + 4
    return {
        "registration": {
            "range": interval(*REGISTER), "retail_sha256": sha(old), "candidate_sha256": sha(new),
            "differing_subranges": runs, "retail_site": direct_view(old_site),
            "candidate_site": direct_view(new_site), "legacy_stub_anchors": stub,
            "matched_dispatcher_store_range": interval(0x84003FA0, 0x84003FAC),
            "stored_dispatcher": hex(0x84003FA0 + 0x2000 + 264),
        },
        "s1_startup_gate_anchor": {
            "range": interval(*gate_range), "retail_bytes_equal_candidate":
                fragment(retail, CODE_BASE, *gate_range) == fragment(candidate, CODE_BASE, *gate_range),
            "candidate": direct_view(gate),
            "matches_catalogue_site_and_jal_target": bool(gate and gate[0] == "jal" and gate[-1] == GATE_TARGET),
        },
    }


def compare_raw(retail_code, retail_data, code, data, name):
    # No fragment, decoder, metadata, or caller-provided digest can authorize an input.
    retail_pin = check_pair("retail", retail_code, retail_data)
    candidate_pin = check_pair(name, code, data)
    old, new = initialized_table(retail_data), initialized_table(data)
    need(old == new, "initialized PPE table differs between images")
    slot = dispatch_slot(code)
    need(dispatch_slot(retail_code) == slot, "dispatch slots differ")
    retail_cfg, candidate_cfg = stop_graph(retail_code), stop_graph(code)
    need(retail_cfg == candidate_cfg, "bounded CFGs differ")
    spans = compare_spans(retail_code, code)
    return {
        "retail": retail_pin,
        "candidate": {"role": name, **candidate_pin, "production_selected": name == TX7_ROLE},
        "matched_code_intervals": spans,
        "initialized_table": {"range": interval(*TABLE), "sha256": sha(new),
                              "selector_2_slot": hex(slot), "handler": hex(WORDS[2])},
        "operation": list(OPERATION), "normal_return_a0": 1, "checked_cfg": candidate_cfg,
        "call_sites": [[hex(pc), hex(dst)] for _, calls, _ in STOP.values() for pc, dst in calls],
        "hook_comparison": compare_hooks(retail_code, code, name),
    }


def baseline_record():
    q = ".local/npu-build-scratch/native-c2/native-memory-hook-pair-q9/pair/"
    r = ".local/npu-quiescence/firmware/en7581_MT7996_npu_"
    return {
        "schema": 1, "physical_ppe_tunnel_drain_proven": False, "physical_qdma_retirement_proven": False,
        "host": dict(HOST_BASELINE),
        "firmware": {
            "checked_cfg": catalogued_cfg(), "deinit_handler": "0x84005eae", "executed_on_board": False,
            "ghidra_export_sha256": "098da31821148eddb15d68d5d0c7b9cb889c03a5f2e1282f0b31e33aafbebcb9",
            "initial_deinit_slot": "0x3e900134",
            "inputs": {q + "CODE.bin": PAIR_PINS["historical-q9"][0], q + "DATA.bin": PAIR_PINS["historical-q9"][1],
                       q + "manifest.json": Q9_MANIFEST_SHA, r + "rv32.bin": PAIR_PINS["retail"][0],
                       r + "data.bin": PAIR_PINS["retail"][1]},
            "operation": list(OPERATION), "registration_hook_resume": "0x84003f32",
            "replay_plan_sha256": "8739afe217d75e010d91a5d9fbde0170ecb096a6879ccc26069ab60406fdaec0",
            "reply_constant": 1, "unchanged_spans": interval_view(),
        },
    }


def refused_row(code, data):
    return {"code": code, "data": data, "checked_pair": False, "copies": 0,
            "exposed": False, "published": False, "result": -22}


def cold_projection():
    cold_code = "5dcbef257985527494e65fee8f727839fdb00af6018dbaa597d71259e82cedf2"
    cold_data = "bf3c48860d8f68c1f035a231bade0c02e5106b8f110be5267ea339b0ccf23d0d"
    code, data = PAIR_PINS[PRIMARY_ROLE]
    tx7_code, tx7_data = PAIR_PINS[TX7_ROLE]
    return {
        "hardware": False, "installable": False,
        "loader": {"production_selected": False,
                   "rows": {"parent": {"code": tx7_code, "data": tx7_data}}},
        "build": {"production_selected": False, "code": cold_code, "data": cold_data,
                  "parent_code": code, "parent_data": data, "primary_pair": PRIMARY_PAIR_SHA,
                  "production_lock_sha256": PRODUCTION_LOCK_SHA,
                  "entry": 0x84055600, "site": 0x8400E336, "resume": GATE_SITE, "gate": GATE_TARGET},
        "primary_cross": {
            "cold-code-primary-data": refused_row(cold_code, data),
            "primary-code-cold-data": refused_row(code, cold_data),
        },
    }


def w20_projection():
    code, data = PAIR_PINS[W20_ROLE]
    tx7_code, tx7_data = PAIR_PINS[TX7_ROLE]
    return {
        "physical": False, "production_selected": False,
        "build": {
            "code": code, "raw_data": data, "production_lock": PRODUCTION_LOCK_SHA,
            # W18 experimental build parent, not the TX7 loader comparison row.
            "parent_code": "27be42175bf845f0580f2897176a6b0712eed65ff91200ee1f42e5ec44ee701c",
            "parent_data": "3ce199e557fa135875b30ac5b0ad180ca5313b06dfbb0b09d3aa6f02e66cc6f2",
        },
        "loader": {"production_selected": False, "rows": {
            "candidate": {"code": code, "data": data},
            "parent": {"code": tx7_code, "data": tx7_data},
            "mixed-code": refused_row(code, tx7_data),
            "mixed-data": refused_row(tx7_code, data),
        }},
    }


def check_json(got, want, where, subset=False):
    need(type(got) is type(want), f"{where}: type differs")  # bool must not equal int
    if isinstance(want, dict):
        wanted, present = want.keys(), got.keys()
        need(wanted <= present if subset else wanted == present, f"{where}: missing or unexpected fields")
        for key in want:
            check_json(got[key], want[key], where + "." + key, subset)
    elif isinstance(want, list):
        need(len(got) == len(want), f"{where}: list length differs")
        for i, (a, b) in enumerate(zip(got, want)):
            check_json(a, b, f"{where}[{i}]", subset)
    else:
        need(got == want, f"{where}: value differs")


def unique(pairs):
    obj = {}
    for key, value in pairs:
        need(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj


def invalid_constant(_):
    raise Reject("non-finite JSON constant")


def parse_json(buf):
    return json.loads(buf, object_pairs_hook=unique, parse_constant=invalid_constant)


def regular_bytes(path, cap=64 << 20):
    need(stat.S_ISREG(path.stat().st_mode), "input must be a local regular file")
    with path.open("rb") as f:
        info = os.fstat(f.fileno())
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= cap, "unsupported input kind/size")
        data = f.read(cap + 1)
        need(len(data) == info.st_size <= cap, "file size changed while reading")
    return data


HOST_HOOKS = (
    ("locked_npu_provider_sha256", "airoha_npu_ppe_deinit",
     ("ppe_data->func_type=NPU_OP_SET;", "ppe_data->func_id=PPE_FUNC_SET_WAIT_HWNAT_DEINIT;",
      "err=airoha_npu_send_msg(npu,NPU_FUNC_PPE,ppe_data,sizeof(*ppe_data));", "returnerr;")),
    ("ppe_source_sha256", "airoha_ppe_deinit",
     ("rcu_replace_pointer(", "synchronize_rcu();", "npu->ops.ppe_deinit(npu);",
      "airoha_npu_put(npu);", "rhashtable_destroy(")),
    ("eth_source_sha256", "airoha_qdma_stop",
     ("airoha_qdma_clear(", "read_poll_timeout(", "dev_warn(", "airoha_qdma_cleanup_tx_queue(")),
)
C_NOISE = re.compile(r'/\*.*?\*/|//[^\r\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)


def check_source_order(text, name, tokens):
    # Sufficient for these pinned definitions; not a C preprocessor or CFG.
    text = C_NOISE.sub(" ", text)
    defs = list(re.finditer(r"\b" + re.escape(name) + r"\s*\([^(){};]*\)\s*\{", text))
    need(len(defs) == 1, f"missing or ambiguous C definition: {name}")
    start, depth = defs[0].end(), 1
    for i in range(start, len(text)):
        depth += int(text[i] == "{") - int(text[i] == "}")
        if depth == 0:
            break
    need(depth == 0, f"unterminated C definition: {name}")
    body, pos = re.sub(r"\s+", "", text[start:i]), 0
    for token in tokens:
        pos = body.find(token, pos)
        need(pos >= 0, f"source hook missing or out of order: {name} / {token}")
        pos += len(token)


def host_sources(paths):
    need(len(paths) == len(HOST_HOOKS), "expected provider, PPE, and Ethernet sources in that order")
    result = {}
    for path, (pin, name, tokens) in zip(paths, HOST_HOOKS):
        buf = regular_bytes(path)
        value = sha(buf)
        need(value == HOST_BASELINE[pin], f"wrong full source SHA-256 for {name}")
        check_source_order(buf.decode("utf-8"), name, tokens)
        result[name] = {"sha256": value, "matched_order": list(tokens)}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    static = modes.add_parser("static", help="verify and compare full pinned raw pairs")
    receipts = modes.add_parser("receipt", help="check the historical receipt, not current bytes")
    static.add_argument("--candidate", choices=CANDIDATES, default=TX7_ROLE,
                        help="exact raw pair role (default: production-selected TX7)")
    for flag in ("retail-code", "retail-data", "candidate-code", "candidate-data"):
        static.add_argument("--" + flag, type=Path, required=True)
    for mode in (static, receipts):
        mode.add_argument("--baseline", type=Path, required=(mode is receipts), help="s6 EVIDENCE.json")
        mode.add_argument("--cold-receipt", type=Path, help="s9 COLD_PAIR.json (specified fields only)")
        mode.add_argument("--w20-receipt", type=Path, help="s10 W20 PAIR.json (specified fields only)")
        mode.add_argument("--primary-pair", type=Path,
                          help="opaque earlier experimental primary pair metadata, SHA pinned by s9")
        mode.add_argument("--host-sources", nargs=3, type=Path, metavar=("PROVIDER_C", "PPE_C", "ETH_C"))
        mode.add_argument("--check", type=Path, help="exactly check a result by regenerating it in this mode")
    a = parser.parse_args(argv)
    try:
        inputs = {}
        if a.baseline:
            buf = regular_bytes(a.baseline, 1 << 20)
            check_json(parse_json(buf), baseline_record(), "s6 baseline")
            inputs["historical_baseline_receipt"] = {"sha256": sha(buf), "check": "all catalogued JSON fields"}
        if a.cold_receipt:
            buf = regular_bytes(a.cold_receipt, 1 << 20)
            check_json(parse_json(buf), cold_projection(), "s9 identity projection", subset=True)
            inputs["cold_receipt"] = {"sha256": sha(buf), "check": "specified primary/cold and TX7 identity fields, lock and primary-cross refusals"}
        if a.w20_receipt:
            buf = regular_bytes(a.w20_receipt, 1 << 20)
            check_json(parse_json(buf), w20_projection(), "s10 identity projection", subset=True)
            inputs["w20_receipt"] = {"sha256": sha(buf), "check": "specified experimental and TX7 identity fields, lock and mixed-pair refusals"}
        if a.primary_pair:
            value = sha(regular_bytes(a.primary_pair, 1 << 20))
            need(value == PRIMARY_PAIR_SHA, "earlier experimental primary PAIR file SHA-256 differs from s9")
            inputs["primary_pair_opaque_sha256"] = value
        if a.host_sources:
            inputs["historical_host_source_hooks"] = host_sources(a.host_sources)
        static_result = None
        if a.mode == "static":
            static_result = compare_raw(regular_bytes(a.retail_code), regular_bytes(a.retail_data),
                                        regular_bytes(a.candidate_code), regular_bytes(a.candidate_data), a.candidate)
        result = {
            "schema": "ppe-ingress-static/2", "mode": a.mode, "checked_inputs": inputs,
            "raw_comparison": static_result,
            "historical_scope_reference": baseline_record(),
            "selected_tx7_identity_reference_s10": pair_reference(TX7_ROLE),
            "earlier_experimental_primary_identity_reference_s9": {
                **pair_reference(PRIMARY_ROLE), "pair_sha256": PRIMARY_PAIR_SHA,
            },
            "experimental_w20_identity_reference_s10": pair_reference(W20_ROLE),
            "source_hook_inventory": {
                "s8": "ISR interval, SET slot-load/call anchors, registration store and historical Q9 rejoin; historical provider/PPE/QDMA host hooks",
                "s1": {"startup_gate": [hex(GATE_SITE), hex(GATE_TARGET)],
                       "no_exact_sites_in_catalogue": ["two RX fences", "allocator detour", "stats detour"],
                       "v2_stop_wire": 9},
                "s9": {"not_selected_cold_prefix_hook": [hex(0x8400E336), hex(0x84055600)],
                       "resume": hex(GATE_SITE)},
                "s11": {"npu_barrier_stop_direct_caller_sites": [hex(2214855836), hex(2214857110)],
                        "npu_barrier_record_drain_direct_caller_sites": [],
                        "limit": "catalogued direct-edge scan only; does not exclude computed calls, arbitrary writes or hardware"},
            },
            "assessment": {
                "normal_ppe_result_is_config_path_completion_not_epoch_ack": True,
                "external_ingress_block_and_retirement_proven": False,
                "ethernet_qdma_timeout_is_a_separate_ring_cleanup_edge": True,
                "physical_qdma_retirement_proven": False,
                "live_dispatch_or_shared_backing_release_proven": False,
                "device_contact": False,
            },
        }
        if a.check:
            check_json(parse_json(regular_bytes(a.check, 1 << 20)), result, "regenerated receipt")
        else:
            print(json.dumps(result, indent=2, sort_keys=True))
    except (OSError, ValueError, RecursionError) as error:
        parser.exit(1, f"ppe ingress: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
