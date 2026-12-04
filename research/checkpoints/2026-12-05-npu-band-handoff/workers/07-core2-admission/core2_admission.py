"""Offline, RV32-only CODE and receipt checker. No emulation or device I/O."""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sys

from core2_receipts import (
    CheckError, CODE_PINS, RECEIPT_PATHS, load_receipts, need, natural_owner,
    boot_context, runtime_context, pair_context,
)

MASK32 = (1 << 32) - 1
STARTUP = 0x8400EE0A
WORKER = 0x8400EC48
STARTUP_END = 0x8400EE10
SERVICE = 0x84009DA4
CREDIT = 0x8400E87A
POP = 0x84004C16
COLD_WRAPPER = 0x8400E330
COLD_CALL = 0x8400E37A
COLD_GATE = 0x84047000

# Ranges describe the native control-flow stages, not admitted states. The startup
# stage includes the thunk and the worker up to the first outer-loop mode load.
PHASES = {
    "startup": ((STARTUP, STARTUP_END), (WORKER, 0x8400ECC2)),
    "outer": ((0x8400ECC2, 0x8400ECCA),),
    "idle": ((0x8400ECCA, 0x8400ECF6),),
}
BANDS = {
    1: (0x8400ED20, 0x8400ED8E, 0x8400ED22),  # credit, service, post-credit branch
    0: (0x8400ED68, 0x8400EDD8, 0x8400ED6A),
}
# (mnemonic, taken target, source register numbers) from s3. The fall-through
# is decoded, not looked up as an alleged execution/return observation.
NATIVE_GUARDS = {
    0x8400EC80: ("c.beqz", 0x8400EC7E, 15, 0),
    0x8400EC8A: ("c.beqz", 0x8400EC7E, 15, 0),
    0x8400EC90: ("bne", 0x8400EC7E, 13, 15),
    0x8400ECC6: ("beq", 0x8400ECEE, 19, 15),
    0x8400ECEA: ("bne", 0x8400ECCA, 19, 15),
}
RING_GUARDS = {
    0x8400ED06: ("bltu", 0x8400EDE2, 14, 15),
    0x8400ED14: ("bgeu", 0x8400EDF0, 9, 8),
    0x8400EDEC: ("bltu", 0x8400ED18, 9, 8),
    0x8400ED22: ("bne", 0x8400ED88, 8, 9),
    0x8400ED4E: ("bgeu", 0x8400EDAA, 14, 15),
    0x8400ED5C: ("bgeu", 0x8400EDB8, 9, 8),
    0x8400EDB4: ("bltu", 0x8400ED60, 9, 8),
    0x8400ED6A: ("bne", 0x8400EDD2, 8, 9),
}
SERVICE_CALLS = {
    0x84009E74: ("original_id_pop", POP),
    0x84009EB6: ("ordinary_handoff", 0x8400F1EA),
    0x84009F58: ("batch_publish", 0x8400F1B4),
    0x84009F9E: ("partial_publish", 0x8400F1B4),
}


def sha256(blob):
    return hashlib.sha256(blob).hexdigest()


def sx(value, width):
    top = 1 << (width - 1)
    return (value ^ top) - top


@dataclass(frozen=True)
class Instruction:
    pc: int
    size: int
    bits: int

    def transfer(self):
        """Return static metadata, or None. In particular, a link is not a hit."""
        pc, n, w = self.pc, self.size, self.bits
        dest = rd = rs1 = rs2 = None
        branch = False
        if n == 4 and (w & 0x7F) == 0x6F:
            imm = (((w >> 31) << 20) | (((w >> 12) & 0xFF) << 12)
                   | (((w >> 20) & 1) << 11) | (((w >> 21) & 0x3FF) << 1))
            op, rd, dest = "jal", (w >> 7) & 31, pc + sx(imm, 21)
        elif n == 4 and (w & 0x707F) == 0x67:
            op, rd, rs1 = "jalr", (w >> 7) & 31, (w >> 15) & 31
        elif n == 4 and (w & 0x7F) == 0x63:
            op = {0: "beq", 1: "bne", 4: "blt", 5: "bge", 6: "bltu", 7: "bgeu"}.get((w >> 12) & 7)
            need(op is not None, hex(pc), "reserved branch encoding")
            imm = (((w >> 31) << 12) | (((w >> 7) & 1) << 11)
                   | (((w >> 25) & 63) << 5) | (((w >> 8) & 15) << 1))
            dest, rs1, rs2, branch = pc + sx(imm, 13), (w >> 15) & 31, (w >> 20) & 31, True
        elif n == 2 and (w & 3) == 1 and (w >> 13) in (1, 5):
            # RV32C quadrant 1: funct3=1 is C.JAL, not RV64 C.ADDIW.
            imm = ((((w >> 12) & 1) << 11) | (((w >> 11) & 1) << 4)
                   | (((w >> 9) & 3) << 8) | (((w >> 8) & 1) << 10)
                   | (((w >> 7) & 1) << 6) | (((w >> 6) & 1) << 7)
                   | (((w >> 3) & 7) << 1) | (((w >> 2) & 1) << 5))
            rd = int((w >> 13) == 1)
            op, dest = ("c.jal" if rd else "c.j"), pc + sx(imm, 12)
        elif n == 2 and (w & 3) == 1 and (w >> 13) in (6, 7):
            imm = ((((w >> 12) & 1) << 8) | (((w >> 10) & 3) << 3)
                   | (((w >> 5) & 3) << 6) | (((w >> 3) & 3) << 1)
                   | (((w >> 2) & 1) << 5))
            op = "c.beqz" if (w >> 13) == 6 else "c.bnez"
            dest, rs1, rs2, branch = pc + sx(imm, 9), 8 + ((w >> 7) & 7), 0, True
        elif n == 2 and (w & 0xE07F) == 0x8002 and ((w >> 7) & 31) != 0:
            rs1, rd = (w >> 7) & 31, int(bool(w & 0x1000))
            op = "c.jalr" if rd else "c.jr"
        else:
            return None
        return {
            "pc": pc, "width": n, "op": op, "rd": rd,
            "target": None if dest is None else dest & MASK32,
            "link": (pc + n) & MASK32 if rd else None,
            "rs1": rs1, "rs2": rs2,
            "fallthrough": (pc + n) & MASK32 if branch else None,
        }


@dataclass(frozen=True)
class Code:
    """A read-only view. The report entry point constructs it only after pinning."""
    raw: bytes
    base: int

    def span(self, start, end):
        need(self.base <= start <= end <= self.base + len(self.raw), hex(start), "outside CODE")
        return self.raw[start - self.base:end - self.base]

    def at(self, pc):
        need(pc % 2 == 0, hex(pc), "odd instruction address")
        h = int.from_bytes(self.span(pc, pc + 2), "little")
        if (h & 3) != 3:
            return Instruction(pc, 2, h)
        need((h & 31) != 31, hex(pc), "unsupported instruction length")
        return Instruction(pc, 4, int.from_bytes(self.span(pc, pc + 4), "little"))

    def walk(self, start, end, *, exact_end=True):
        pc, insns = start, {}
        while pc < end:
            ins = self.at(pc)
            insns[pc] = ins
            pc += ins.size
        need(not exact_end or pc == end, hex(end), "window cuts an instruction")
        return insns


def pin_code(role, raw):
    need(role in CODE_PINS, role, "unknown image role")
    need(type(raw) is bytes, role, "expected immutable CODE bytes")
    digest = sha256(raw)
    need(digest == CODE_PINS[role], role, "whole CODE SHA-256 mismatch")
    return digest


def call_word(pc, dest):
    """Compute a known JAL ra signature for locating a native window; no writing."""
    d = (dest - pc) & 0x1FFFFF
    return (((d >> 20) << 31) | (((d >> 1) & 0x3FF) << 21)
            | (((d >> 11) & 1) << 20) | (((d >> 12) & 0xFF) << 12) | 0xEF)


def locate_code(raw):
    # Infer the raw offset-to-VA mapping from two displaced JALs and their native
    # argument setup (s3); do not guess a header length or choose a base from JSON.
    def signature(pc, band):
        return (b"\x93\x05\xa4\xff"  # addi a1,s0,-6
                + (0x4501 | (band << 2)).to_bytes(2, "little")  # c.li a0,band
                + call_word(pc, SERVICE).to_bytes(4, "little"))

    sig1, sig0 = signature(BANDS[1][1], 1), signature(BANDS[0][1], 0)
    first = BANDS[1][1] - 6
    delta = BANDS[0][1] - BANDS[1][1]
    matches, pos = [], raw.find(sig1)
    while pos != -1:
        if raw.startswith(sig0, pos + delta):
            matches.append(first - pos)
        pos = raw.find(sig1, pos + 1)
    need(len(matches) == 1 and 0 <= matches[0] <= WORKER and matches[0] % 2 == 0,
         "CODE", "no unique mapping of the two native service-call anchors")
    return Code(raw, matches[0])


def direct_call(insns, pc, width, target=None):
    ins = insns.get(pc)
    t = None if ins is None else ins.transfer()
    need(t is not None and t["op"] == {2: "c.jal", 4: "jal"}[width]
         and t["rd"] == 1 and t["link"] == pc + width
         and (target is None or t["target"] == target),
         hex(pc), "unexpected direct call, target or architectural link")
    return t


def guard(insns, pc, spec):
    ins = insns.get(pc)
    t = None if ins is None else ins.transfer()
    need(t is not None and (t["op"], t["target"], t["rs1"], t["rs2"]) == spec,
         hex(pc), "unexpected native conditional edge")
    return t


def pcrel(insns, pc, reg):
    a, b = insns[pc], insns[pc + 4]
    need(a.size == b.size == 4 and (a.bits & 0xFFF) == (reg << 7 | 0x17)
         and (b.bits & 0xFFFFF) == (reg << 15 | reg << 7 | 0x13),
         hex(pc), "expected AUIPC/ADDI address pair")
    return (pc + (a.bits & 0xFFFFF000) + sx(b.bits >> 20, 12)) & MASK32


def native_byte_store(stock, upper_pc, base, value_reg):
    upper, store = stock[upper_pc], stock[upper_pc + 4]
    w = store.bits
    need(upper.size == store.size == 4 and (upper.bits & 0xFFF) == (base << 7 | 0x17)
         and (w & 0x707F) == 0x23 and ((w >> 15) & 31) == base and ((w >> 20) & 31) == value_reg,
         hex(store.pc), "expected native AUIPC/SB")
    imm = sx(((w >> 25) << 5) | ((w >> 7) & 31), 12)
    return (upper_pc + (upper.bits & 0xFFFFF000) + imm) & MASK32


def native_conditions(stock):
    start = pcrel(stock, 0x8400EC64, 14)
    feature = pcrel(stock, 0x8400EC6C, 12)
    mode = pcrel(stock, 0x8400EC74, 18)
    need((start, feature, mode) == (0x3E904708, 0x3E9046FA, 0x3E9046F9),
         "retail.worker", "unexpected native input addresses")
    need(stock[0x8400EC7E].bits == 0x431C and stock[0x8400EC7C].bits == 0x468D
         and stock[0x8400ECB8].bits == 0x498D,
         "retail.worker", "unexpected native start load or compare constant")
    for pc, reg in ((0x8400EC82, 12), (0x8400EC8C, 18), (0x8400ECC2, 18), (0x8400ECE6, 18)):
        ins = stock[pc]
        need(ins.size == 4 and ins.bits == (reg << 15 | 15 << 7 | 0x4003),
             hex(pc), "expected native LBU into a5")
    idle_flag = native_byte_store(stock, 0x8400ECCC, 14, 15)
    exit_flag = native_byte_store(stock, 0x8400ECEE, 15, 0)
    need(idle_flag == exit_flag == 0x3E9046F7 and stock[0x8400ECCA].bits == 0x4785,
         "retail.worker", "unexpected native idle flag stores")
    branches = [guard(stock, pc, spec) for pc, spec in sorted(NATIVE_GUARDS.items())]
    return {
        "startup_loads": [
            {"pc": 0x8400EC7E, "address": start, "bytes": 4, "pass": "nonzero"},
            {"pc": 0x8400EC82, "address": feature, "bytes": 1, "pass": "nonzero"},
            {"pc": 0x8400EC8C, "address": mode, "bytes": 1, "pass": "equal to 3"},
        ],
        "outer_and_idle_mode_load_pcs": [0x8400ECC2, 0x8400ECE6],
        "outer_and_idle_mode_byte": mode,
        "receipt_mode_byte": 0x3E9046F8,
        "native_worker_wait_flag_byte": idle_flag,
        "native_worker_wait_flag_stores": [{"pc": 0x8400ECD0, "value": 1}, {"pc": 0x8400ECF2, "value": 0}],
        "native_branches": branches,
    }


def transfers(insns):
    return {pc: t for pc, ins in insns.items() if (t := ins.transfer()) is not None}


def phase_sites(role, insns, stock):
    current, original = transfers(insns), transfers(stock)
    out = {}
    for phase, ranges in PHASES.items():
        def in_phase(pc):
            return any(lo <= pc < hi for lo, hi in ranges)

        # A new/retargeted direct jump or call is not a conditional edge. Keep
        # the real link register (including x0 for a no-link transfer).
        sites = [t for pc, t in sorted(current.items()) if in_phase(pc)
                 and t["op"] in ("jal", "c.jal", "c.j") and t != original.get(pc)]
        need(role == "retail" or sites, role + "." + phase, "missing selected admission transfer")
        out[phase] = []
        for t in sites:
            pc = t["pc"]
            # Show exactly which stock slots overlap the new instruction, even
            # when it replaces two compressed instructions with one full JAL.
            overlap = [{"pc": orig.pc, "width": orig.size, "transfer": original.get(orig.pc)}
                       for orig in stock.values()
                       if orig.pc < pc + t["width"] and pc < orig.pc + orig.size]
            out[phase].append({"selected": t, "retail_overlapping_instructions": overlap})
    return out


def inspect_layout(role, code, insns, stock):
    # The two entry windows meet at the worker end, not at a guessed 4-byte boundary.
    thunk_edges = [t for pc, t in sorted(transfers(insns).items()) if pc >= STARTUP]
    if role == "retail":
        direct_call(insns, STARTUP + 4, 2, WORKER)
        direct_call(insns, 0x8400ECA4, 4, 0x840048F4)
    branches = [guard(insns, pc, spec) for pc, spec in sorted(RING_GUARDS.items())]
    ring_paths = {}
    for band, (credit, service, branch) in BANDS.items():
        ring_paths[str(band)] = {
            "credit_call": direct_call(insns, credit, 2, CREDIT),
            "service_call": direct_call(insns, service, 4, SERVICE),
            "conditional_service_edge": guard(insns, branch, RING_GUARDS[branch]),
            "call_arguments": {"a0": band, "service_a1": "(uint16_t)(room - 1) - 6"},
            "credit_test": "unsigned room > 5",
            "service_test_after_credit": "(uint16_t)(room - 1) != 5",
        }
    body = code.walk(SERVICE, 0x84009FA4)
    inner = {}
    for pc, (name, target) in SERVICE_CALLS.items():
        inner[name] = direct_call(body, pc, 4, target if role != "tx7" else None)
    wrapper = code.walk(COLD_WRAPPER, COLD_CALL + 4, exact_end=False)
    if role == "retail":
        ins = wrapper.get(COLD_CALL)
        cold = {"instruction_boundary": ins is not None, "selected_owner_call": False,
                "transfer_at_comparison_address": ins.transfer() if ins is not None else None}
    else:
        cold = {"instruction_boundary": True, "selected_owner_call": True,
                "transfer_at_comparison_address": direct_call(wrapper, COLD_CALL, 4, COLD_GATE)}
    return {
        "code_base": code.base,
        "startup_entry": STARTUP, "worker_entry": WORKER, "startup_thunk_transfers": thunk_edges,
        "start_log_transfer": transfers(insns).get(0x8400ECA4),
        "selected_admission_sites": phase_sites(role, insns, stock),
        "admission_region_branches": [t for pc, t in sorted(transfers(insns).items())
                                      if WORKER <= pc < 0x8400ECF6 and t["fallthrough"] is not None],
        "ring_branches": branches, "branch_dependent_ring_paths": ring_paths,
        "later_service_calls": inner, "cold_wrapper_comparison": cold,
    }


def build_report(raw_images, receipts, receipt_hashes):
    """raw_images: parent/tx7/retail bytes. Receipts are parsed local public JSON."""
    # Do not decode any role before all roles pass whole-file pinning.
    hashes = {role: pin_code(role, raw_images[role]) for role in CODE_PINS}
    codes = {role: locate_code(raw_images[role]) for role in CODE_PINS}
    insns = {role: {**code.walk(WORKER, STARTUP), **code.walk(STARTUP, STARTUP_END)}
             for role, code in codes.items()}
    stock = insns["retail"]
    native = native_conditions(stock)
    images = {role: {"sha256": hashes[role], **inspect_layout(role, code, insns[role], stock)}
              for role, code in codes.items()}
    owner = natural_owner(receipts["s7"])
    selected = images["tx7"]["cold_wrapper_comparison"]["transfer_at_comparison_address"]
    pcs = owner["pcs"]
    need((selected["pc"], selected["target"], selected["link"], COLD_WRAPPER) ==
         (pcs["gate_call"], pcs["w1700k_cold_ring_gate"], pcs["gate_return"], pcs["wrapper"]),
         "s7.pcs", "selected cold owner does not match TX7 CODE")
    boot = boot_context(receipts["s6"], images["parent"]["cold_wrapper_comparison"]["transfer_at_comparison_address"])
    runtime = runtime_context(receipts["s8"], images["parent"]["later_service_calls"], codes["parent"].span)
    pop = codes["parent"].at(runtime["startup_pop"]["call"]).transfer()
    need(pop is not None and pop["op"] == "c.jalr" and pop["link"] == runtime["startup_pop"]["link"],
         "s8.startup_return", "source-startup ID-pop link disagrees with W22 CODE")
    need(boot["child_startup_pop"]["call"] == pop["pc"] and
         boot["child_startup_pop"]["entry"] == runtime["startup_pop"]["target_in_receipt"],
         "s6.pops.child", "boot ID-pop sites disagree with s8")
    context = pair_context(receipts["s9"], receipts["s10"], images["parent"]["later_service_calls"])
    comparison = {}
    for phase in PHASES:
        p, t = (images[r]["selected_admission_sites"][phase] for r in ("parent", "tx7"))
        comparison[phase] = {"parent_sites": [row["selected"]["pc"] for row in p],
                             "tx7_sites": [row["selected"]["pc"] for row in t],
                             "same_transfers": [row["selected"] for row in p] == [row["selected"] for row in t]}
    return {
        "schema": "core2-admission-report/v1",
        "method": "static direct-edge comparison and selected receipt validation; no guest execution",
        "receipt_sha256": {s: receipt_hashes[s] for s in RECEIPT_PATHS},
        "images": images, "admission_comparison": comparison, "retail_native_conditions": native,
        "natural_owner": owner, "boot_context": boot, "runtime_context": runtime, "pair_context": context,
    }


def report_json(report):
    return json.dumps(report, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n"


def from_local_inputs(root=None):
    inputs = {}
    for role, env in (("parent", "W23_PARENT"), ("tx7", "W23_TX7"), ("retail", "W23_RETAIL")):
        path = os.environ.get(env)
        need(bool(path), env, "path to the pinned local CODE file is required")
        inputs[role] = Path(path).read_bytes()
    docs, hashes = load_receipts(root)
    return build_report(inputs, docs, hashes)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, help="project root containing research/checkpoints")
    args = parser.parse_args(argv)
    try:
        out = report_json(from_local_inputs(args.root))
    except (CheckError, OSError) as exc:
        print(f"core2-admission: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
