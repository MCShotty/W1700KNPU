"""Read-only, listing-scoped RV32 ID-put call evidence. No guest execution."""

import argparse
from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
import re


PUT = 0x84004B96
RX = 0x84009DA4
RETURN_CONSUMER = 0x8400B0A6
DISPATCH, BODY = 0x84058800, 0x84058814
NATIVE_SCOPES = {"s2": (RX, 0x84009FC8), "s3": (RETURN_CONSUMER, 0x8400B432)}
MASK = (1 << 32) - 1


class EvidenceError(ValueError):
    """Malformed, incomplete or unsupported input; not negative call evidence."""


def _need(condition, message):
    if not condition:
        raise EvidenceError(message)


def _hex(pc):
    return None if pc is None else f"0x{pc:08x}"


_REG = {name: i for i, name in enumerate(
    "zero ra sp gp tp t0 t1 t2 s0 s1 a0 a1 a2 a3 a4 a5 a6 a7 "
    "s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 t3 t4 t5 t6".split())}
_REG.update({f"x{i}": i for i in range(32)}, fp=8)
_BRANCH = set("beq bne blt bge bltu bgeu".split())
_CBRANCH = {"c.beqz", "c.bnez"}
# Only step over known non-control mnemonics in this listing dialect. This is
# not an operand/encoding checker for arithmetic, memory or custom ops.
_PLAIN = {}
for _size, _arity, _ops in (
    (4, 3, "add addi and andi or slli srli sub"),
    (4, 2, "auipc fence lb lbu lh lhu li lui lw sb sh sw"),
    (4, 1, "sf.cdiscard.d.l1"),
    (2, 2, "c.add c.addi c.addi16sp c.and c.li c.lui c.lw c.lwsp "
           "c.mv c.or c.slli c.srai c.srli c.sw c.swsp"),
    (2, 0, "c.nop"),
):
    _PLAIN.update(dict.fromkeys(_ops.split(), (_size, _arity)))

_ASM = re.compile(r"ram:([\da-fA-F]{8})[ \t]+([a-z][a-z0-9.]*)(?:[ \t]+(.+))?", re.ASCII)
_LINE_NO = re.compile(r"^[ \t]*[0-9]+:[ \t]+")
_IMM = r"-?(?:0x[0-9a-fA-F]{1,3}|[0-9]{1,4})"


@dataclass(frozen=True)
class Instruction:
    pc: int
    form: str
    width: int
    kind: str
    target: int | None = None
    rd: int | None = None

    @property
    def next_pc(self):
        return (self.pc + self.width) & MASK

    @property
    def link(self):
        return self.next_pc if self.rd not in (None, 0) else None

    def evidence(self):
        return dict(pc=_hex(self.pc), form=self.form, width=self.width,
                    kind=self.kind, target=_hex(self.target), rd=self.rd, link=_hex(self.link))


def _instruction(pc, op, args, stride):
    where = f"{_hex(pc)} {op}"
    width = 2 if op.startswith("c.") else 4
    kind, target, rd = "plain", None, None

    def arity(n):
        _need(len(args) == n, f"{where}: expected {n} operands")

    def reg(token):
        _need(token in _REG, f"{where}: expected a register, got {token!r}")
        return _REG[token]

    def absolute(token, bits):
        _need(re.fullmatch(r"0x[0-9a-fA-F]{8}", token), f"{where}: not a literal RV32 target")
        addr = int(token, 16)
        delta = ((addr - pc + (1 << 31)) & MASK) - (1 << 31)
        _need(addr % 2 == 0 and -(1 << (bits - 1)) <= delta < (1 << (bits - 1)),
              f"{where}: unaligned or out-of-range target {token}")
        return addr

    if op == "jal":
        arity(2)
        rd, target = reg(args[0]), absolute(args[1], 21)
        kind = {0: "jump", 1: "call"}.get(rd, "non-abi-link")
    elif op in ("c.jal", "c.j"):
        arity(1)
        target, rd = absolute(args[0], 12), int(op == "c.jal")
        kind = "call" if rd else "jump"
    elif op in _BRANCH or op in _CBRANCH:
        if op in _CBRANCH:
            arity(2)
            _need(8 <= reg(args[0]) <= 15, f"{where}: not a compressed branch register")
            target = absolute(args[1], 9)
        else:
            arity(3)
            reg(args[0]); reg(args[1])
            target = absolute(args[2], 13)
        kind = "branch"
    elif op == "ret":
        arity(0)
        # The printed alias suppresses the encoding width. Use the checked
        # row spacing (or explicit range end), not the alias, to step over it.
        _need(stride in (2, 4), f"{where}: unknown ret width")
        width, kind, rd = stride, "return", 0
    elif op in ("c.jr", "c.jalr"):
        arity(1)
        rs = reg(args[0])
        _need(rs != 0, f"{where}: reserved zero base")
        rd = int(op == "c.jalr")
        kind = "return" if rd == 0 and rs == 1 else "indirect"
    elif op == "jalr":
        if len(args) == 2:
            mem = re.fullmatch(rf"({_IMM})\(([a-z0-9]+)\)", args[1])
            _need(mem is not None, f"{where}: expected imm(register), not a resolved target")
            imm, rs = mem.groups()
        else:
            arity(3)
            rs, imm = args[1:]
        _need(re.fullmatch(_IMM, imm), f"{where}: invalid JALR immediate")
        offset = int(imm, 16 if "0x" in imm else 10)
        _need(-2048 <= offset <= 2047, f"{where}: JALR immediate outside signed 12 bits")
        rd, rs = reg(args[0]), reg(rs)
        kind = "return" if (rd, rs, offset) == (0, 1, 0) else "indirect"
    else:
        _need(op in _PLAIN, f"{where}: unsupported mnemonic")
        width, n = _PLAIN[op]
        arity(n)
    _need(stride == width, f"{where}: expected {width}-byte row, stride is {stride}")
    return Instruction(pc, op, width, kind, target, rd)


def parse_listing(text, entry, end):
    """Parse a complete, bounded FUNCTION/ASSEMBLY listing (end exclusive)."""
    _need(0 <= entry < end <= MASK + 1 and not (entry % 2 or end % 2), "invalid scope")
    lines = [s for line in text.splitlines() if (s := _LINE_NO.sub("", line).strip())]
    header = f"FUNCTION FUN_ram_{entry:08x} @ ram:{entry:08x}"
    _need(lines and lines[0] == header and lines.count("ASSEMBLY") == 1,
          f"{_hex(entry)}: expected function header and one ASSEMBLY block")
    raw = []
    for line in lines[lines.index("ASSEMBLY") + 1:]:
        m = _ASM.fullmatch(line)
        _need(m is not None, f"not an assembly row: {line!r}")
        pc_text, op, operands = m.groups()
        pc = int(pc_text, 16)
        _need(entry <= pc < end and pc % 2 == 0, f"row outside aligned scope: {line!r}")
        args = tuple(t.strip() for t in operands.split(",")) if operands else ()
        _need(all(re.fullmatch(r"[A-Za-z0-9_()+-]+", t) for t in args),
              f"malformed operand list: {line!r}")
        raw.append((pc, op, args))
    _need(raw and raw[0][0] == entry, f"{_hex(entry)}: missing entry instruction")
    pcs = {pc for pc, _, _ in raw}
    out = {}
    for i, (pc, op, args) in enumerate(raw):
        after = raw[i + 1][0] if i + 1 < len(raw) else end
        insn = _instruction(pc, op, args, after - pc)
        if insn.target is not None and entry <= insn.target < end:
            _need(insn.target in pcs, f"{_hex(pc)}: target inside scope but not on a row boundary")
        out[pc] = insn
    return out


def _walk(rows, entry, omit=None):
    """Local syntactic CFG: both branch arms, ordinary calls assumed to return."""
    seen, uncertain = set(), set()
    todo = [entry]
    while todo:
        pc = todo.pop()
        if pc in seen or pc == omit:
            continue
        insn = rows[pc]
        seen.add(pc)
        if insn.kind in ("indirect", "non-abi-link"):
            uncertain.add(pc)
            continue
        if insn.kind == "return":
            continue
        successors = (insn.target,) if insn.kind == "jump" else (insn.next_pc,)
        if insn.kind == "branch":
            successors += (insn.target,)
        for dest in successors:
            if dest in rows:
                todo.append(dest)
            else:
                uncertain.add(pc)
    return seen, uncertain


def scan_native(text, entry, end):
    """Scan for ra-linking literal edges to PUT, not symbol references or jumps."""
    rows = parse_listing(text, entry, end)
    seen, uncertain = _walk(rows, entry)
    calls, other = [], []
    for insn in rows.values():
        if insn.target != PUT:
            continue
        row = insn.evidence()
        if insn.kind != "call":
            other.append(row)
            continue
        bypass, _ = _walk(rows, entry, omit=insn.pc)
        row.update(local_cfg=("path" if insn.pc in seen else "unknown" if uncertain else "no-path"),
                   return_path_bypassing_site=any(rows[p].kind == "return" for p in bypass))
        calls.append(row)
    return dict(entry=_hex(entry), end_exclusive=_hex(end), basis="original assembly listing",
                direct_id_put=calls, other_literal_transfers_to_id_put=other,
                indirect_rows=[i.evidence() for i in rows.values() if i.kind == "indirect"],
                unresolved_cfg_exits=[_hex(p) for p in sorted(uncertain)])


_HELPERS = {
    "native_pop_id": (0x84004C16, 1), "w23_band_forward": (0x84057400, 1),
    "native_put_id": (PUT, 1), "w23_band_publish": (0x84057200, 2),
    "native_empty_diag": (0x8400BAD6, 1),
}
_OUTER_LINKS = {"0x8400ed8e": "0x8400ed92", "0x8400edd8": "0x8400eddc"}


def _load(text, source):
    def object_pairs(items):
        out = {}
        for k, v in items:
            _need(k not in out, f"{source}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def bad_constant(token):
        raise EvidenceError(f"{source}: invalid JSON constant {token}")

    try:
        result = json.loads(text, object_pairs_hook=object_pairs, parse_constant=bad_constant)
    except json.JSONDecodeError as exc:
        raise EvidenceError(f"{source}: {exc}") from exc
    _need(type(result) is dict, f"{source}: expected JSON object")
    return result


def _u32(value):
    _need(type(value) is int and 0 <= value <= MASK, "expected unsigned 32-bit integer")
    return value


def _digest_pair(a, b, what):
    _need(type(a) is str and re.fullmatch(r"[0-9a-f]{64}", a) and a == b,
          f"W24 {what}: digest fields disagree or are malformed")


def parse_w24(checks_text, linked_text):
    """Cross-check s4/s5 receipts; never resolve JALR from an assumed register."""
    checks, linked = _load(checks_text, "s4"), _load(linked_text, "s5")
    try:
        return _w24(checks, linked)
    except (KeyError, TypeError) as exc:
        raise EvidenceError(f"s4/s5: missing or wrongly shaped W24 receipt field: {exc}") from exc


def _w24(checks, linked):
    res = checks["results"]
    byte, static, coverage = res["bytes"], res["static"], res["callers"]
    _need(all(v["physical"] is False for v in (checks, linked, coverage)), "expected offline receipts")
    _digest_pair(checks["pair"], linked["pair"], "pair")
    _digest_pair(static["elf_sha256"], linked["elf"], "ELF")
    for section, symbol, pc, size in (
        (".outer_entry", "w24_public_rx", RX, 4),
        (".outer_dispatch", "w24_dispatch", DISPATCH, 20),
        (".outer_text", "w24_rx_service", BODY, 490),
    ):
        b, g = byte["sections"][section], linked["ghidra"][symbol]
        for obj in (b, g):
            _need((_u32(obj["pc"]), _u32(obj["bytes"])) == (pc, size), f"W24 {section}: wrong extent")
        _need(_u32(b["flags"]) == 6, f"W24 {section}: unexpected flags")
        _digest_pair(b["sha256"], g["section_sha"], section)

    for values in (static["normal_selectors"], byte["source_selectors"]):
        _need(type(values) is list and [_u32(v) for v in values] == [0, 1], "W24 selector mismatch")
    resume = _u32(static["native_resume"])
    _need(resume == RX + 4, "W24 native resume mismatch")
    links = static["parent"]["caller_links"]
    _need(links == byte["caller_links"] == _OUTER_LINKS, "W24 incoming RX caller links mismatch")
    _need(_u32(coverage["caller_edges"]) == len(links) and coverage["static_only"] == "static only",
          "unexpected W24 caller coverage scope")
    for field in ("natural_selection_observed", "production_selected", "worker_to_public_runtime_coverage"):
        _need(coverage[field] is False, f"unexpected W24 coverage claim: {field}")

    counts, occupied, put = Counter(), set(), None
    calls = static["calls"]
    _need(type(calls) is list, "W24 static.calls must be an array")
    for c in calls:
        name = c["helper"]
        pc, target, link = map(_u32, (c["pc"], c["target"], c["link"]))
        _need(type(name) is str and name in _HELPERS and _HELPERS[name][0] == target,
              "W24 helper name/target mismatch")
        _need(c["form"] == "jalr" and pc % 2 == 0 and link == pc + 4
              and BODY <= pc < link < BODY + 490, "W24 invalid JALR extent or link")
        _need(not occupied.intersection((pc, pc + 2)), "W24 overlapping call rows")
        occupied.update((pc, pc + 2))
        counts[name] += 1
        if name == "native_put_id":
            put = dict(pc=_hex(pc), target=_hex(target), form="jalr", width=4,
                       link=_hex(link), rd=None, basis="s4 reported resolved edge, not a byte decode",
                       local_cfg="branch path not supplied; exact guard and precursor unknown")
    want = {name: count for name, (_, count) in _HELPERS.items()}
    reported = byte["helper_counts"]
    _need(type(reported) is dict and counts == want and
          {k: _u32(v) for k, v in reported.items()} == want, "W24 helper inventory mismatch")

    return dict(id_put=put, incoming_outer_rx_links=links, entry_route=dict(
        basis="s4/s5 linked receipts and s6 fixture route checks, not selected bytes",
        public=_hex(RX), reported_entry_extent=4, dispatch=_hex(DISPATCH), body=_hex(BODY),
        normal_selectors=[0, 1], fixture_hops="no link; incoming outer ra preserved",
        reported_native_resume=_hex(resume), other_selector_path="not verified here"),
        incoming_worker_edges="static only", natural_selection_observed=False,
        production_selected=False, worker_to_public_runtime_coverage=False)


def report(s2, s3, s4, s5):
    native = {source: scan_native(text, *NATIVE_SCOPES[source])
              for source, text in (("s2", s2), ("s3", s3))}
    return dict(
        native=native, w24=parse_w24(s4, s5),
        proposed_w25_redirect=dict(basis="s1 proposal only", public=_hex(PUT),
                                   at="0x84004baa", target="0x84058c00", width=4, link=None,
                                   installed="unknown"),
        selected_entry_bytes="unknown for RX, other return consumer and ID-put; no selected image decoded",
        runtime=dict(outer_rx="s4/s6 report normal public RX fixture calls, not natural worker selection",
                     public_id_put="no normal public ID-put invocation demonstrated by s1-s6"),
    )


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    for source in ("s2", "s3", "s4", "s5"):
        ap.add_argument(f"--{source}", type=Path, required=True, help=f"local text for {source}")
    args = ap.parse_args(argv)
    try:
        output = report(*(getattr(args, s).read_text(encoding="utf-8") for s in ("s2", "s3", "s4", "s5")))
    except (OSError, UnicodeError, EvidenceError) as exc:
        ap.exit(2, f"invalid call evidence: {exc}\n")
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
