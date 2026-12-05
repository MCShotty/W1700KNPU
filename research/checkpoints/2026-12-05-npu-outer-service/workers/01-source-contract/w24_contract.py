"""Offline, section-based RV32 W24 outer RX contract (see README.md)."""
from __future__ import annotations

import argparse
from collections import Counter, deque
from dataclasses import asdict, dataclass
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import struct


class ContractError(ValueError):
    """The input could not be shown to satisfy the contract."""


PUBLIC = 0x84009DA4
DISPATCH = 0x84058800
BODY = 0x84058814
PAGE_END = 0x84058C00
RESUME = PUBLIC + 4
PROLOGUE = bytes.fromhex("13172500")  # s5:109; s8:27
CONTINUATION = bytes.fromhex("9387413d")  # s5:110: addi a5,gp,0x3d4
CALLERS = (0x8400ED8E, 0x8400EDD8)  # s6 build.caller_links; s8:78–79
HELPERS = {  # s10:3–7
    "native_pop_id": 0x84004C16,
    "native_put_id": 0x84004B96,
    "native_empty_diag": 0x8400BAD6,
    "w23_band_forward": 0x84057400,
    "w23_band_publish": 0x84057200,
}
LEGACY = {0x8400F1EA: "handoff", 0x8400F1B4: "publisher"}  # s1:16–17; s5
REQUIRED_CALLS = dict.fromkeys(HELPERS, 1) | {"w23_band_publish": 2}  # s12
SECTIONS = {".outer_entry": PUBLIC, ".outer_dispatch": DISPATCH, ".outer_text": BODY}

# Expectations transcribed from s6/s7, never derived from the supplied artifact.
ELF_SHA256 = "39b2d1a1d206e04f03f0f2cd4ee898028b7eeb0deca205747e932ad2dc1e1aa5"
PARENT_SHA256 = "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac"
CANDIDATE_SHA256 = "493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab"
SECTION_PINS = {
    ".outer_entry": (PUBLIC, 4, "a17282145cddbbb5eb4b4963a04b733f24c17af528c1e3d16b6c2df25808c3f4"),
    ".outer_dispatch": (DISPATCH, 20, "09827680434b254810917ef5f8793b96a617874ea3215333a81a317c4842cf7c"),
    ".outer_text": (BODY, 490, "a0565088b5f472e26240f389f9d5e76a59e6c0873a03c7a2f45733be92075690"),
}
WORD_MASK = 0xFFFFFFFF
RA, A4 = 1, 14
CALLER_SAVED = (RA, 5, 6, 7, *range(10, 18), *range(28, 32))
BRANCHES = {0: "beq", 1: "bne", 4: "blt", 5: "bge", 6: "bltu", 7: "bgeu"}
TRANSFERS = frozenset(BRANCHES.values()) | {"jal", "jalr"}


def require(ok: bool, message: str, pc: int | None = None) -> None:
    if not ok:
        raise ContractError(message if pc is None else f"0x{pc:08x}: {message}")


def sx(n: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (n ^ sign) - sign


@dataclass(frozen=True)
class Insn:
    pc: int
    size: int
    word: int
    op: str
    rd: int = 0
    rs1: int = 0
    rs2: int = 0
    imm: int = 0

    @property
    def next_pc(self) -> int:
        return self.pc + self.size

    @property
    def relative_target(self) -> int:
        return (self.pc + self.imm) & WORD_MASK


def _word(pc: int, w: int) -> Insn:
    opc, rd, f3 = w & 127, (w >> 7) & 31, (w >> 12) & 7
    r1, r2, f7 = (w >> 15) & 31, (w >> 20) & 31, w >> 25

    def i(op="other", dest=0, src=0, src2=0, imm=0):
        return Insn(pc, 4, w, op, dest, src, src2, imm)

    if opc == 0x6F:
        n = (w >> 31) << 20 | (w & 0xFF000) | ((w >> 20) & 1) << 11 | ((w >> 21) & 1023) << 1
        return i("jal", rd, imm=sx(n, 21))
    if opc == 0x67 and f3 == 0:
        return i("jalr", rd, r1, imm=sx(w >> 20, 12))
    if opc == 0x63 and f3 in BRANCHES:
        n = (w >> 31) << 12 | ((w >> 7) & 1) << 11 | ((w >> 25) & 63) << 5 | ((w >> 8) & 15) << 1
        return i(BRANCHES[f3], src=r1, src2=r2, imm=sx(n, 13))
    if opc in (0x17, 0x37):
        return i("auipc" if opc == 0x17 else "lui", rd, imm=w & 0xFFFFF000)
    if opc == 0x13:
        if f3 == 0:
            return i("addi", rd, r1, imm=sx(w >> 20, 12))
        if f3 == 1 and f7 == 0:
            return i("slli", rd, r1, imm=r2)
        if f3 not in (1, 5) or f3 == 5 and f7 in (0, 32):
            return i(dest=rd)
    if opc == 0x33 and (f7 in (0, 1) or f7 == 32 and f3 in (0, 5)):
        return i("add", rd, r1, r2) if (f7, f3) == (0, 0) else i(dest=rd)
    if opc == 0x03 and f3 in (0, 1, 2, 4, 5) or opc == 0x2F and f3 == 2:
        return i(dest=rd)  # integer load or AMO result is unknown
    if opc == 0x23 and f3 in (0, 1, 2) or opc == 0x0F and f3 in (0, 1):
        return i()  # store/fence: no GPR destination
    if opc == 0x73 and f3 in (1, 2, 3, 5, 6, 7):
        return i(dest=rd)  # CSR result is unknown; no system/trap transfers
    raise ContractError(f"0x{pc:08x}: unsupported RV32 word 0x{w:08x}")


def _half(pc: int, h: int) -> Insn:
    q, f, high = h & 3, h >> 13, (h >> 12) & 1
    rd, r2 = (h >> 7) & 31, (h >> 2) & 31
    prime = 8 + (rd & 7)
    n = sx(high << 5 | r2, 6)

    def i(op="other", dest=0, src=0, src2=0, imm=0):
        return Insn(pc, 2, h, op, dest, src, src2, imm)

    if q == 0:
        if (f == 0 and (h & 0x1FE0)) or f == 2:  # c.addi4spn or c.lw
            return i(dest=8 + (r2 & 7))
        if f == 6:  # c.sw
            return i()
    if q == 1:
        if f == 0:  # c.nop / c.addi
            return i("addi", rd, rd, imm=n)
        if f == 2:  # c.li
            return i("addi", rd, imm=n)
        if f == 3 and n and rd:
            return i(dest=2) if rd == 2 else i("lui", rd, imm=n << 12)
        if f == 4 and (not high or (h >> 10) & 3 == 2):
            return i(dest=prime)  # compact shifts/andi/ALU; result forgotten
        if f in (1, 5):  # RV32 c.jal / c.j
            n = (high << 11 | ((h >> 11) & 1) << 4 | ((h >> 9) & 3) << 8 |
                 ((h >> 8) & 1) << 10 | ((h >> 7) & 1) << 6 | ((h >> 6) & 1) << 7 |
                 ((h >> 3) & 7) << 1 | ((h >> 2) & 1) << 5)
            return i("jal", RA if f == 1 else 0, imm=sx(n, 12))
        if f in (6, 7):  # c.beqz / c.bnez
            n = (high << 8 | ((h >> 10) & 3) << 3 | ((h >> 5) & 3) << 6 |
                 ((h >> 3) & 3) << 1 | ((h >> 2) & 1) << 5)
            return i("beq" if f == 6 else "bne", src=prime, imm=sx(n, 9))
    if q == 2:
        if f == 0 and not high:  # c.slli
            return i("slli", rd, rd, imm=r2)
        if f == 2 and rd or f == 6:  # c.lwsp / c.swsp
            return i(dest=rd if f == 2 else 0)
        if f == 4:
            if r2:
                return i("add", rd, rd if high else 0, r2)  # c.add / c.mv
            if rd:  # c.jalr / c.jr (not c.ebreak)
                return i("jalr", RA if high else 0, rd)
    raise ContractError(f"0x{pc:08x}: unsupported RV32C halfword 0x{h:04x}")


def decode(text: bytes, start: int) -> tuple[Insn, ...]:
    """Decode mixed-width instruction boundaries and relevant RV32IMAC effects."""
    require(0 <= start <= start + len(text) <= 1 << 32 and start % 2 == 0,
            "invalid instruction extent", start)
    result = []
    off = 0
    while off < len(text):
        pc = start + off
        require(off + 2 <= len(text), "truncated halfword", pc)
        h, = struct.unpack_from("<H", text, off)
        if h & 3 != 3:
            ins = _half(pc, h)
        else:
            require(h & 0x1F != 0x1F, "instruction longer than 32 bits", pc)
            require(off + 4 <= len(text), "truncated word", pc)
            ins = _word(pc, struct.unpack_from("<I", text, off)[0])
        result.append(ins)
        off += ins.size
    return tuple(result)


def check_entry(public: bytes, gate: bytes) -> None:
    """Prove the exact W24 selector, scratch-register use and no-link replay."""
    require(len(public) == 4, "public patch must be one word", PUBLIC)
    require(len(gate) == 20, "dispatcher must be five words", DISPATCH)

    def jump(ins, target):
        require(ins.size == 4 and ins.op == "jal" and ins.rd == 0 and ins.relative_target == target,
                f"expected JAL x0 to 0x{target:08x}", ins.pc)

    jump(decode(public, PUBLIC)[0], DISPATCH)
    insns = decode(gate, DISPATCH)
    require(tuple(i.size for i in insns) == (4,) * 5, "dispatcher isn't five uncompressed instructions", DISPATCH)
    test, select, normal, replay, fallback = insns
    # This is the ONLY pre-branch write: sltiu a4,a0,2. s11's service has
    # only a0/a1 arguments. a4 is caller-saved, and on the native path it
    # is dead on entry to the displaced slli, which defines it from a0.
    require(test.word == 0x00253713, "expected unsigned selector sltiu a4,a0,2", test.pc)
    require((select.op, select.rs1, select.rs2, select.relative_target) == ("beq", A4, 0, replay.pc),
            "non-0/1 selector must branch to native replay", select.pc)
    jump(normal, BODY)
    require(gate[12:16] == PROLOGUE, "native fallback must replay slli a4,a0,2 exactly", replay.pc)
    jump(fallback, RESUME)


@dataclass(frozen=True)
class CallSite:
    pc: int
    target: int
    helper: str
    form: str
    link: int


def _after(i: Insn, before: tuple) -> tuple:
    """A GPR is a known RV32 constant or None. x0 is always zero."""
    if not i.rd:
        return before
    r = list(before)
    x, y = r[i.rs1], r[i.rs2]
    value = None
    if i.op in ("jal", "jalr"):
        for k in CALLER_SAVED:
            r[k] = None  # abstract call-return edge (external ABI)
    elif i.op == "lui":
        value = i.imm
    elif i.op == "auipc":
        value = i.pc + i.imm
    elif x is not None:
        if i.op == "addi":
            value = x + i.imm
        elif i.op == "slli":
            value = x << i.imm
        elif i.op == "add" and y is not None:
            value = x + y
    r[i.rd] = None if value is None else value & WORD_MASK
    return tuple(r)


def check_body(text: bytes) -> tuple[tuple[CallSite, ...], tuple[int, ...]]:
    """Find static C-body call sites; follow both sides of conditional edges."""
    require(0 < len(text) <= PAGE_END - BODY, "service exceeds checked page", BODY)
    code = {i.pc: i for i in decode(text, BODY)}
    state = {BODY: (0,) + (None,) * 31}
    work = deque([BODY])
    while work:
        pc = work.popleft()
        i = code[pc]
        if i.op in BRANCHES.values():
            successors = (i.next_pc, i.relative_target)
        elif i.op == "jal" and i.rd == 0:
            successors = (i.relative_target,)
        elif i.op == "jalr" and i.rd == 0:
            successors = ()  # checked after the fixed point; only ABI RET is allowed
        else:
            successors = (i.next_pc,)
        out = _after(i, state[pc])
        for dest in successors:
            require(dest in code, f"edge to 0x{dest:08x} is outside the C body or not an instruction start", pc)
            old = state.get(dest)
            joined = out if old is None else tuple(a if a == b else None for a, b in zip(old, out))
            if joined != old:
                state[dest] = joined
                work.append(dest)

    calls, returns = [], []
    helpers = {address: name for name, address in HELPERS.items()}
    for pc, i in code.items():
        if pc not in state or i.op not in ("jal", "jalr"):
            continue
        if i.op == "jal" and i.rd == 0:
            continue  # already checked as a local jump
        if i.op == "jalr" and i.rd == 0:
            require((i.rs1, i.imm) == (RA, 0) and state[pc][RA] is None,
                    "unexpected no-link indirect transfer (only ABI RET is allowed)", pc)
            returns.append(pc)
            continue
        require(i.rd == RA, "helper calls must link in ra (x1)", pc)
        if i.op == "jal":
            target = i.relative_target
        else:
            base = state[pc][i.rs1]
            require(base is not None, "unresolved indirect linked call", pc)
            target = (base + i.imm) & 0xFFFFFFFE  # RV32 JALR clears bit zero
        require(target not in LEGACY, f"legacy {LEGACY.get(target)} target 0x{target:08x}", pc)
        require(target in helpers, f"unapproved linked call target 0x{target:08x}", pc)
        calls.append(CallSite(pc, target, helpers[target], ("c." if i.size == 2 else "") + i.op, i.next_pc))

    for pc, i in code.items():
        require(pc in state or i.op not in TRANSFERS, "unreachable control transfer in C body", pc)
    require(bool(returns), "no statically reachable ABI return", BODY)
    counts = Counter(c.helper for c in calls)
    require(counts == REQUIRED_CALLS,
            f"wrong static call-site counts: expected {REQUIRED_CALLS}, found {dict(counts)}", BODY)
    return tuple(calls), tuple(returns)


@dataclass(frozen=True)
class Section:
    pc: int
    data: bytes

    def receipt(self) -> tuple[int, int, str]:
        return self.pc, len(self.data), sha256(self.data).hexdigest()


def _read_elf(blob: bytes, page_end: int, dispatch_symbol: str, service_symbol: str) -> dict[str, Section]:
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    try:
        elf = ELFFile(BytesIO(blob))
        require((elf.elfclass, elf.little_endian, elf["e_machine"], elf["e_type"], elf["e_entry"]) ==
                (32, True, "EM_RISCV", "ET_EXEC", PUBLIC), "expected little-endian RV32 ET_EXEC at public ABI")
        require(all(p["p_type"] not in ("PT_INTERP", "PT_DYNAMIC") for p in elf.iter_segments()),
                "dynamic ELF is not the linked section payload")
        sections = list(elf.iter_sections())
        names = {n: [] for n in SECTIONS}
        payloads, indices, spans = {}, {}, []
        for ix, s in enumerate(sections):
            if s.name in names:
                names[s.name].append(ix)
            size, flags, kind = s["sh_size"], s["sh_flags"], s["sh_type"]
            require(not size or kind not in ("SHT_REL", "SHT_RELA", "SHT_RELR", "SHT_DYNAMIC"),
                    f"unexpected relocation/dynamic section {s.name}")
            if not size or not flags & 2:  # SHF_ALLOC
                continue
            require(s.name in SECTIONS and s.name not in payloads and flags == 6 and kind == "SHT_PROGBITS",
                    f"unexpected allocated section or flags: {s.name}")
            pc, off = s["sh_addr"], s["sh_offset"]
            require(pc == SECTIONS[s.name], f"wrong address for {s.name}", pc)
            require(0 <= off <= len(blob) - size and size % 2 == 0, f"bad file extent of {s.name}", pc)
            bound = {".outer_entry": PUBLIC + 4, ".outer_dispatch": BODY, ".outer_text": page_end}[s.name]
            require(pc + size <= bound, f"{s.name} exceeds its allowed extent", pc)
            require(pc + size == bound or s.name == ".outer_text", f"short {s.name}", pc)
            data = s.data()
            require(len(data) == size, f"short section data for {s.name}", pc)
            payloads[s.name] = Section(pc, data)
            indices[ix] = payloads[s.name]
            spans.append((off, off + size))
        require(set(payloads) == set(SECTIONS) and all(len(v) == 1 for v in names.values()),
                "expected exactly one of each W24 payload section")
        spans.sort()
        require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "overlapping payload file ranges")

        tables = [s for s in sections if isinstance(s, SymbolTableSection)]
        symtabs = [s for s in tables if s.name == ".symtab" and s["sh_type"] == "SHT_SYMTAB"]
        require(len(symtabs) == 1, "expected one .symtab")
        symbols = {}
        for table in tables:
            require(table["sh_entsize"] == 16 and table["sh_size"] >= 16 and table["sh_size"] % 16 == 0,
                    f"malformed ELF32 symbol table {table.name}")
            for j, sym in enumerate(table.iter_symbols()):
                index, value, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
                kind = sym["st_info"]["type"]
                if index in ("SHN_UNDEF", 0):
                    require(j == 0 and not sym.name and value == size == 0 and kind == "STT_NOTYPE" and
                            sym["st_info"]["bind"] == "STB_LOCAL", f"unresolved symbol: {sym.name or '<unnamed>'}")
                    continue
                require(index not in ("SHN_COMMON", "SHN_XINDEX"), f"unresolved section for {sym.name}")
                if isinstance(index, int):
                    require(0 < index < len(sections), f"bad section index for {sym.name}")
                    if index in indices and (size or kind == "STT_FUNC"):
                        section = indices[index]
                        require(section.pc <= value < value + max(size, 1) <= section.pc + len(section.data),
                                f"symbol {sym.name} escapes its payload", value)
                if table is symtabs[0]:
                    symbols.setdefault(sym.name, []).append(sym)

        def unique(label):
            choices = symbols.get(label, ())
            require(len(choices) == 1, f"missing or duplicate symbol {label}")
            return choices[0]

        for label, sec in (("w24_public_rx", ".outer_entry"), (dispatch_symbol, ".outer_dispatch"),
                           (service_symbol, ".outer_text")):
            sym = unique(label)
            p = payloads[sec]
            require((sym["st_shndx"], sym["st_value"], sym["st_size"], sym["st_info"]["type"]) ==
                    (names[sec][0], p.pc, len(p.data), "STT_FUNC") and sym["st_info"]["bind"] == "STB_GLOBAL",
                    f"{label} must be the global function spanning {sec}", p.pc)
        for label, target in (HELPERS | {"w24_native_after_first": RESUME}).items():
            sym = unique(label)
            require((sym["st_shndx"], sym["st_value"], sym["st_size"]) == ("SHN_ABS", target, 0),
                    f"wrong absolute definition for {label}")
        return payloads
    except ContractError:
        raise
    except (ELFError, struct.error, ValueError, IndexError, KeyError, TypeError, OverflowError) as exc:
        raise ContractError(f"malformed ELF: {exc}") from exc


def _verify(blob: bytes, page_end: int, dispatch_symbol: str, service_symbol: str) -> tuple[dict, dict[str, Section]]:
    require(BODY < page_end <= PAGE_END, "page end must not widen the checked W24 page")
    payloads = _read_elf(blob, page_end, dispatch_symbol, service_symbol)
    check_entry(payloads[".outer_entry"].data, payloads[".outer_dispatch"].data)
    calls, returns = check_body(payloads[".outer_text"].data)
    return {
        "elf_sha256": sha256(blob).hexdigest(),
        "sections": {name: dict(zip(("pc", "bytes", "sha256"), p.receipt())) for name, p in payloads.items()},
        "normal_selectors": [0, 1], "native_resume": RESUME,
        "calls": [asdict(c) for c in calls], "returns": list(returns),
    }, payloads


def verify(elf_path: str | os.PathLike | bytes, *, page_end: int = PAGE_END,
           dispatch_symbol: str = "w24_dispatch", service_symbol: str = "w24_rx_service") -> dict:
    """Check the W24 structure and static links. A bytes argument is ELF contents."""
    blob = elf_path if isinstance(elf_path, bytes) else Path(elf_path).read_bytes()
    report, _ = _verify(blob, page_end, dispatch_symbol, service_symbol)
    return report


def _caller_word(pc: int) -> bytes:
    n = (PUBLIC - pc) & 0x1FFFFF
    w = ((n >> 20) << 31 | ((n >> 1) & 1023) << 21 | ((n >> 11) & 1) << 20 |
         (n & 0xFF000) | (RA << 7) | 0x6F)
    return struct.pack("<I", w)


def _parent_base(raw: bytes) -> int:
    # s8 views CODE as flat guest-addressed bytes. Recover the offset without
    # assuming a host-specific file path or base: require unique agreement of
    # the prologue, continuation, two original JALs and the whole zero page.
    anchor, start, candidates = PROLOGUE + CONTINUATION, 0, []
    while (off := raw.find(anchor, start)) != -1:
        start = off + 1
        base = PUBLIC - off
        if base < 0 or base % 2 or base + len(raw) < PAGE_END or base + len(raw) > 1 << 32:
            continue
        if any(pc < base or raw[pc - base:pc - base + 4] != _caller_word(pc) for pc in CALLERS):
            continue
        if raw[DISPATCH - base:PAGE_END - base] == bytes(PAGE_END - DISPATCH):
            candidates.append(base)
    require(len(candidates) == 1, "parent lacks a unique flat CODE layout with native prologue, callers and zero page")
    return candidates[0]


def _check_parent(raw: bytes, payloads: dict[str, Section]) -> dict:
    digest = sha256(raw).hexdigest()
    require(digest == PARENT_SHA256, "W24 parent CODE SHA-256 differs from the direct W23 parent pin")
    base = _parent_base(raw)
    # Hash a virtual overlay exactly as section extraction in s8. No patched
    # image is emitted. All spans outside the three checked payloads are raw.
    h, view, last = sha256(), memoryview(raw), 0
    for p in sorted(payloads.values(), key=lambda p: p.pc):
        off = p.pc - base
        require(last <= off <= len(raw) - len(p.data), "overlay outside parent or overlaps", p.pc)
        h.update(view[last:off])
        h.update(p.data)
        last = off + len(p.data)
    h.update(view[last:])
    require(h.hexdigest() == CANDIDATE_SHA256, "virtual overlay SHA-256 differs from W24 candidate pin")
    return {"code_sha256": digest, "guest_base": base, "overlay_sha256": h.hexdigest(),
            "caller_links": {hex(pc): hex(pc + 4) for pc in CALLERS}}


def actual_inputs() -> dict:
    """Verify the receipt-pinned W24_ELF and, if set, W24_PARENT_CODE."""
    path = os.environ.get("W24_ELF")
    require(bool(path), "W24_ELF must name the pinned linked ELF")
    blob = Path(path).read_bytes()
    require(sha256(blob).hexdigest() == ELF_SHA256, "W24 ELF SHA-256 differs from s6/s7 pin")
    report, payloads = _verify(blob, PAGE_END, "w24_dispatch", "w24_rx_service")
    for name, pin in SECTION_PINS.items():
        require(payloads[name].receipt() == pin, f"{name} differs from s6/s7 receipt")
    path = os.environ.get("W24_PARENT_CODE")
    report["parent"] = _check_parent(Path(path).read_bytes(), payloads) if path else None
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("elf", nargs="?", type=Path, help="structural checks on a local ELF")
    mode.add_argument("--actual-inputs", action="store_true", help="check the s6/s7 pins using W24_ELF and optional W24_PARENT_CODE")
    args = parser.parse_args()
    try:
        print(json.dumps(actual_inputs() if args.actual_inputs else verify(args.elf), indent=2))
    except (ContractError, OSError) as exc:
        parser.exit(1, f"W24 contract failed: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
