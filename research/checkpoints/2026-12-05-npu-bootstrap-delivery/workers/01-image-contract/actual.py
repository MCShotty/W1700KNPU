"""Read-only qualification of the fixed W29 CODE overlay (standard library only).

An ELF is a source of section bytes and symbols, not something to load. The
register proof is limited to the named straight-line islands and the displaced
instructions on the nominal path. It assumes a live snapshot separate from the
route's private stack and does not execute the native firmware.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import struct


BASE = 0x84000000
ISLAND, ISLAND_END = 0x8405C000, 0x8405C800
PARENT_PIN = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
TX_DIAG, TX_MOVE, TX_LINK = 0x8400FBA0, 0x8400FBA4, 0x8400FBAA
RA, SP, S0, A0 = 1, 2, 8, 10
MASK = 0xFFFFFFFF


class ContractError(ValueError):
    """The inputs do not satisfy the W29 CODE contract."""


@dataclass(frozen=True)
class Wrapper:
    name: str
    pc: int
    size: int
    call: int
    impl: int
    width: str
    route: int
    route_size: int

    @property
    def section(self):
        return ".cb_" + self.name


# Nominal order (s2); exact island and reader footprints (s3, s4).
WRAPPERS = (
    Wrapper("band0",   0x8400FF88, 20, 0x8400FF90, 0x8400DCC0, "byte", 0x8405C000, 24),
    Wrapper("txcheck", 0x8400FB84, 48, 0x8400FBA6, 0x8400E30E, "word", 0x8405C018, 24),
    Wrapper("pkt",     0x8400FEBE, 18, 0x8400FEC4, 0x8400DBBE, "word", 0x8405C030, 20),
    Wrapper("txpkt",   0x8400FB2E, 18, 0x8400FB34, 0x8400E2BC, "word", 0x8405C044, 20),
    Wrapper("ba",      0x8400FEAC, 18, 0x8400FEB2, 0x8400DC0E, "word", 0x8405C058, 20),
    Wrapper("force",   0x8400FF0C, 20, 0x8400FF14, 0x8400DACE, "byte", 0x8405C06C, 24),
)
STOCK = {w.section: (w.pc, w.size) for w in WRAPPERS}
CANDIDATE = {**STOCK, ".cb_routes": (ISLAND, 132), ".cb_text": (0x8405C084, 10)}
FUNCTIONS = {
    **{f"w29_{w.name}": (w.section, w.pc, w.size) for w in WRAPPERS},
    **{f"w29_{w.name}_route": (".cb_routes", w.route, w.route_size) for w in WRAPPERS},
    "w29_read_word": (".cb_text", 0x8405C084, 4),
    "w29_read_byte": (".cb_text", 0x8405C088, 6),
}


def _need(condition, message):
    if not condition:
        raise ContractError(message)


def _extent(size, off, n, label):
    _need(0 <= off <= size and 0 <= n <= size - off, f"{label}: out of bounds")


def _same(a, b, pc, label):
    if a != b:
        off = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        raise ContractError(f"{label} at 0x{pc + off:08x}")


def _disjoint(spans, label):
    end = 0
    for start, stop in sorted(spans):
        _need(start >= end, f"{label}: overlap at 0x{start:x}")
        end = stop


_EHDR = struct.Struct("<16sHHIIIIIHHHHHH")
_SHDR = struct.Struct("<10I")
_SYM = struct.Struct("<IIIBBH")


@dataclass(frozen=True)
class Section:
    index: int
    name: str
    kind: int
    flags: int
    pc: int
    off: int
    size: int
    link: int
    align: int
    entsize: int

    def data(self, elf):
        return elf[self.off:self.off + self.size]


def _string(table, off):
    _extent(len(table), off, 1, "ELF string")
    end = table.find(b"\0", off)
    _need(end >= 0, "ELF string is not terminated")
    return table[off:end]


def _strtab(elf, kind, flags, off, size):
    _need(kind == 3 and not flags & 0x800, "expected an uncompressed ELF string table")
    _extent(len(elf), off, size, "ELF string table")
    data = elf[off:off + size]
    _need(data[:1] == data[-1:] == b"\0", "malformed ELF string table")
    return data


def _sections(elf):
    _extent(len(elf), 0, _EHDR.size, "ELF header")
    (ident, kind, machine, version, _, phoff, shoff, _, ehsize,
     phsize, phnum, shsize, shnum, shstr) = _EHDR.unpack_from(elf)
    _need(ident[:7] == b"\x7fELF\x01\x01\x01" and (kind, machine, version) == (2, 243, 1),
          "expected a linked little-endian RV32 ELF")
    _need(ehsize == _EHDR.size and shsize == _SHDR.size and shoff % 4 == 0,
          "invalid ELF header sizes or section table alignment")
    _need(0 < shstr < shnum < 0xFF00 and phnum != 0xFFFF, "unsupported ELF numbering")
    shend = shoff + shnum * shsize
    _extent(len(elf), shoff, shend - shoff, "ELF section headers")
    spans = [(0, ehsize), (shoff, shend)]
    if phnum:
        _need(phsize == 32, "invalid ELF program header size")
        _extent(len(elf), phoff, phnum * phsize, "ELF program headers")
        spans.append((phoff, phoff + phnum * phsize))
    rows = list(_SHDR.iter_unpack(elf[shoff:shend]))
    _need(not any(rows[0]), "invalid null ELF section")
    for _, typ, _, _, off, size, *_ in rows[1:]:
        if size and typ != 8:  # NOBITS has no file extent
            _extent(len(elf), off, size, "ELF section payload")
            spans.append((off, off + size))
    _disjoint(spans, "ELF file spans")
    _, typ, flags, _, off, size, *_ = rows[shstr]
    names = _strtab(elf, typ, flags, off, size)
    return tuple(Section(i, _string(names, no).decode("ascii", "backslashreplace"),
                         typ, flags, pc, off, size, link, align, ent)
                 for i, (no, typ, flags, pc, off, size, link, _, align, ent)
                 in enumerate(rows[1:], 1))


def _mapped(sections, layout, code_size):
    mapped = {}
    for s in sections:
        if not s.size or not s.flags & 2:
            continue
        _need(s.kind == 1 and (s.flags & 0xC07) == 6, f"{s.name}: not file-backed RX CODE")
        _need(s.name not in mapped and layout.get(s.name) == (s.pc, s.size),
              f"{s.name}: wrong CODE placement or span")
        # Use the exact script-pinned VMA above, not a VMA rounded to the ELF
        # section's nominal sh_addralign. RV32C permits halfword CODE addresses,
        # including the fixed .cb_pkt and .cb_txpkt entries. This corrects the
        # baseline's sh_addr % sh_addralign placement assumption for overlays.
        _need((s.pc | s.size) & 1 == 0 and (s.align == 0 or not s.align & (s.align - 1)),
              f"{s.name}: invalid CODE alignment")
        _extent(code_size, s.pc - BASE, s.size, s.name)
        mapped[s.name] = s
    _need(mapped.keys() == layout.keys(), "missing complete CODE sections")
    _disjoint(((s.pc, s.pc + s.size) for s in mapped.values()), "CODE sections")
    return mapped


def _functions(elf, sections, mapped):
    symtabs = [s for s in sections if s.kind == 2]
    _need(len(symtabs) == 1, "expected one ELF static symbol table")
    tab = symtabs[0]
    by_index = {s.index: s for s in sections}
    _need(tab.entsize == _SYM.size and tab.size >= _SYM.size and tab.size % _SYM.size == 0
          and not tab.flags & 0x800 and tab.link in by_index, "invalid ELF symbol table")
    strings = by_index[tab.link]
    names = _strtab(elf, strings.kind, strings.flags, strings.off, strings.size)
    symbols = tab.data(elf)
    _need(not any(symbols[:_SYM.size]), "invalid null ELF symbol")
    wanted = {name.encode("ascii"): name for name in FUNCTIONS}
    found = {}
    for no, pc, size, info, _, index in _SYM.iter_unpack(symbols):
        name = wanted.get(_string(names, no))
        if name is None:
            continue
        section, expected_pc, expected_size = FUNCTIONS[name]
        _need(name not in found and index == mapped[section].index and info & 15 in (0, 2)
              and (pc, size) == (expected_pc, expected_size), f"{name}: wrong ELF function span")
        found[name] = {"pc": pc, "bytes": size}
    _need(found.keys() == FUNCTIONS.keys(), "missing W29 ELF symbols")
    return found


def _raw(code, pc, size):
    off = pc - BASE
    _extent(len(code), off, size, "flat CODE")
    return code[off:off + size]


def _overlay(parent, child, sections):
    """Check all mapped payloads and all gaps, then count actual unequal bytes."""
    _need(len(parent) == len(child), "parent and child CODE lengths differ")
    cursor = 0
    for pc, body in sorted(sections):
        off = pc - BASE
        _extent(len(child), off, len(body), "overlay")
        _need(cursor <= off, "overlay spans overlap")
        _same(parent[cursor:off], child[cursor:off], BASE + cursor, "changed CODE gap")
        _same(body, child[off:off + len(body)], pc, "candidate ELF differs from flat CODE")
        cursor = off + len(body)
    _same(parent[cursor:], child[cursor:], BASE + cursor, "changed CODE gap")
    return sum(a != b for a, b in zip(parent, child))


@dataclass(frozen=True)
class Insn:
    pc: int
    size: int
    bits: int

    @property
    def link(self):
        return self.pc + self.size


def _parcels(body, pc):
    _need((len(body) | pc) & 1 == 0, "odd instruction span")
    out = {}
    off = 0
    while off < len(body):
        half = int.from_bytes(body[off:off + 2], "little")
        _need(half & 31 != 31, f"unsupported instruction length at 0x{pc + off:08x}")
        n = 4 if half & 3 == 3 else 2
        _extent(len(body), off, n, f"instruction at 0x{pc + off:08x}")
        out[pc + off] = Insn(pc + off, n, int.from_bytes(body[off:off + n], "little"))
        off += n
    return out


def _at(code, pc):
    _need(pc in code, f"0x{pc:08x} is not an instruction boundary")
    return code[pc]


def _signed(n, bits):
    top = 1 << (bits - 1)
    return (n ^ top) - top


@dataclass(frozen=True)
class Op:
    kind: str
    rd: int = 0
    rs1: int = 0
    rs2: int = 0
    imm: int = 0


def _decode(i):
    w = i.bits
    if i.size == 4:
        opcode, rd, f = w & 127, (w >> 7) & 31, (w >> 12) & 7
        rs1, rs2, imm = (w >> 15) & 31, (w >> 20) & 31, _signed(w >> 20, 12)
        if opcode == 0x6F:
            d = (w >> 31) << 20 | ((w >> 21) & 1023) << 1 | ((w >> 20) & 1) << 11 | (w & 0xFF000)
            return Op("jal", rd, imm=_signed(d, 21))
        if opcode == 0x67 and f == 0:
            return Op("jalr", rd, rs1, imm=imm)
        if opcode in (0x17, 0x37):
            return Op("auipc" if opcode == 0x17 else "lui", rd, imm=w & 0xFFFFF000)
        if opcode == 0x13 and f == 0:
            return Op("addi", rd, rs1, imm=imm)
        if opcode == 0x33 and f == 0 and w >> 25 == 0:
            return Op("add", rd, rs1, rs2)
        if opcode == 0x03 and f in (2, 4):
            return Op("lw" if f == 2 else "lbu", rd, rs1, imm=imm)
        if opcode == 0x23 and f == 2:
            return Op("sw", rs1=rs1, rs2=rs2, imm=_signed((w >> 25) << 5 | rd, 12))
    else:
        q, f, rd, rs2 = w & 3, w >> 13, (w >> 7) & 31, (w >> 2) & 31
        ci = _signed(((w >> 12) & 1) << 5 | rs2, 6)
        if q == 0 and f in (2, 6):  # C.LW / C.SW
            base, reg = 8 + (rd & 7), 8 + (rs2 & 7)
            off = ((w >> 10) & 7) << 3 | ((w >> 6) & 1) << 2 | ((w >> 5) & 1) << 6
            return Op("lw", reg, base, imm=off) if f == 2 else Op("sw", rs1=base, rs2=reg, imm=off)
        if q == 0 and f == 0:  # C.ADDI4SPN
            off = ((w >> 7) & 15) << 6 | ((w >> 11) & 3) << 4 | ((w >> 5) & 1) << 3 | ((w >> 6) & 1) << 2
            if off:
                return Op("addi", 8 + (rs2 & 7), SP, imm=off)
        if q == 1 and f == 0:
            return Op("addi", rd, rd, imm=ci)
        if q == 1 and f == 2 and rd:  # C.LI
            return Op("addi", rd, imm=ci)
        if q == 1 and f == 3 and rd:
            if rd == SP:
                off = ((w >> 12) & 1) << 9 | ((w >> 6) & 1) << 4 | ((w >> 5) & 1) << 6 | ((w >> 3) & 3) << 7 | ((w >> 2) & 1) << 5
                if off:
                    return Op("addi", SP, SP, imm=_signed(off, 10))
            elif ci:
                return Op("lui", rd, imm=ci << 12)
        if q == 1 and f in (1, 5):  # RV32 C.JAL / C.J
            d = ((w >> 12) & 1) << 11 | ((w >> 11) & 1) << 4 | ((w >> 9) & 3) << 8 | ((w >> 8) & 1) << 10 | ((w >> 7) & 1) << 6 | ((w >> 6) & 1) << 7 | ((w >> 3) & 7) << 1 | ((w >> 2) & 1) << 5
            return Op("jal", RA if f == 1 else 0, imm=_signed(d, 12))
        if q == 2 and f == 2 and rd:  # C.LWSP
            off = ((w >> 12) & 1) << 5 | ((w >> 4) & 7) << 2 | ((w >> 2) & 3) << 6
            return Op("lw", rd, SP, imm=off)
        if q == 2 and f == 6:  # C.SWSP
            off = ((w >> 9) & 15) << 2 | ((w >> 7) & 3) << 6
            return Op("sw", rs1=SP, rs2=rs2, imm=off)
        if q == 2 and f == 4 and rd:
            high = (w >> 12) & 1
            if not rs2:
                return Op("jalr", RA if high else 0, rd)
            return Op("add", rd, rd if high else 0, rs2)
    raise ContractError(f"unsupported proof instruction at 0x{i.pc:08x}")


def _direct(i, rd, target, label):
    _need(i.size == 4 and i.bits & 127 == 0x6F, f"{label}: expected 32-bit JAL")
    op = _decode(i)
    _need(op.rd == rd and (i.pc + op.imm) & MASK == target,
          f"{label}: wrong direct JAL target or link register at 0x{i.pc:08x}")
    return i.link if rd else None


@dataclass(frozen=True)
class Reg:
    reg: int
    off: int = 0


@dataclass(frozen=True)
class Load:
    kind: str
    address: Reg


def _plus(value, n):
    if isinstance(value, int):
        return (value + n) & MASK
    if isinstance(value, Reg):
        return Reg(value.reg, _signed((value.off + n) & MASK, 32))
    _need(n == 0, "non-affine arithmetic on payload")
    return value


class State:
    def __init__(self):
        self.gpr = [0] + [Reg(i) for i in range(1, 32)]
        self.spills = {}

    def write(self, rd, value):
        if rd == SP:
            _need(isinstance(value, Reg) and value.reg == SP and value.off <= 0 and value.off % 4 == 0,
                  "invalid private frame SP update")
            self.spills = {slot: v for slot, v in self.spills.items() if slot >= value.off}
        if rd:
            self.gpr[rd] = value

    def slot(self, op):
        a = _plus(self.gpr[op.rs1], op.imm)
        _need(isinstance(a, Reg) and a.reg == SP and a.off % 4 == 0
              and self.gpr[SP].off <= a.off <= -4, "access outside private route stack")
        return a.off

    def alu(self, i, op):
        x, y = self.gpr[op.rs1], self.gpr[op.rs2]
        if op.kind == "addi":
            v = _plus(x, op.imm)
        elif op.kind == "add" and (isinstance(x, int) or isinstance(y, int)):
            v = _plus(y, x) if isinstance(x, int) else _plus(x, y)
        elif op.kind in ("auipc", "lui"):
            v = ((i.pc if op.kind == "auipc" else 0) + op.imm) & MASK
        else:
            raise ContractError(f"unexpected route operation at 0x{i.pc:08x}")
        self.write(op.rd, v)

    def target(self, i, op):
        if op.kind == "jal":
            return (i.pc + op.imm) & MASK
        a = self.gpr[op.rs1]
        _need(isinstance(a, int), f"unresolved JALR at 0x{i.pc:08x}")
        return (a + op.imm) & (MASK - 1)


def _reader(raw, pc, kind):
    body = tuple(_parcels(raw, pc).values())
    _need(tuple(map(_decode, body)) == (Op(kind, A0, A0, imm=8), Op("jalr", rs1=RA)),
          f"{kind} reader must load offset 8 once, write only a0, and return via ra")
    return body


def _route(body, reader, state, native, load, exit_pc, name):
    reader_link = None
    for i in body:
        op = _decode(i)
        if op.kind in ("jal", "jalr"):
            dest = state.target(i, op)  # resolve rs1 before any write to the link register
            if op.rd == RA:
                _need(reader_link is None and i != body[-1] and dest == reader[0].pc,
                      f"{name}: expected a single call to the designated reader")
                _need(_plus(state.gpr[A0], 8) == load.address, f"{name}: wrong snapshot argument")
                reader_link = i.link
                state.write(RA, reader_link)
                state.write(A0, load)  # effect of the two already verified reader instructions
                _need(state.target(reader[-1], _decode(reader[-1])) == reader_link,
                      f"{name}: reader return does not reach the actual call link")
            else:
                _need(i == body[-1] and reader_link is not None and op.rd == 0 and dest == exit_pc,
                      f"{name}: wrong terminal no-link transfer")
                bad = [r for r in range(32) if state.gpr[r] != native.gpr[r]]
                _need(not bad, f"{name}: register mismatch at native rejoin: {bad}")
                return reader_link
        elif op.kind == "sw":
            state.spills[state.slot(op)] = state.gpr[op.rs2]
        elif op.kind == "lw":
            slot = state.slot(op)
            _need(slot in state.spills, f"{name}: restoring an uninitialized stack slot")
            state.write(op.rd, state.spills[slot])
        else:
            state.alu(i, op)
    raise ContractError(f"{name}: missing terminal native rejoin")


def _wrapper(w, parent, child, reader):
    old, new = _raw(parent, w.pc, w.size), _raw(child, w.pc, w.size)
    tx = w.name == "txcheck"
    first, stop = (TX_MOVE, w.call + 4) if tx else (w.pc, w.pc + 4)
    _same(old[:first - w.pc], new[:first - w.pc], w.pc, w.name + " native prefix")
    _same(old[stop - w.pc:], new[stop - w.pc:], stop, w.name + " native suffix")
    before, after = _parcels(old, w.pc), _parcels(new, w.pc)
    stock_link = _direct(_at(before, w.call), RA, w.impl, w.name + " donor call")
    _at(before, stock_link)
    _at(after, stock_link)
    _at(before, stop)
    _at(after, stop)
    state, native = State(), State()
    exit_pc = stop
    if tx:
        diag = _at(before, TX_DIAG)
        op = _decode(diag)
        _need(diag.size == 4 and op.kind in ("jal", "jalr") and op.rd == RA and diag.link == TX_MOVE,
              "TXcheck: wrong diagnostic call or link")
        was, now = _at(before, TX_MOVE), _at(after, TX_MOVE)
        _need(was.size == 2 and _decode(was) == Op("lw", A0, S0, imm=8),
              "TXcheck: wrong donor snapshot load")
        _need((now.size, now.bits) == (2, 0x8522) and now.link == w.call,
              "TXcheck: expected c.mv a0,s0 before the intact call parcel")
        dispatch_link = _direct(_at(after, w.call), RA, w.route, "TXcheck candidate route call")
        _need(stock_link == dispatch_link == TX_LINK, "TXcheck: wrong true native caller link")
        state.write(A0, state.gpr[S0])
        state.write(RA, dispatch_link)
        native.write(RA, stock_link)
        exit_pc = w.impl
    else:
        _direct(_at(after, w.pc), 0, w.route, w.name + " entry")
        _direct(_at(after, w.call), RA, w.impl, w.name + " retained call")

    displaced = tuple(i for i in before.values() if first <= i.pc < stop and i.pc < w.call)
    widths = (2,) if tx else (4,) if w.width == "byte" else (2, 2)
    _need(tuple(i.size for i in displaced) == widths, w.name + ": wrong displaced parcels")
    kind = "lw" if w.width == "word" else "lbu"
    load = None
    for i in displaced:
        op = _decode(i)
        if (op.kind, op.rd, op.imm) == (kind, A0, 8) and op.rs1:
            addr = _plus(native.gpr[op.rs1], 8)
            _need(load is None and isinstance(addr, Reg) and not (addr.reg == SP and addr.off < 0),
                  w.name + ": invalid displaced snapshot load")
            load = Load(kind, addr)
            native.write(A0, load)
        else:
            _need(not tx and w.width == "word" and op.kind == "addi"
                  and op.rd == op.rs1 == SP and op.imm < 0, w.name + ": wrong displaced stack operation")
            native.alu(i, op)
    _need(load is not None, w.name + ": missing displaced snapshot load")
    body = tuple(_parcels(_raw(child, w.route, w.route_size), w.route).values())
    reader_link = _route(body, reader, state, native, load, exit_pc, w.name)
    if tx:
        return {"diagnostic_link": diag.link, "donor_link": stock_link, "route": w.route,
                "dispatch_link": dispatch_link, "reader_link": reader_link,
                "native_entry": exit_pc, "native_ra": state.gpr[RA]}
    return None


def _read(env):
    return Path(os.environ[env]).read_bytes()


def _sha(data):
    return sha256(data).hexdigest()


def check():
    """Compare the mounted observations and CODE bytes, or raise on disagreement."""
    here = Path(os.environ["W29_HERE"])
    build = json.loads((here / "PAIR.json").read_bytes())["build"]
    linked = json.loads((here / "LINKED.json").read_bytes())
    parent, child = _read("W29_PARENT_CODE"), _read("W29_CHILD_CODE")
    elf, donor = _read("W29_ELF"), _read("W29_STOCK_ELF")
    parent_sha, child_sha, elf_sha = _sha(parent), _sha(child), _sha(elf)
    _need(parent_sha == build["parent_code"] == PARENT_PIN, "not the pinned direct W28 CODE")
    _need(child_sha == build["code"], "candidate CODE digest differs from PAIR.build")
    _need(elf_sha == build["elf"] == linked["elf"], "candidate ELF digest differs from reports")
    # The shipping input is only a separate comparator, never the donor.
    shipping = _read("W29_SHIPPING_CODE")
    _need(shipping and _sha(shipping) not in (parent_sha, child_sha), "shipping comparator is not distinct")
    _need(len(parent) == len(child) and ISLAND_END - BASE <= len(parent) <= MASK + 1 - BASE,
          "invalid flat CODE lengths")
    _need(not any(_raw(parent, ISLAND, ISLAND_END - ISLAND)), "direct W28 reservation is not all zero")

    sections = _sections(elf)
    candidate = _mapped(sections, CANDIDATE, len(child))
    stock = _mapped(_sections(donor), STOCK, len(parent))
    _need(sum(s.size for s in stock.values()) == 142, "wrong complete public footprint")
    original = {}
    for name, s in stock.items():
        raw = s.data(donor)
        _same(raw, _raw(parent, s.pc, s.size), s.pc, name + " donor ELF differs from direct W28 CODE")
        original[name] = _sha(raw)
    _need(original == build["original"], "donor section digests differ from PAIR.build")
    spans = {name: {"pc": s.pc, "bytes": s.size, "sha256": _sha(s.data(elf))}
             for name, s in candidate.items()}
    _need(spans == build["sections"], "candidate section spans or digests differ from PAIR.build")
    symbols = _functions(elf, sections, candidate)
    # analyzed_bytes in LINKED is not the size of a complete wrapper section.
    linked_spans = {name: {"pc": s["pc"], "bytes": s["elf_bytes"]}
                    for name, s in linked["symbols"].items()}
    _need(symbols == build["symbols"] == linked_spans, "ELF symbol spans differ from reports")
    delta = _overlay(parent, child, [(s.pc, s.data(elf)) for s in candidate.values()])
    _need(delta == build["different_code_bytes"] == 147, f"measured CODE delta is {delta}, expected 147")

    readers = {}
    for width, kind in (("word", "lw"), ("byte", "lbu")):
        _, pc, size = FUNCTIONS["w29_read_" + width]
        readers[width] = _reader(_raw(child, pc, size), pc, kind)
    links = {w.name: _wrapper(w, parent, child, readers[w.width]) for w in WRAPPERS}
    return {"wrappers": len(stock), "public_bytes": sum(s.size for s in stock.values()),
            "changed_code_bytes": delta, "txcheck": links["txcheck"]}


if __name__ == "__main__":
    print(json.dumps(check(), separators=(",", ":"), sort_keys=True))
