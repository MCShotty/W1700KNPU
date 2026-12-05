"""Read-only W29 RV32 ELF / raw CODE contract (s1; direct-parent digest in s1/s2).

The ELF is a section overlay, not a program to load. The small RV32I/C proof
below only interprets symbolic register values in the named, straight-line
islands; it never executes or redirects a native instruction.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import struct


CODE_BASE = 0x84000000
ISLAND_START, ISLAND_END = 0x8405C000, 0x8405C800
_PARENT_SHA256 = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
_TX_MOVE, _TX_DIAG = 0x8400FBA4, 0x8400FBA0
_RA, _SP, _A0, _S0 = 1, 2, 10, 8
_MASK = (1 << 32) - 1


class ContractError(ValueError):
    """The supplied bytes do not establish the fixed W29 contract."""


@dataclass(frozen=True)
class Span:
    name: str
    pc: int
    size: int


@dataclass(frozen=True)
class WrapperResult:
    request: int
    name: str
    public: Span
    dispatch_pc: int
    route_pc: int
    reader_pc: int
    island_exit_pc: int
    native_call_pc: int
    native_impl_pc: int
    native_return_pc: int
    diagnostic_return_pc: int | None
    stack_delta: int  # at island exit, relative to island entry


@dataclass(frozen=True)
class ValidationResult:
    wrappers: tuple[WrapperResult, ...]
    island_sections: tuple[Span, ...]
    public_bytes: int
    code_size: int
    changed_code_bytes: int
    public_changed_bytes: int
    island_changed_bytes: int
    parent_sha256: str
    child_sha256: str


@dataclass(frozen=True)
class _Wrapper:
    request: int
    name: str
    entry: int
    size: int
    call: int
    impl: int
    reader: str


# Nominal request order, not address order. Call PCs are instruction starts.
_WRAPPERS = (
    _Wrapper(18, "band0",   0x8400FF88, 20, 0x8400FF90, 0x8400DCC0, "byte"),
    _Wrapper(32, "txcheck", 0x8400FB84, 48, 0x8400FBA6, 0x8400E30E, "word"),
    _Wrapper(8,  "pkt",     0x8400FEBE, 18, 0x8400FEC4, 0x8400DBBE, "word"),
    _Wrapper(23, "txpkt",   0x8400FB2E, 18, 0x8400FB34, 0x8400E2BC, "word"),
    _Wrapper(7,  "ba",      0x8400FEAC, 18, 0x8400FEB2, 0x8400DC0E, "word"),
    _Wrapper(12, "force",   0x8400FF0C, 20, 0x8400FF14, 0x8400DACE, "byte"),
)


def _need(ok, why):
    if not ok:
        raise ContractError(why)


def _extent(total, off, size, label):
    _need(0 <= off <= total and 0 <= size <= total - off,
          f"{label}: out of bounds")


def _same(expected, actual, pc, label):
    if expected != actual:
        i = next((i for i, (a, b) in enumerate(zip(expected, actual)) if a != b),
                 min(len(expected), len(actual)))
        raise ContractError(f"{label} at 0x{pc + i:08x}")


def _disjoint(spans, label):
    prev_end = 0
    for start, end in sorted(spans):
        _need(start >= prev_end, f"{label}: overlap at 0x{start:08x}")
        prev_end = end


_EHDR = struct.Struct("<16sHHIIIIIHHHHHH")
_SHDR = struct.Struct("<10I")
_SYM = struct.Struct("<IIIBBH")


@dataclass(frozen=True)
class _Section:
    index: int
    name: str
    kind: int
    flags: int
    pc: int
    offset: int
    size: int
    link: int
    align: int
    entsize: int

    @property
    def end(self):
        return self.pc + self.size

    @property
    def span(self):
        return Span(self.name, self.pc, self.size)

    def data(self, elf):
        return elf[self.offset:self.offset + self.size]


def _string(table, offset, label):
    _extent(len(table), offset, 1, label)
    end = table.find(b"\0", offset)
    _need(end >= 0, f"{label}: missing terminator")
    return table[offset:end]


def _strtab(elf, raw_shdr):
    _, kind, flags, _, off, size, *_ = raw_shdr
    _need(kind == 3 and not flags & 0x800, "expected an uncompressed ELF string table")
    table = elf[off:off + size]  # file-backed section extents already verified
    _need(table[:1] == table[-1:] == b"\0", "malformed ELF string table")
    return table


def _sections(elf):
    _extent(len(elf), 0, _EHDR.size, "ELF header")
    (ident, kind, machine, version, _, phoff, shoff, _, ehsize,
     phentsize, phnum, shentsize, shnum, shstr) = _EHDR.unpack_from(elf)
    _need(ident[:7] == b"\x7fELF\x01\x01\x01" and (kind, machine, version) == (2, 243, 1),
          "expected a linked little-endian RV32 ELF (ET_EXEC)")
    _need(ehsize == _EHDR.size and shentsize == _SHDR.size and shoff % 4 == 0,
          "invalid ELF header sizes/alignment")
    _need(0 < shstr < shnum < 0xFF00 and phnum != 0xFFFF,
          "missing or unsupported extended ELF section numbering")
    _extent(len(elf), shoff, shnum * shentsize, "section header table")
    spans = [(0, ehsize), (shoff, shoff + shnum * shentsize)]
    if phnum:
        _need(phentsize == 32, "invalid ELF program header size")
        _extent(len(elf), phoff, phnum * phentsize, "program header table")
        spans.append((phoff, phoff + phnum * phentsize))
    rows = list(_SHDR.iter_unpack(elf[shoff:shoff + shnum * shentsize]))
    _need(not any(rows[0]), "invalid null ELF section")
    for _, typ, _, _, off, size, *_ in rows[1:]:
        if size and typ != 8:  # SHT_NOBITS has no file extent
            _extent(len(elf), off, size, "ELF section data")
            spans.append((off, off + size))
    _disjoint(spans, "ELF file spans")
    names = _strtab(elf, rows[shstr])
    sections = {}
    for i, (no, typ, flags, pc, off, size, link, _, align, entsize) in enumerate(rows[1:], 1):
        name = _string(names, no, "section name").decode("ascii", errors="backslashreplace")
        sections[i] = _Section(i, name, typ, flags, pc, off, size, link, align, entsize)
    return sections, rows


def _layout(sections, code_size):
    expected = {w.entry: w for w in _WRAPPERS}
    mapped = sorted((s for s in sections.values() if s.size and s.flags & 2),
                    key=lambda s: s.pc)
    _disjoint(((s.pc, s.end) for s in mapped), "allocated sections")
    public, islands = {}, []
    for s in mapped:
        # PROGBITS + ALLOC + EXEC, not WRITE, TLS or ELF-compressed data.
        _need(s.kind == 1 and s.flags & 0xC07 == 6,
              f"{s.name}: not a file-backed executable CODE section")
        _need((s.pc | s.size) & 1 == 0 and
              (s.align <= 1 or (s.align & (s.align - 1) == 0 and s.pc % s.align == 0)),
              f"{s.name}: CODE section alignment")
        _extent(code_size, s.pc - CODE_BASE, s.size, f"{s.name} raw CODE span")
        if s.pc in expected:
            w = expected[s.pc]
            _need(s.size == w.size, f"{w.name}: incomplete or oversized public section")
            public[s.pc] = s
        else:
            _need(ISLAND_START <= s.pc < s.end <= ISLAND_END,
                  f"{s.name}: allocation outside public sections and island reservation")
            islands.append(s)
    _need(public.keys() == expected.keys(), "missing complete public section")
    _need(bool(islands), "missing island sections")
    return mapped, public, islands


def _delta(elf, parent, child, mapped, public):
    cursor = pub_changed = island_changed = 0
    for s in mapped:
        start, end = s.pc - CODE_BASE, s.end - CODE_BASE
        _same(parent[cursor:start], child[cursor:start], CODE_BASE + cursor, "changed CODE gap")
        raw = child[start:end]
        _same(s.data(elf), raw, s.pc, f"{s.name}: ELF/raw mismatch")
        changed = sum(a != b for a, b in zip(parent[start:end], raw))
        if s.pc in public:
            pub_changed += changed
        else:
            island_changed += changed
        cursor = end
    _same(parent[cursor:], child[cursor:], CODE_BASE + cursor, "changed CODE gap")
    return pub_changed, island_changed


@dataclass(frozen=True)
class _Insn:
    pc: int
    size: int
    bits: int


def _parcels(body, pc):
    """16/32-bit instruction boundaries, even at PCs that are 2 mod 4."""
    out = {}
    off = 0
    while off < len(body):
        _extent(len(body), off, 2, f"instruction parcel at 0x{pc + off:08x}")
        half = int.from_bytes(body[off:off + 2], "little")
        _need(half & 31 != 31, f"unsupported instruction width at 0x{pc + off:08x}")
        n = 2 if half & 3 != 3 else 4
        _extent(len(body), off, n, f"instruction at 0x{pc + off:08x}")
        out[pc + off] = _Insn(pc + off, n, int.from_bytes(body[off:off + n], "little"))
        off += n
    return out


def _at(code, pc, label):
    _need(pc in code, f"{label}: not an instruction boundary at 0x{pc:08x}")
    return code[pc]


def _functions(elf, sections, rows, islands):
    wanted = {f"w29_{w.name}_route".encode() for w in _WRAPPERS}
    wanted.update((b"w29_read_byte", b"w29_read_word"))
    syms = [s for s in sections.values() if s.kind == 2]  # SHT_SYMTAB
    _need(len(syms) == 1, "expected exactly one static ELF symbol table")
    tab = syms[0]
    _need(tab.entsize == _SYM.size and tab.size >= _SYM.size and tab.size % _SYM.size == 0
          and not tab.flags & 0x800 and tab.link in sections, "malformed ELF symbol table")
    names = _strtab(elf, rows[tab.link])
    raw = tab.data(elf)
    _need(not any(raw[:_SYM.size]), "invalid null ELF symbol")
    by_index = {s.index: s for s in islands}
    code = {s.index: _parcels(s.data(elf), s.pc) for s in islands}
    bodies, spans, covered = {}, [], set()
    for no, pc, size, info, _, index in _SYM.iter_unpack(raw):
        name = _string(names, no, "symbol name")
        if name not in wanted:
            continue
        label = name.decode("ascii")
        _need(label not in bodies, f"duplicate island symbol {label}")
        _need(index in by_index and size > 0 and info & 15 in (0, 2),
              f"{label}: need a sized, defined island function")
        s, insns = by_index[index], code[index]
        end = pc + size
        _need(s.pc <= pc < end <= s.end, f"{label}: function outside its island section")
        _at(insns, pc, label)
        _need(end == s.end or end in insns, f"{label}: end is not an instruction boundary")
        bodies[label] = tuple(i for at, i in insns.items() if pc <= at < end)
        covered.update(i.pc for i in bodies[label])
        spans.append((pc, end))
    _need(len(bodies) == len(wanted), "missing named island route or reader")
    _disjoint(spans, "island functions")
    for insns in code.values():
        for i in insns.values():
            # Bytes outside these functions inside a mapped section are alignment only.
            _need(i.pc in covered or (i.size, i.bits) in ((2, 0), (2, 1), (4, 0x13)),
                  f"non-padding bytes outside island functions at 0x{i.pc:08x}")
    return bodies


def _sign(n, bits):
    top = 1 << (bits - 1)
    return (n ^ top) - top


@dataclass(frozen=True)
class _Op:
    name: str
    rd: int = 0
    rs1: int = 0
    rs2: int = 0
    imm: int = 0


def _decode(i):
    w = i.bits
    if i.size == 4:
        opcode, rd, f, rs1, rs2 = w & 127, (w >> 7) & 31, (w >> 12) & 7, (w >> 15) & 31, (w >> 20) & 31
        si = _sign(w >> 20, 12)
        if opcode == 0x6F:  # JAL immediate: imm[20|10:1|11|19:12]
            d = (w >> 31) << 20 | ((w >> 21) & 1023) << 1 | ((w >> 20) & 1) << 11 | (w & 0xFF000)
            return _Op("jal", rd, imm=_sign(d, 21))
        if opcode == 0x67 and f == 0:
            return _Op("jalr", rd, rs1, imm=si)
        if opcode in (0x17, 0x37):
            return _Op("auipc" if opcode == 0x17 else "lui", rd, imm=w & 0xFFFFF000)
        if opcode == 0x13 and f == 0:
            return _Op("addi", rd, rs1, imm=si)
        if opcode == 0x33 and f == 0 and w >> 25 == 0:
            return _Op("add", rd, rs1, rs2)
        if opcode == 0x03 and f in (2, 4):
            return _Op("lw" if f == 2 else "lbu", rd, rs1, imm=si)
        if opcode == 0x23 and f == 2:
            return _Op("sw", rs1=rs1, rs2=rs2, imm=_sign((w >> 25) << 5 | rd, 12))
    else:
        q, f, rd, rs2 = w & 3, w >> 13, (w >> 7) & 31, (w >> 2) & 31
        ci = _sign(((w >> 12) & 1) << 5 | rs2, 6)
        if q == 0 and f in (2, 6):  # C.LW / C.SW
            base, reg = 8 + (rd & 7), 8 + (rs2 & 7)
            off = ((w >> 10) & 7) << 3 | ((w >> 6) & 1) << 2 | ((w >> 5) & 1) << 6
            return (_Op("lw", reg, base, imm=off) if f == 2 else
                    _Op("sw", rs1=base, rs2=reg, imm=off))
        if q == 0 and f == 0 and w:  # C.ADDI4SPN, no zero immediate
            off = ((w >> 7) & 15) << 6 | ((w >> 11) & 3) << 4 | ((w >> 5) & 1) << 3 | ((w >> 6) & 1) << 2
            if off:
                return _Op("addi", 8 + (rs2 & 7), _SP, imm=off)
        if q == 1 and f == 0:  # C.ADDI / C.NOP
            return _Op("addi", rd, rd, imm=ci)
        if q == 1 and f == 2 and rd:  # C.LI
            return _Op("addi", rd, imm=ci)
        if q == 1 and f == 3 and rd:
            if rd == _SP:
                off = ((w >> 12) & 1) << 9 | ((w >> 6) & 1) << 4 | ((w >> 5) & 1) << 6 | ((w >> 3) & 3) << 7 | ((w >> 2) & 1) << 5
                if off:
                    return _Op("addi", _SP, _SP, imm=_sign(off, 10))
            elif ci:
                return _Op("lui", rd, imm=ci << 12)
        if q == 1 and f in (1, 5):  # RV32 C.JAL / C.J
            d = ((w >> 12) & 1) << 11 | ((w >> 11) & 1) << 4 | ((w >> 9) & 3) << 8 | ((w >> 8) & 1) << 10 | ((w >> 7) & 1) << 6 | ((w >> 6) & 1) << 7 | ((w >> 3) & 7) << 1 | ((w >> 2) & 1) << 5
            return _Op("jal", _RA if f == 1 else 0, imm=_sign(d, 12))
        if q == 2 and f == 2 and rd:  # C.LWSP
            off = ((w >> 12) & 1) << 5 | ((w >> 4) & 7) << 2 | ((w >> 2) & 3) << 6
            return _Op("lw", rd, _SP, imm=off)
        if q == 2 and f == 6:  # C.SWSP
            off = ((w >> 9) & 15) << 2 | ((w >> 7) & 3) << 6
            return _Op("sw", rs1=_SP, rs2=rs2, imm=off)
        if q == 2 and f == 4 and rd:
            high = (w >> 12) & 1
            if not rs2:  # C.JR / C.JALR
                return _Op("jalr", _RA if high else 0, rd)
            return _Op("add", rd, rd if high else 0, rs2)  # C.ADD / C.MV
    raise ContractError(f"unsupported proof instruction at 0x{i.pc:08x}")


def _exact_jal(insn, rd, target, label):
    _need(insn.size == 4 and insn.bits & 127 == 0x6F, f"{label}: expected 32-bit JAL")
    op = _decode(insn)
    _need(op.rd == rd and (insn.pc + op.imm) & _MASK == target,
          f"{label}: wrong JAL target or link register at 0x{insn.pc:08x}")


@dataclass(frozen=True)
class _Reg:
    reg: int
    offset: int = 0


@dataclass(frozen=True)
class _Load:
    kind: str
    address: int | _Reg  # effective address of the original nominal payload load


_Value = int | _Reg | _Load


def _add(value: _Value, delta: int) -> _Value:
    if isinstance(value, int):
        return (value + delta) & _MASK
    if isinstance(value, _Reg):
        return _Reg(value.reg, _sign((value.offset + delta) & _MASK, 32))
    _need(delta == 0, "unsupported arithmetic on a symbolic payload value")
    return value


class _State:
    def __init__(self):
        self.gpr: list[_Value] = [0] + [_Reg(r) for r in range(1, 32)]
        self.spills: dict[int, _Value] = {}

    @property
    def sp(self):
        return self.gpr[_SP].offset  # write() maintains the SP invariant

    def write(self, rd, value):
        if rd == _SP:
            _need(isinstance(value, _Reg) and value.reg == _SP and
                  value.offset <= 0 and value.offset % 4 == 0, "invalid symbolic SP update")
            for slot in tuple(self.spills):
                if slot < value.offset:
                    del self.spills[slot]
        if rd:
            self.gpr[rd] = value

    def slot(self, op, pc):
        a = _add(self.gpr[op.rs1], op.imm)
        _need(isinstance(a, _Reg) and a.reg == _SP and a.offset % 4 == 0 and
              self.sp <= a.offset <= -4, f"not an active private stack slot at 0x{pc:08x}")
        return a.offset


def _alu(state, op, insn):
    a, b = state.gpr[op.rs1], state.gpr[op.rs2]
    if op.name == "addi":
        v = _add(a, op.imm)
    elif op.name == "add":
        _need(isinstance(a, int) or isinstance(b, int), "unsupported non-affine register addition")
        v = _add(b, a) if isinstance(a, int) else _add(a, b)
    elif op.name in ("auipc", "lui"):
        v = ((insn.pc if op.name == "auipc" else 0) + op.imm) & _MASK
    else:
        raise ContractError(f"unexpected {op.name} at 0x{insn.pc:08x}")
    state.write(op.rd, v)


def _target(state, op, insn):
    if op.name == "jal":
        return (insn.pc + op.imm) & _MASK
    base = state.gpr[op.rs1]
    _need(isinstance(base, int), f"unresolved island transfer at 0x{insn.pc:08x}")
    return (base + op.imm) & (_MASK - 1)  # architectural JALR clears bit 0


def _prove_reader(state, body, load, link):
    _need(_add(state.gpr[_A0], 8) == load.address, "wrong reader snapshot argument")
    count, sp = 0, state.sp
    for i in body:
        op = _decode(i)
        if op.name in ("lw", "lbu"):
            _need(count == 0 and op.name == load.kind and
                  _add(state.gpr[op.rs1], op.imm) == load.address, "wrong reader load")
            count += 1
            state.write(op.rd, load)
        elif op.name in ("jal", "jalr"):
            _need(i == body[-1] and op == _Op("jalr", rs1=_RA) and state.gpr[_RA] == link,
                  "reader must return to its actual call link without another transfer")
            _need(count == 1 and state.gpr[_A0] == load and state.sp == sp,
                  "reader must return one payload value and preserve SP")
            return
        else:
            _alu(state, op, i)  # excludes stores (including stores to the route frame)
    raise ContractError("reader has no return")


def _prove_route(state, expected, route, reader, load, exit_pc, label):
    called = False
    for i in route:
        op = _decode(i)
        if op.name in ("jal", "jalr"):
            dest = _target(state, op, i)  # capture rs1 before any link write
            if op.rd == _RA:
                _need(not called and i != route[-1] and dest == reader[0].pc,
                      f"{label}: expected exactly one call to the designated reader")
                link = i.pc + i.size
                state.write(_RA, link)
                _prove_reader(state, reader, load, link)
                called = True
            else:
                _need(op.rd == 0 and called and dest == exit_pc and i == route[-1],
                      f"{label}: expected a terminal no-link transfer to 0x{exit_pc:08x}")
                changed = [f"x{r}" for r in range(32) if state.gpr[r] != expected.gpr[r]]
                _need(not changed, f"{label}: native rejoin register mismatch: {', '.join(changed)}")
                return
        elif op.name == "sw":
            state.spills[state.slot(op, i.pc)] = state.gpr[op.rs2]
        elif op.name == "lw":
            slot = state.slot(op, i.pc)
            _need(slot in state.spills, f"{label}: restore from an uninitialized spill slot")
            state.write(op.rd, state.spills[slot])
        else:
            _alu(state, op, i)
    raise ContractError(f"{label}: no terminal native rejoin")


def _verify_wrapper(w, section, parent, child, bodies):
    off = w.entry - CODE_BASE
    old, new = parent[off:off + w.size], child[off:off + w.size]
    tx = w.name == "txcheck"
    first, stop = (_TX_MOVE, w.call + 4) if tx else (w.entry, w.entry + 4)
    lo, hi = first - w.entry, stop - w.entry
    _same(old[:lo], new[:lo], w.entry, f"{w.name}: changed native bytes")
    _same(old[hi:], new[hi:], stop, f"{w.name}: changed native bytes")
    before, after = _parcels(old, w.entry), _parcels(new, w.entry)
    native_call = _at(before, w.call, w.name)
    _exact_jal(native_call, _RA, w.impl, f"{w.name}: original native call")
    link = native_call.pc + native_call.size
    _at(before, link, w.name)
    _at(after, link, w.name)
    route, reader = bodies[f"w29_{w.name}_route"], bodies[f"w29_read_{w.reader}"]
    state, expected = _State(), _State()
    dispatch, exit_pc, diag_link = w.entry, stop, None
    if tx:
        diag = _at(before, _TX_DIAG, w.name)
        diag_op = _decode(diag)
        _need(diag.size == 4 and diag_op.name in ("jal", "jalr") and diag_op.rd == _RA,
              "TXcheck: expected the original 32-bit diagnostic call")
        diag_link = diag.pc + diag.size
        _need(diag_link == first, "TXcheck: wrong diagnostic return PC")
        was, now = _at(before, first, w.name), _at(after, first, w.name)
        _need(was.size == 2 and _decode(was) == _Op("lw", _A0, _S0, imm=8),
              "TXcheck: expected original compressed snapshot load")
        _need(now.size == 2 and now.bits == 0x8522, "TXcheck: expected c.mv a0,s0")
        dispatch, exit_pc = w.call, w.impl
        transport = _at(after, dispatch, w.name)
        _exact_jal(transport, _RA, route[0].pc, "TXcheck dispatch")
        state.write(_A0, state.gpr[_S0])
        state.write(_RA, transport.pc + transport.size)
        expected.write(_RA, link)
        displaced = (was,)
    else:
        _at(before, stop, w.name)
        _at(after, stop, w.name)
        _exact_jal(_at(after, dispatch, w.name), 0, route[0].pc, f"{w.name} dispatch")
        _exact_jal(_at(after, w.call, w.name), _RA, w.impl, f"{w.name}: retained native call")
        displaced = tuple(i for pc, i in before.items() if first <= pc < stop)
        widths = tuple(i.size for i in displaced)
        _need(widths == ((4,) if w.reader == "byte" else (2, 2)),
              f"{w.name}: wrong displaced instruction widths")

    load = None
    kind = "lw" if w.reader == "word" else "lbu"
    for i in displaced:
        op = _decode(i)
        if (op.name, op.rd, op.imm) == (kind, _A0, 8) and op.rs1 != 0:
            _need(load is None, f"{w.name}: duplicate original payload read")
            address = _add(expected.gpr[op.rs1], op.imm)
            _need(isinstance(address, _Reg) and not (address.reg == _SP and address.offset < 0),
                  f"{w.name}: snapshot not in live caller storage")
            load = _Load(kind, address)
            expected.write(_A0, load)
        else:
            _need(not tx and w.reader == "word" and op.name == "addi" and
                  op.rd == op.rs1 == _SP and op.imm < 0, f"{w.name}: unexpected displaced operation")
            _alu(expected, op, i)
    _need(load is not None, f"{w.name}: missing original payload load")
    _prove_route(state, expected, route, reader, load, exit_pc, w.name)
    return WrapperResult(w.request, w.name, section.span, dispatch, route[0].pc, reader[0].pc,
                         exit_pc, w.call, w.impl, link, diag_link, expected.sp)


def validate(elf, parent, child) -> ValidationResult:
    """Validate linked ELF and direct-parent/candidate raw CODE bytes.

    Accepts bytes, bytearray or memoryview; no file or device I/O. Returns an
    immutable report on success, raises ContractError on refusal.
    """
    _need(all(isinstance(b, (bytes, bytearray, memoryview)) for b in (elf, parent, child)),
          "expected bytes-like ELF, parent and child inputs")
    elf, parent, child = bytes(elf), bytes(parent), bytes(child)
    _need(len(parent) == len(child), "parent/child CODE size mismatch")
    _need(ISLAND_END - CODE_BASE <= len(parent) <= (1 << 32) - CODE_BASE,
          "CODE size does not cover the reservation or exceeds RV32 address space")
    digest = sha256(parent).hexdigest()
    _need(digest == _PARENT_SHA256, "not the pinned direct W28 parent CODE")
    _need(not any(parent[ISLAND_START - CODE_BASE:ISLAND_END - CODE_BASE]),
          "parent island reservation is not zero")
    sections, rows = _sections(elf)
    mapped, public, islands = _layout(sections, len(parent))
    pub_delta, island_delta = _delta(elf, parent, child, mapped, public)
    bodies = _functions(elf, sections, rows, islands)
    wrappers = tuple(_verify_wrapper(w, public[w.entry], parent, child, bodies) for w in _WRAPPERS)
    return ValidationResult(wrappers, tuple(s.span for s in islands), sum(s.size for s in public.values()),
                            len(child), pub_delta + island_delta, pub_delta, island_delta,
                            digest, sha256(child).hexdigest())
