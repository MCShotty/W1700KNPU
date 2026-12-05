"""Static W25 overlay attestation. No file I/O, loader, or guest execution."""

from dataclasses import dataclass
from hashlib import sha256
from struct import Struct, pack

PUBLIC, ACQUIRE_PC, PATCH, REJOIN = 0x84004B96, 0x84004BA6, 0x84004BAA, 0x84004BAE
EPILOGUE, RELEASE_PC = 0x84004C04, 0x84004C12
ACQUIRE, RELEASE = 0x840064B4, 0x8400651C
WINDOW, WINDOW_END = 0x84058C00, 0x84059000
ORIGINAL_WORD = 0x7EC1D683  # lhu a3,0x7ec(gp), derived from s2

# Exact compressed/base encodings of the frame and semaphore-argument setup in s2.
_PROLOGUE = pack("<3H2IH", 0x1141, 0xC422, 0x842A, 0xBA8FD517, 0x02850513, 0xC606)
_EPILOGUE = pack("<2H2IH", 0x4422, 0x40B2, 0xBA8FD517, 0xFBC50513, 0x0141)
_U32 = 1 << 32
_EHDR = Struct("<16sHHIIIIIHHHHHH")
_PHDR = Struct("<8I")
_SHDR = Struct("<10I")
_SYM = Struct("<IIIBBH")


class ContractError(ValueError):
    """The input does not satisfy the supported static contract."""


@dataclass(frozen=True)
class Pin:
    size: int
    sha256: str  # 64 lowercase hex digits, from trusted offline metadata


@dataclass(frozen=True)
class Extent:
    pc: int
    size: int  # bytes, not instructions

    @property
    def end(self):
        return self.pc + self.size


@dataclass(frozen=True)
class Spec:
    code_base: int
    parent_pin: Pin
    child_pin: Pin
    elf_pin: Pin
    elf_entry: int  # metadata check only; not the public invocation or a boot PC
    dispatch: Extent
    body: Extent
    body_symbol: str


def _need(ok, message):
    if not ok:
        raise ContractError(message)


def _pin(blob, pin, label):
    _need(type(blob) is bytes, f"{label}: expected immutable bytes")
    _need(isinstance(pin, Pin) and type(pin.size) is int and 0 < pin.size <= _U32
          and type(pin.sha256) is str and len(pin.sha256) == 64
          and all(c in "0123456789abcdef" for c in pin.sha256), f"{label}: invalid pin")
    _need(len(blob) == pin.size, f"{label}: size pin mismatch")
    _need(sha256(blob).hexdigest() == pin.sha256, f"{label}: SHA-256 pin mismatch")


def _extent(s, label):
    _need(isinstance(s, Extent) and type(s.pc) is int and type(s.size) is int
          and 0 <= s.pc < _U32 and s.size > 0 and s.end <= _U32
          and not (s.pc & 1 or s.size & 1), f"{label}: invalid halfword extent")


def _bounds(blob, offset, size, label):
    _need(0 <= offset <= len(blob) and 0 <= size <= len(blob) - offset,
          f"{label}: out of file bounds")


def _disjoint(ranges, label):
    end = 0
    for start, stop in sorted(ranges):
        _need(start >= end, f"{label}: overlapping ranges")
        end = stop


def _alignment(n):
    return not (n & (n - 1))  # ELF permits 0 and 1 for no alignment constraint


@dataclass(frozen=True)
class _Section:
    name: int
    kind: int
    flags: int
    pc: int
    off: int
    size: int
    link: int
    info: int
    align: int
    entsize: int


def _elf_overlay(blob, spec):
    """Return only section-backed overlay bytes, not a PT_LOAD copying plan."""
    _bounds(blob, 0, _EHDR.size, "ELF header")
    (ident, kind, machine, version, entry, phoff, shoff, flags,
     ehsize, phentsize, phnum, shentsize, shnum, shstrndx) = _EHDR.unpack_from(blob)
    _need(ident[:7] == b"\x7fELF\x01\x01\x01" and (kind, machine, version) == (2, 243, 1),
          "expected little-endian RV32 ET_EXEC ELF")
    _need(flags in (0, 1) and entry == spec.elf_entry, "unexpected ELF flags or entry metadata")
    _need((ehsize, phentsize, shentsize) == (_EHDR.size, _PHDR.size, _SHDR.size)
          and 0 < phnum < 0xFFFF and 0 < shnum < 0xFF00 and 0 < shstrndx < shnum
          and phoff % 4 == shoff % 4 == 0, "unsupported ELF table geometry")
    _bounds(blob, phoff, phnum * phentsize, "program header table")
    _bounds(blob, shoff, shnum * shentsize, "section header table")
    ranges = [(0, ehsize), (phoff, phoff + phnum * phentsize), (shoff, shoff + shnum * shentsize)]
    _need(blob[shoff:shoff + shentsize] == bytes(shentsize), "invalid null ELF section")
    sections = [_Section(*_SHDR.unpack_from(blob, shoff + i * shentsize)) for i in range(shnum)]
    for s in sections[1:]:
        _need(s.kind not in (0, 4, 6, 9, 11, 18, 19),
              "unsupported null, relocation, dynamic, or extended-index section")
        _need(_alignment(s.align) and s.pc % max(1, s.align) == 0, "bad ELF section alignment")
        if s.kind != 8:  # SHT_NOBITS has no file bytes
            _bounds(blob, s.off, s.size, "ELF section")
            if s.size:
                ranges.append((s.off, s.off + s.size))
    _disjoint(ranges, "ELF file")

    def strings(index):
        _need(0 < index < shnum, "invalid string table index")
        s = sections[index]
        _need(s.kind == 3 and s.flags == 0 and s.size > 0, "invalid ELF string table")
        data = blob[s.off:s.off + s.size]
        _need(data[0] == data[-1] == 0, "invalid ELF string table terminators")
        return data

    def name(table, offset):
        _need(0 <= offset < len(table), "ELF string offset outside table")
        return table[offset:table.index(b"\0", offset)]

    shstrings = strings(shstrndx)
    names = [name(shstrings, s.name) for s in sections]

    # A static overlay is section-addressed, but each claimed section must also
    # be file-backed at the same address by an unambiguous executable LOAD.
    loads = []
    for i in range(phnum):
        p_kind, off, pc, phys, filesz, memsz, perms, align = _PHDR.unpack_from(blob, phoff + i * phentsize)
        if p_kind == 0:
            continue
        _need(p_kind not in (2, 3, 5, 7), "dynamic, interpreter, shared-lib or TLS program header")
        _bounds(blob, off, filesz, "ELF segment")
        if p_kind == 1:
            _need(pc == phys and filesz <= memsz and pc + memsz <= _U32
                  and perms & ~7 == 0 and _alignment(align) and (pc - off) % max(1, align) == 0,
                  "invalid ELF LOAD mapping")
            if memsz:
                loads.append((pc, pc + memsz, pc + filesz, off, perms))
    _disjoint(((pc, memend) for pc, memend, _, _, _ in loads), "ELF LOAD")

    allocated = sorted((s.pc, i) for i, s in enumerate(sections) if s.flags & 2 and s.size)
    actual = [(pc, sections[i].size) for pc, i in allocated]
    gate, body = spec.dispatch, spec.body
    split = [(PATCH, 4), (gate.pc, gate.size), (body.pc, body.size)]
    joined = [(PATCH, 4), (gate.pc, gate.size + body.size)]
    _need(actual == split or (body.pc == gate.end and actual == joined),
          "ELF allocated extents do not match the declared overlay")
    overlay = []
    body_index = None
    for pc, i in allocated:
        s = sections[i]
        end = pc + s.size
        _need(s.kind == 1 and s.flags == 6 and names[i], "overlay section is not named AX PROGBITS")
        _need(any(perms == 5 and low <= pc and end <= fileend and s.off == off + pc - low
                  for low, _, fileend, off, perms in loads), "overlay is not backed by a matching RX LOAD")
        overlay.append((pc, blob[s.off:s.off + s.size], names[i].decode("ascii", "backslashreplace")))
        if pc <= body.pc and body.end <= end:
            body_index = i
    _need(body_index is not None, "missing file-backed function extent")

    tables = [s for s in sections if s.kind == 2]  # SHT_SYMTAB, not a dynamic symbol table
    _need(len(tables) == 1, "expected one static ELF symbol table")
    sym = tables[0]
    _need(sym.flags == 0 and sym.entsize == _SYM.size and sym.size % _SYM.size == 0
          and 1 <= sym.info <= sym.size // _SYM.size, "invalid ELF symbol table geometry")
    strtab = strings(sym.link)
    wanted = spec.body_symbol.encode("ascii")
    matches = []
    for i, record in enumerate(_SYM.iter_unpack(blob[sym.off:sym.off + sym.size])):
        if i == 0:
            _need(not any(record), "invalid null ELF symbol")
            continue
        nam, pc, size, info, other, ndx = record
        _need((info >> 4 == 0) == (i < sym.info), "misordered ELF symbol bindings")
        _need(0 < ndx < shnum or ndx == 0xFFF1, "undefined or unsupported ELF symbol index")
        if name(strtab, nam) == wanted:
            matches.append((pc, size, info, other, ndx))
    _need(len(matches) == 1, "C function symbol is absent or ambiguous")
    pc, size, info, other, ndx = matches[0]
    _need((pc, size, ndx) == (body.pc, body.size, body_index)
          and (info & 15) == 2 and info >> 4 in (0, 1) and other <= 3,
          "C symbol is not the declared defined STT_FUNC extent")
    return overlay, bool(flags & 1)


@dataclass(frozen=True)
class _Insn:
    pc: int
    size: int
    word: int

    @property
    def end(self):
        return self.pc + self.size


def _widths(blob, start, label):
    """Walk 16/32-bit parcels from the declared start; don't decode C semantics."""
    by_pc = {}
    off = 0
    while off < len(blob):
        half = int.from_bytes(blob[off:off + 2], "little")
        size = 4 if half & 3 == 3 else 2
        _need(half != 0 and half & 31 != 31 and off + size <= len(blob),
              f"{label}: zero, long or truncated instruction at {start + off:#x}")
        by_pc[start + off] = _Insn(start + off, size, int.from_bytes(blob[off:off + size], "little"))
        off += size
    return by_pc


def _signed(num, bits):
    sign = 1 << (bits - 1)
    return (num ^ sign) - sign


def _target(pc, delta, label):
    dest = pc + delta
    _need(0 <= dest < _U32 and dest % 2 == 0, f"{label}: odd or wrapping target")
    return dest


def _jump(ins, rd, label, compressed=False):
    w = ins.word
    if compressed and ins.size == 2:
        # C.JAL is RV32-only; its link is x1 and is PC+2. C.J has no link.
        _need(w & 0xE003 == (0x2001 if rd == 1 else 0xA001), f"{label}: wrong compressed jump/link")
        imm = ((w >> 12 & 1) << 11 | (w >> 11 & 1) << 4 | (w >> 9 & 3) << 8
               | (w >> 8 & 1) << 10 | (w >> 7 & 1) << 6 | (w >> 6 & 1) << 7
               | (w >> 3 & 7) << 1 | (w >> 2 & 1) << 5)
        return _target(ins.pc, _signed(imm, 12), label)
    _need(ins.size == 4 and w & 0xFFF == (rd << 7 | 0x6F), f"{label}: expected JAL rd=x{rd}")
    imm = (w >> 31) << 20 | (w >> 12 & 0xFF) << 12 | (w >> 20 & 1) << 11 | (w >> 21 & 0x3FF) << 1
    return _target(ins.pc, _signed(imm, 21), label)


def _selector(ins):
    """Return (a0==0 edge, other static edge) without evaluating guest state."""
    w = ins.word
    if ins.size == 2:
        op = w & 0xE003
        _need(op in (0xC001, 0xE001) and (w >> 7 & 7) == 2, "selector not C.BEQZ/C.BNEZ a0")
        imm = ((w >> 12 & 1) << 8 | (w >> 10 & 3) << 3 | (w >> 5 & 3) << 6
               | (w >> 3 & 3) << 1 | (w >> 2 & 1) << 5)
        equal, width = op == 0xC001, 9
    else:
        op = w >> 12 & 7
        regs = (w >> 15 & 31, w >> 20 & 31)
        _need(w & 0x7F == 0x63 and op in (0, 1) and regs in ((10, 0), (0, 10)),
              "selector not BEQ/BNE comparing a0 with zero")
        imm = (w >> 31) << 12 | (w >> 7 & 1) << 11 | (w >> 25 & 63) << 5 | (w >> 8 & 15) << 1
        equal, width = op == 0, 13
    taken = _target(ins.pc, _signed(imm, width), "selector")
    return (taken, ins.end) if equal else (ins.end, taken)


def _dispatch(ops, body_pc):
    normal, fallback = _selector(ops[WINDOW])
    _need(normal in ops and fallback in ops, "selector edge is not a dispatch instruction boundary")
    used = {WINDOW}

    def take(pc):
        _need(pc in ops, f"dispatch instruction missing at {pc:#x}")
        _need(pc not in used, f"selector arms overlap or cycle at {pc:#x}")
        used.add(pc)
        return ops[pc]

    move = take(normal)
    _need((move.size, move.word) in ((2, 0x8522), (4, 0x00040513)), "normal arm must move saved s0 into a0")
    call = take(move.end)
    if call.size == 4 and call.word & 0x7F == 0x17:
        _need(call.word & 0xFFF == 0x097, "C call AUIPC must write ra")
        second = take(call.end)
        _need(second.size == 4 and second.word & 0xFFFFF == 0x080E7, "C call must use JALR ra,imm(ra)")
        delta = _signed(call.word & 0xFFFFF000, 32) + _signed(second.word >> 20, 12)
        # Do not accept JALR bit-zero aliases in this canonical relocation.
        target, link, form = _target(call.pc, delta, "C call AUIPC/JALR"), second.end, "auipc/jalr"
    else:
        target, link = _jump(call, 1, "C call", compressed=True), call.end
        form = "c.jal" if call.size == 2 else "jal"
    _need(target == body_pc, "C call does not target the declared function entry")
    hop = take(link)
    _need(_jump(hop, 0, "normal epilogue hop", compressed=True) == EPILOGUE,
          "normal continuation does not reach the native epilogue")

    replay = take(fallback)
    _need((replay.size, replay.word) == (4, ORIGINAL_WORD), "fallback is missing the exact four-byte replay word")
    rejoin = take(replay.end)
    _need(_jump(rejoin, 0, "fallback rejoin", compressed=True) == REJOIN,
          "fallback does not rejoin at the next native instruction")
    _need(len(used) == len(ops), "extra or unreachable instructions in dispatch extent")
    return ({"entry": normal, "call_pc": call.pc, "call_form": form, "rd": 1,
             "target": target, "link": link, "continuation_pc": hop.pc, "epilogue": EPILOGUE},
            {"entry": fallback, "replay_word": replay.word, "jump_pc": rejoin.pc, "rd": 0, "rejoin": REJOIN})


def verify(parent_code: bytes, child_code: bytes, elf: bytes, spec: Spec) -> dict:
    """Attest pinned file bytes; return a static report or raise ContractError."""
    _need(isinstance(spec, Spec), "expected an explicit Spec")
    _pin(parent_code, spec.parent_pin, "parent CODE")
    _pin(child_code, spec.child_pin, "child CODE")
    _pin(elf, spec.elf_pin, "ELF")
    base = spec.code_base
    _need(type(base) is int and 0 <= base <= PUBLIC and base % 2 == 0
          and len(parent_code) == len(child_code) and WINDOW_END <= base + len(parent_code) <= _U32,
          "CODE extent does not cover the full native and reserved ranges")
    _need(type(spec.elf_entry) is int and 0 <= spec.elf_entry < _U32 and spec.elf_entry % 2 == 0,
          "invalid declared ELF entry")
    _need(type(spec.body_symbol) is str and spec.body_symbol
          and all(33 <= ord(c) <= 126 for c in spec.body_symbol), "invalid declared C symbol name")
    gate, body = spec.dispatch, spec.body
    _extent(gate, "dispatch")
    _extent(body, "C body")
    _need(gate.pc == WINDOW and gate.end <= body.pc and body.end <= WINDOW_END,
          "dispatch and C body must be disjoint and inside the reserved window")

    def parent(pc, size):
        return parent_code[pc - base:pc - base + size]

    _need(not any(parent(WINDOW, WINDOW_END - WINDOW)), "parent reserved window is not all zero")
    _need(parent(PUBLIC, ACQUIRE_PC - PUBLIC) == _PROLOGUE, "original public frame/lock setup differs")
    acquire = _Insn(ACQUIRE_PC, 4, int.from_bytes(parent(ACQUIRE_PC, 4), "little"))
    _need(_jump(acquire, 1, "native acquire") == ACQUIRE and acquire.end == PATCH,
          "original acquire target or link differs")
    _need(parent(PATCH, 4) == pack("<I", ORIGINAL_WORD), "wrong original post-acquire load")
    _need(parent(REJOIN, 4) == pack("<I", 0x81818793), "wrong first native rejoin instruction")
    _need(parent(EPILOGUE, RELEASE_PC - EPILOGUE) == _EPILOGUE, "original epilogue/lock setup differs")
    release = _Insn(RELEASE_PC, 4, int.from_bytes(parent(RELEASE_PC, 4), "little"))
    _need(_jump(release, 0, "native release tail") == RELEASE, "original release tail target differs")

    overlay, rvc = _elf_overlay(elf, spec)
    last = 0
    for pc, data, _ in overlay:
        off = pc - base
        _need(parent_code[last:off] == child_code[last:off], f"undeclared CODE change before {pc:#x}")
        _need(child_code[off:off + len(data)] == data, f"CODE differs from ELF section bytes at {pc:#x}")
        last = off + len(data)
    _need(parent_code[last:] == child_code[last:], "undeclared trailing CODE change")

    def child(s):
        return child_code[s.pc - base:s.end - base]

    detour = _Insn(PATCH, 4, int.from_bytes(child(Extent(PATCH, 4)), "little"))
    _need(_jump(detour, 0, "post-acquire detour") == WINDOW, "post-acquire detour misses the dispatch entry")
    ops = _widths(child(gate), gate.pc, "dispatch")
    c_parcels = _widths(child(body), body.pc, "C body")
    _need(rvc or all(ins.size == 4 for group in (ops, c_parcels) for ins in group.values()),
          "compressed overlay instructions without the ELF RVC flag")
    normal, fallback = _dispatch(ops, body.pc)
    normal["body_symbol"] = spec.body_symbol
    return {
        "scope": "static W25 CODE/ELF overlay",
        "sha256": {"parent_code": spec.parent_pin.sha256, "child_code": spec.child_pin.sha256,
                   "elf": spec.elf_pin.sha256},
        "code_extent": {"pc": base, "bytes": len(parent_code)},
        "sections": [{"name": name, "pc": pc, "bytes": len(data)} for pc, data, name in overlay],
        "public": PUBLIC,
        "acquire": {"pc": ACQUIRE_PC, "target": ACQUIRE, "rd": 1, "link": acquire.end},
        "detour": {"pc": PATCH, "bytes": 4, "original_word": ORIGINAL_WORD, "rd": 0, "target": WINDOW},
        "a0_zero": normal,
        "other_static_only": fallback,
        "release_tail": {"pc": RELEASE_PC, "target": RELEASE, "rd": 0},
    }
