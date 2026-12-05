"""Read-only RV32/RVC decoding for the fixed W28 join windows.

No general execution: flow instructions and loads are not accepted by the
straight-line effect calculation. Stores become address/width/value effects,
never memory writes; a load may be inspected separately for its slot offset.
"""

from struct import Struct
from typing import NamedTuple

from joins import MASK, RA, SP, _need


BASE = 0x84000000


class Insn(NamedTuple):
    pc: int
    word: int
    size: int


class Store(NamedTuple):
    width: int
    base: int
    source: int
    offset: int


class Effect(NamedTuple):
    insn: Insn
    op: Store
    cell: int
    value: int


class Code:
    def __init__(self, regions):
        self.regions = tuple(regions)

    @classmethod
    def raw(cls, data):
        return cls(((BASE, data),))

    @classmethod
    def leaf_elf(cls, data):
        # Only SHF_ALLOC|SHF_EXECINSTR PROGBITS, by guest virtual address.
        eh, sh = Struct('<16sHHIIIIIHHHHHH'), Struct('<10I')
        _need(len(data) >= eh.size, 'leaf ELF: truncated header')
        ident, _, machine, version, _, _, off, _, _, _, _, stride, count, _ = eh.unpack_from(data)
        _need(ident[:7] == b'\x7fELF\x01\x01\x01' and machine == 243 and version == 1,
              'leaf ELF: expected little-endian ELF32 RISC-V')
        _need(stride >= sh.size and count > 0 and off + stride * count <= len(data),
              'leaf ELF: invalid section table')
        regions = []
        for i in range(count):
            _, kind, flags, pc, pos, size, *_ = sh.unpack_from(data, off + stride * i)
            if kind == 1 and flags & 6 == 6 and size:
                _need(pos + size <= len(data) and pc + size <= MASK + 1,
                      'leaf ELF: invalid executable section extent')
                regions.append((pc, data[pos:pos + size]))
        regions.sort()
        _need(regions and all(a + len(buf) <= b for (a, buf), (b, _) in zip(regions, regions[1:])),
              'leaf ELF: missing or overlapping executable sections')
        return cls(regions)

    def _read(self, pc, n):
        for start, buf in self.regions:
            off = pc - start
            if 0 <= off and off + n <= len(buf):
                return int.from_bytes(buf[off:off + n], 'little')
        _need(False, f'CODE: no {n}-byte instruction at 0x{pc:08x}')

    def insn(self, pc):
        _need(pc % 2 == 0, f'CODE: unaligned instruction at 0x{pc:08x}')
        half = self._read(pc, 2)
        if half & 3 != 3:
            return Insn(pc, half, 2)
        _need(half & 31 != 31, f'CODE: unsupported instruction length at 0x{pc:08x}')
        return Insn(pc, self._read(pc, 4), 4)

    def walk(self, start, stop):
        _need(start < stop, 'CODE: empty or reversed instruction range')
        while start < stop:
            insn = self.insn(start)
            start += insn.size
            _need(start <= stop, f'CODE: instruction crosses cut 0x{stop:08x}')
            yield insn


def sx(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def direct_jump(insn):
    """(written link register, target, fallthrough), or None."""
    pc, w, n = insn
    if n == 4 and w & 0x7f == 0x6f:
        imm = ((w >> 31) << 20 | (w >> 12 & 0xff) << 12 |
               (w >> 20 & 1) << 11 | (w >> 21 & 0x3ff) << 1)
        return w >> 7 & 31, (pc + sx(imm, 21)) & MASK, pc + n
    if n == 2 and w & 3 == 1 and w >> 13 in (1, 5):  # C.JAL or C.J
        imm = ((w >> 12 & 1) << 11 | (w >> 11 & 1) << 4 | (w >> 9 & 3) << 8 |
               (w >> 8 & 1) << 10 | (w >> 7 & 1) << 6 | (w >> 6 & 1) << 7 |
               (w >> 3 & 7) << 1 | (w >> 2 & 1) << 5)
        return (RA if w >> 13 == 1 else 0), (pc + sx(imm, 12)) & MASK, pc + n
    return None


def is_ret(insn):
    return (insn.size, insn.word) in ((2, 0x8082), (4, 0x00008067))


def store_op(insn):
    _, w, n = insn
    if n == 4 and w & 0x7f == 0x23 and (w >> 12 & 7) in (1, 2):  # SH/SW
        imm = (w >> 25) << 5 | (w >> 7 & 31)
        return Store(1 << (w >> 12 & 7), w >> 15 & 31, w >> 20 & 31, sx(imm, 12))
    if n == 2 and w & 0xe003 == 0xc000:  # C.SW
        imm = ((w >> 10 & 7) << 3 | (w >> 6 & 1) << 2 | (w >> 5 & 1) << 6)
        return Store(4, 8 + (w >> 7 & 7), 8 + (w >> 2 & 7), imm)
    if n == 2 and w & 0xe003 == 0xc002:  # C.SWSP
        return Store(4, SP, w >> 2 & 31, (w >> 9 & 15) << 2 | (w >> 7 & 3) << 6)
    return None


def sp_load(insn):
    """Decode (destination, SP offset) without assigning a value to the slot."""
    _, w, n = insn
    if n == 2 and w & 0xe003 == 0x4002 and w >> 7 & 31:  # C.LWSP
        return w >> 7 & 31, ((w >> 12 & 1) << 5 | (w >> 4 & 7) << 2 | (w >> 2 & 3) << 6)
    if n == 4 and w & 0x707f == 0x2003 and w >> 15 & 31 == SP:
        return w >> 7 & 31, sx(w >> 20, 12)
    return None


def add_immediate(insn):
    _, w, n = insn
    rd = w >> 7 & 31
    if n == 4 and w & 0x707f == 0x13:  # ADDI
        return rd, w >> 15 & 31, sx(w >> 20, 12)
    if n == 2:
        op = w & 0xe003
        imm = sx((w >> 12 & 1) << 5 | (w >> 2 & 31), 6)
        if op == 0x0001:  # C.ADDI / C.NOP
            return rd, rd, imm
        if op == 0x4001:  # C.LI
            return rd, 0, imm
        if op == 0x6001 and rd == SP:  # C.ADDI16SP
            imm = ((w >> 12 & 1) << 9 | (w >> 6 & 1) << 4 | (w >> 5 & 1) << 6 |
                   (w >> 3 & 3) << 7 | (w >> 2 & 1) << 5)
            return SP, SP, sx(imm, 10)
    return None


def _reg_write(insn, r):
    pc, w, n = insn
    if (add := add_immediate(insn)) is not None:
        rd, rs, imm = add
        return rd, r[rs] + imm
    rd = w >> 7 & 31
    if n == 4:
        op = w & 0x7f
        if op in (0x17, 0x37):  # AUIPC / LUI
            return rd, (pc if op == 0x17 else 0) + (w & 0xfffff000)
        if w & 0xfe00707f == 0x33:  # ADD
            return rd, r[w >> 15 & 31] + r[w >> 20 & 31]
    else:
        if w & 0xe003 == 0x6001 and rd not in (0, SP):  # C.LUI
            return rd, sx((w >> 12 & 1) << 5 | (w >> 2 & 31), 6) << 12
        rs2 = w >> 2 & 31
        if rs2 and rd and w & 0xf003 in (0x8002, 0x9002):  # C.MV / C.ADD
            return rd, r[rs2] + (r[rd] if w & 0x1000 else 0)
    _need(False, f'0x{pc:08x}: not a supported straight-line W28 instruction')


def straight_line(code, start, stop, before):
    """Predict all GPRs and ordered stores for a no-load, no-branch native cut."""
    r = list(before)
    writes, stores = set(), []
    for insn in code.walk(start, stop):
        op = store_op(insn)
        if op is not None:
            stores.append(Effect(insn, op, (r[op.base] + op.offset) & MASK,
                                 r[op.source] & ((1 << (8 * op.width)) - 1)))
        else:
            rd, value = _reg_write(insn, r)
            if rd:
                writes.add(rd)
                r[rd] = value & MASK
    return tuple(r), tuple(stores), sorted(writes)
