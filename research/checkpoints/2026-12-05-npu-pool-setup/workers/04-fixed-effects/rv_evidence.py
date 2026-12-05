"""Small RV32/RV32C decoder and bounded, table-relative loop analysis.

This module consumes immutable CODE/ELF slices. The only memory tracked is a
local abstract-value dictionary; there is no device, firmware execution, or
physical address translation. Unsupported reachable loop instructions fail.
"""
from dataclasses import dataclass
from typing import NamedTuple

from effects import EffectsError

MASK = (1 << 32) - 1
LOAD = {"lb": 1, "lbu": 1, "lh": 2, "lhu": 2, "lw": 4}
STORE = {"sb": 1, "sh": 2, "sw": 4, "c.sw": 4, "c.swsp": 4}
BRANCH = ("beq", "bne", "blt", "bge", "bltu", "bgeu")


def need(condition, where):
    if not condition:
        raise EffectsError(where)


def sx(x, bits):
    x &= (1 << bits) - 1
    return (x ^ (1 << (bits - 1))) - (1 << (bits - 1))


class Insn(NamedTuple):
    op: str
    size: int
    word: int
    rd: int = 0
    a: int = 0
    b: int = 0
    imm: int = 0


def decode(read, pc):
    """read(pc, n) returns exactly n instruction bytes from an audited slice."""
    need(pc % 2 == 0, "CODE: unaligned instruction PC")
    h = int.from_bytes(read(pc, 2), "little")
    q, f = h & 3, h >> 13
    if q != 3:
        def c(op, rd=0, a=0, b=0, imm=0):
            return Insn(op, 2, h, rd, a, b, imm)

        r, t = (h >> 7) & 31, (h >> 2) & 31
        ar, br = 8 + (r & 7), 8 + (t & 7)
        high = (h >> 12) & 1
        imm = sx(high << 5 | t, 6)
        if q == 0 and f == 0:
            n = ((h >> 7) & 15) << 6 | ((h >> 11) & 3) << 4 | ((h >> 5) & 1) << 3 | ((h >> 6) & 1) << 2
            if n:
                return c("addi", br, 2, imm=n)
        if q == 0 and f in (2, 6):
            n = ((h >> 5) & 1) << 6 | ((h >> 10) & 7) << 3 | ((h >> 6) & 1) << 2
            return c("lw", br, ar, imm=n) if f == 2 else c("c.sw", a=ar, b=br, imm=n)
        if q == 1:
            if f in (0, 2):
                return c("addi", r, r if f == 0 else 0, imm=imm)
            if f in (1, 5):
                n = (high << 11 | ((h >> 11) & 1) << 4 | ((h >> 9) & 3) << 8 |
                     ((h >> 8) & 1) << 10 | ((h >> 7) & 1) << 6 | ((h >> 6) & 1) << 7 |
                     ((h >> 3) & 7) << 1 | ((h >> 2) & 1) << 5)
                return c("jal", int(f == 1), imm=sx(n, 12))
            if f == 3 and r == 2:
                n = high << 9 | ((h >> 6) & 1) << 4 | ((h >> 5) & 1) << 6 | ((h >> 3) & 3) << 7 | ((h >> 2) & 1) << 5
                return c("addi", 2, 2, imm=sx(n, 10))
            if f == 3 and r:
                return c("lui", r, imm=imm << 12)
            if f == 4:
                sub = (h >> 10) & 3
                if sub < 2 and not high:
                    return c(("srli", "srai")[sub], ar, ar, imm=t)
                if sub == 2:
                    return c("andi", ar, ar, imm=imm)
                if sub == 3 and not high:
                    return c(("sub", "xor", "or", "and")[(h >> 5) & 3], ar, ar, br)
            if f in (6, 7):
                n = high << 8 | ((h >> 10) & 3) << 3 | ((h >> 5) & 3) << 6 | ((h >> 3) & 3) << 1 | ((h >> 2) & 1) << 5
                return c(("beq", "bne")[f - 6], a=ar, imm=sx(n, 9))
        if q == 2:
            if f == 0 and not high:
                return c("slli", r, r, imm=t)
            if f == 2 and r:
                n = high << 5 | ((h >> 4) & 7) << 2 | ((h >> 2) & 3) << 6
                return c("lw", r, 2, imm=n)
            if f == 4 and r:
                return c("add", r, r if high else 0, t) if t else c("jalr", high, r)
            if f == 6:
                n = ((h >> 9) & 15) << 2 | ((h >> 7) & 3) << 6
                return c("c.swsp", a=2, b=t, imm=n)
        return c("unsupported")

    w = int.from_bytes(read(pc, 4), "little")
    opc, f, hi = w & 127, (w >> 12) & 7, w >> 25
    d, a, b = (w >> 7) & 31, (w >> 15) & 31, (w >> 20) & 31
    ii = sx(w >> 20, 12)
    if opc == 0x23 and f < 3:
        return Insn(("sb", "sh", "sw")[f], 4, w, a=a, b=b, imm=sx(hi << 5 | d, 12))
    if opc == 0x03 and f in (0, 1, 2, 4, 5):
        return Insn(("lb", "lh", "lw", "", "lbu", "lhu")[f], 4, w, d, a, imm=ii)
    if opc == 0x6f:
        n = ((w >> 31) << 20 | ((w >> 12) & 255) << 12 | ((w >> 20) & 1) << 11 | ((w >> 21) & 1023) << 1)
        return Insn("jal", 4, w, d, imm=sx(n, 21))
    if opc == 0x67 and f == 0:
        return Insn("jalr", 4, w, d, a, imm=ii)
    if opc == 0x63 and f in (0, 1, 4, 5, 6, 7):
        n = (w >> 31) << 12 | (d & 1) << 11 | (hi & 63) << 5 | (d & 30)
        return Insn(("beq", "bne", "", "", "blt", "bge", "bltu", "bgeu")[f], 4, w, a=a, b=b, imm=sx(n, 13))
    if opc in (0x37, 0x17):
        return Insn("lui" if opc == 0x37 else "auipc", 4, w, d, imm=w & 0xfffff000)
    if opc == 0x13:
        op = ("addi", "slli", "slti", "sltiu", "xori", "srli", "ori", "andi")[f]
        if f not in (1, 5):
            return Insn(op, 4, w, d, a, imm=ii)
        if hi == 0 or (hi == 0x20 and f == 5):
            return Insn("srai" if hi else op, 4, w, d, a, imm=b)
    if opc == 0x33 and (hi == 0 or (hi == 0x20 and f in (0, 5))):
        op = ("add", "sll", "slt", "sltu", "xor", "srl", "or", "and")[f]
        return Insn(("sub" if f == 0 else "sra") if hi else op, 4, w, d, a, b)
    # Zbb extensions sometimes used to truncate an increment before an SH.
    if opc == 0x33 and (hi, f, b) == (4, 4, 0):
        return Insn("zexth", 4, w, d, a)
    return Insn("unsupported", 4, w)


def scan(read, start, stop):
    decoded = {}
    while start < stop:
        insn = decode(read, start)
        decoded[start] = insn
        start += insn.size
    need(start == stop, "CODE: interval ends inside an instruction")
    return decoded


def target(read, pc, insn):
    if insn.op == "jal":
        return (pc + insn.imm) & MASK
    if insn.op == "jalr" and insn.a:
        upper = decode(read, pc - 4)
        if upper.op in ("auipc", "lui") and upper.rd == insn.a:
            origin = pc - 4 if upper.op == "auipc" else 0
            return ((origin + upper.imm + insn.imm) & MASK) & ~1
    return None


def call_ending(read, link, entry=None, ops=None):
    """Resolve an x1 link using the *instruction length*, not an assumed -4."""
    witnesses = []
    for pc in (link - 2, link - 4):
        i = decode(read, pc) if ops is None else ops.get(pc)
        if i and i.rd == 1 and i.op in ("jal", "jalr") and pc + i.size == link:
            dest = target(read, pc, i)
            if dest is not None and (entry is None or entry == dest):
                witnesses.append((pc, dest))
    need(len(witnesses) == 1, f"CODE: no unique matching x1 call at link {link:#x}")
    return witnesses[0]


@dataclass(frozen=True)
class Offset:
    """Displacement from an unspecified table base, not an address."""
    n: int


def add(a, b):
    if isinstance(a, Offset) and type(b) is int:
        return Offset(a.n + sx(b, 32))
    if type(a) is int and isinstance(b, Offset):
        return add(b, a)
    return (a + b) & MASK if type(a) is type(b) is int else None


def math(op, a, b):
    if op == "add":
        return add(a, b)
    if op == "sub" and isinstance(a, Offset):
        if isinstance(b, Offset):
            return (a.n - b.n) & MASK
        return add(a, -b) if type(b) is int else None
    if type(a) is not int or type(b) is not int:
        return None
    if op == "sub":
        return (a - b) & MASK
    if op == "sll":
        return (a << (b & 31)) & MASK
    if op == "srl":
        return a >> (b & 31)
    if op == "sra":
        return (sx(a, 32) >> (b & 31)) & MASK
    if op == "slt":
        return int(sx(a, 32) < sx(b, 32))
    if op == "sltu":
        return int(a < (b & MASK))
    if op == "and":
        return a & b
    if op == "or":
        return (a | b) & MASK
    if op == "xor":
        return (a ^ b) & MASK
    raise AssertionError(op)


ALU = ("add", "sub", "sll", "srl", "sra", "slt", "sltu", "and", "or", "xor")


class State:
    def __init__(self, seeds=(), locals_=(), *, load_symbols=()):
        self.r = [None] * 32
        for reg, value in dict(seeds).items():
            self.r[reg] = value
        self.r[0] = 0
        self.local = dict(locals_)
        self.load_symbols = dict(load_symbols)

    def addr(self, insn):
        return add(self.r[insn.a], insn.imm)

    def data(self, pc, i):
        op = i.op
        a, b = self.r[i.a], self.r[i.b]
        if op in STORE:
            addr = self.addr(i)
            if addr is not None:
                self.local[(addr, STORE[op])] = b
            return True
        if op in LOAD:
            v = self.local.get((self.addr(i), LOAD[op]))
            if v is None and op == "lw":
                v = self.load_symbols.get(pc)
            if type(v) is int and LOAD[op] < 4:
                bits = 8 * LOAD[op]
                v = (v & ((1 << bits) - 1)) if op.endswith("u") else sx(v, bits) & MASK
        elif op in ("lui", "auipc"):
            v = (i.imm + (pc if op == "auipc" else 0)) & MASK
        elif op in ALU:
            # c.mv is represented by add from x0; preserve opaque getter tokens.
            v = b if op == "add" and i.a == 0 else a if op == "add" and i.b == 0 else math(op, a, b)
        elif op.endswith("i") and op[:-1] in ALU:
            v = a if op == "addi" and not i.imm else math(op[:-1], a, i.imm)
        elif op == "zexth":
            v = a & 0xffff if type(a) is int else None
        else:
            return False
        if i.rd:
            self.r[i.rd] = v
        return True

    def branch(self, i):
        a, b = self.r[i.a], self.r[i.b]
        if isinstance(a, Offset) and isinstance(b, Offset):
            a, b = a.n, b.n
        elif i.op in ("beq", "bne") and ((isinstance(a, Offset) and b == 0) or (a == 0 and isinstance(b, Offset))):
            # The observed table is resident/non-null; never choose a base address.
            return i.op == "bne"
        need(type(a) is type(b) is int, "fill: branch depends on an unbound operand")
        if i.op in ("blt", "bge"):
            a, b = sx(a, 32), sx(b, 32)
        if i.op == "beq":
            return a == b
        if i.op == "bne":
            return a != b
        return a < b if i.op in ("blt", "bltu") else a >= b


def table_order(read, start, end, store, count, state, *, native):
    """Derive halfword order from a restricted, bounded local loop's arithmetic."""
    rows, ops = [], {}
    pc = start
    for _ in range(24 * (count + 1) + 64):
        if native and pc == end:
            break
        need(start <= pc < end, "fill: control left the audited loop")
        if pc not in ops:
            ops[pc] = decode(read, pc)
            need(pc + ops[pc].size <= end, "fill: instruction straddles loop extent")
        i = ops[pc]
        next_pc = pc + i.size
        if i.op in STORE:
            need(pc == store and i.op == "sh", "fill: unexpected store or store width")
            addr = state.addr(i)
            v = state.r[i.b]
            need(isinstance(addr, Offset) and type(v) is int, "fill: not a table-relative uint16 store")
            need(len(rows) < count, "fill: too many stores")
            rows.append((addr.n, v & 0xffff))
        elif i.op in BRANCH:
            if state.branch(i):
                next_pc = pc + i.imm
        elif i.op == "jal" and i.rd == 0:
            next_pc = pc + i.imm
        elif not native and i.op == "jalr" and (i.rd, i.a, i.imm) == (0, 1, 0):
            break
        else:
            need(state.data(pc, i), f"fill: unsupported arithmetic at {pc:#x}")
        pc = next_pc
    else:
        raise EffectsError("fill: static analysis bound exceeded")
    need(len(rows) == count, "fill: wrong reconstructed count")
    low = min(n for n, _ in rows)
    need(low % 2 == 0 and sorted(n - low for n, _ in rows) == list(range(0, count * 2, 2)),
         "fill: addresses are not one dense, nonaliasing halfword interval")
    return [(n - low, v) for n, v in rows]
