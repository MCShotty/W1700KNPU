"""RV32IMC instruction and abstract-dataflow subset for the cold-gate audit.

No guest, I/O callbacks, concrete RAM/register inputs, or instruction execution.
Absolute addresses in a Trace are descriptions of instructions, not mappings.
Unknown is the top element at a CFG join; only private, SP-relative words are
tracked in abstract memory. Instruction lengths are independent of the subset.
"""
from dataclasses import dataclass

MASK = 0xffffffff
X0, RA, SP, A0 = 0, 1, 2, 10
BRANCHES = {"beq", "bne", "blt", "bge", "bltu", "bgeu"}
LOADS = {"lw": 4, "lh": 2, "lhu": 2, "lb": 1, "lbu": 1}
STORES = {"sw": 4, "sh": 2, "sb": 1}
CALLER = (RA, 5, 6, 7, *range(10, 18), *range(28, 32))
FULL_FENCE = 0x0ff0000f


class AuditError(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise AuditError(reason)


def bits(w, lo, n=1):
    return (w >> lo) & ((1 << n) - 1)


def sx(w, n):
    return (w ^ (1 << (n - 1))) - (1 << (n - 1))


@dataclass(frozen=True)
class Insn:
    pc: int
    size: int
    word: int
    op: str
    args: tuple

    @property
    def end(self):
        return self.pc + self.size

    def row(self):
        return {"pc": self.pc, "bytes_le": self.word.to_bytes(self.size, "little").hex(),
                "op": self.op, "args": list(self.args)}


@dataclass(frozen=True)
class Image:
    data: bytes
    base: int

    def read(self, start, size):
        off = start - self.base
        need(size >= 0 and 0 <= off <= len(self.data) - size,
             f"extent: {start:#x}+{size:#x} outside [{self.base:#x},{self.base + len(self.data):#x})")
        return self.data[off:off + size]

    def at(self, pc):
        need(not pc & 1, f"unaligned PC: {pc:#x}")
        w = int.from_bytes(self.read(pc, 2), "little")
        if (w & 3) != 3:
            return Insn(pc, 2, w, *_c(pc, w))
        need(w & 0x1f != 0x1f, f"unsupported instruction length at {pc:#x}")
        w = int.from_bytes(self.read(pc, 4), "little")
        return Insn(pc, 4, w, *_i(pc, w))

    def span(self, start, end):
        self.read(start, end - start)
        out = {}
        while start < end:
            i = self.at(start)
            need(i.end <= end, f"split instruction at {i.pc:#x} (end {end:#x})")
            out[start] = i
            start = i.end
        return out


def _i(pc, w):
    op, f3, f7 = bits(w, 0, 7), bits(w, 12, 3), bits(w, 25, 7)
    rd, r1, r2 = bits(w, 7, 5), bits(w, 15, 5), bits(w, 20, 5)
    imm = sx(bits(w, 20, 12), 12)
    if op in (0x37, 0x17):
        return ('lui' if op == 0x37 else 'auipc'), (rd, w & 0xfffff000)
    if op == 0x6f:
        d = bits(w, 31) << 20 | bits(w, 12, 8) << 12 | bits(w, 20) << 11 | bits(w, 21, 10) << 1
        return 'jal', (rd, (pc + sx(d, 21)) & MASK)
    if op == 0x67 and not f3:
        return 'jalr', (rd, r1, imm)
    if op == 0x63 and f3 not in (2, 3):
        d = bits(w, 31) << 12 | bits(w, 7) << 11 | bits(w, 25, 6) << 5 | bits(w, 8, 4) << 1
        return ('beq', 'bne', '', '', 'blt', 'bge', 'bltu', 'bgeu')[f3], (r1, r2, (pc + sx(d, 13)) & MASK)
    if op == 0x03 and f3 in (0, 1, 2, 4, 5):
        return ('lb', 'lh', 'lw', '', 'lbu', 'lhu')[f3], (rd, r1, imm)
    if op == 0x23 and f3 < 3:
        return ('sb', 'sh', 'sw')[f3], (r2, r1, sx(f7 << 5 | rd, 12))
    if op == 0x13:
        if f3 not in (1, 5):
            return ('addi', '', 'slti', 'sltiu', 'xori', '', 'ori', 'andi')[f3], (rd, r1, imm)
        if f7 == 0 or (f3 == 5 and f7 == 0x20):
            return ('slli' if f3 == 1 else 'srai' if f7 else 'srli'), (rd, r1, r2)
    if op == 0x33:
        if f7 == 0:
            return ('add', 'sll', 'slt', 'sltu', 'xor', 'srl', 'or', 'and')[f3], (rd, r1, r2)
        if f7 == 0x20 and f3 in (0, 5):
            return ('sub' if not f3 else 'sra'), (rd, r1, r2)
        if f7 == 1:
            return ('mul', 'mulh', 'mulhsu', 'mulhu', 'div', 'divu', 'rem', 'remu')[f3], (rd, r1, r2)
    if op == 0x0f and f3 == 0 and rd == r1 == 0:
        return 'fence', (bits(w, 28, 4), bits(w, 24, 4), bits(w, 20, 4))
    if op == 0x73 and f3 in (1, 2, 3, 5, 6, 7):
        return 'csr', (f3, rd, bits(w, 20, 12), r1)
    return 'unsupported', ()


def _c(pc, w):
    q, f3 = w & 3, w >> 13
    rd, r2 = bits(w, 7, 5), bits(w, 2, 5)
    rp, dp = 8 + bits(w, 7, 3), 8 + bits(w, 2, 3)
    ci = sx(bits(w, 12) << 5 | r2, 6)
    if q == 0:
        if f3 == 0:
            off = bits(w, 7, 4) << 6 | bits(w, 11, 2) << 4 | bits(w, 5) << 3 | bits(w, 6) << 2
            if off:
                return 'addi', (dp, SP, off)
        if f3 in (2, 6):
            off = bits(w, 5) << 6 | bits(w, 10, 3) << 3 | bits(w, 6) << 2
            return ('lw' if f3 == 2 else 'sw'), (dp, rp, off)
    if q == 1:
        if f3 in (0, 2):
            return 'addi', (rd, rd if not f3 else X0, ci)
        if f3 == 3 and ci and rd:
            if rd == SP:
                d = bits(w, 12) << 9 | bits(w, 3, 2) << 7 | bits(w, 5) << 6 | bits(w, 2) << 5 | bits(w, 6) << 4
                return 'addi', (SP, SP, sx(d, 10))
            return 'lui', (rd, (ci << 12) & MASK)
        if f3 == 4:
            k = bits(w, 10, 2)
            if k in (0, 1) and not bits(w, 12):
                return ('srli', 'srai')[k], (rp, rp, r2)
            if k == 2:
                return 'andi', (rp, rp, ci)
            if k == 3 and not bits(w, 12):
                return ('sub', 'xor', 'or', 'and')[bits(w, 5, 2)], (rp, rp, dp)
        if f3 in (1, 5):
            d = (bits(w, 12) << 11 | bits(w, 8) << 10 | bits(w, 9, 2) << 8 | bits(w, 6) << 7 |
                 bits(w, 7) << 6 | bits(w, 2) << 5 | bits(w, 11) << 4 | bits(w, 3, 3) << 1)
            return 'jal', (RA if f3 == 1 else X0, (pc + sx(d, 12)) & MASK)
        if f3 in (6, 7):
            d = bits(w, 12) << 8 | bits(w, 5, 2) << 6 | bits(w, 2) << 5 | bits(w, 10, 2) << 3 | bits(w, 3, 2) << 1
            return ('beq' if f3 == 6 else 'bne'), (rp, X0, (pc + sx(d, 9)) & MASK)
    if q == 2:
        if f3 == 0 and not bits(w, 12):
            return 'slli', (rd, rd, r2)
        if f3 == 2 and rd:
            return 'lw', (rd, SP, bits(w, 2, 2) << 6 | bits(w, 12) << 5 | bits(w, 4, 3) << 2)
        if f3 == 6:
            return 'sw', (r2, SP, bits(w, 7, 2) << 6 | bits(w, 9, 4) << 2)
        if f3 == 4 and rd:
            link = bits(w, 12)
            if not r2:
                return 'jalr', (link, rd, 0)
            return 'add', (rd, rd if link else X0, r2)
    return 'unsupported', ()


@dataclass(frozen=True)
class Ptr:
    space: str
    off: int = 0


FRAME, LINK, ARG = Ptr('frame'), Ptr('incoming-link'), Ptr('argument')


@dataclass(frozen=True)
class Origin:
    pc: int
    address: int | Ptr
    sample_call: int | None = None


@dataclass(frozen=True)
class Word:
    """((source logically shifted by delta) & mask) | ones, modulo 32 bits."""
    origin: Origin
    delta: int = 0
    mask: int = MASK
    ones: int = 0


def add(a, b):
    if isinstance(a, int) and isinstance(b, int):
        return (a + b) & MASK
    if isinstance(a, int):
        a, b = b, a
    if not isinstance(b, int):
        return None
    if isinstance(a, Ptr):
        return Ptr(a.space, a.off + sx(b & MASK, 32))
    if isinstance(a, Word) and not (b & (a.mask | a.ones)):
        return logic('or', a, b)
    return None


def logic(op, a, b):
    if isinstance(a, int):
        a, b = b, a
    if isinstance(a, int) and isinstance(b, int):
        return {'and': a & b, 'or': a | b, 'xor': a ^ b}[op] & MASK
    if isinstance(a, Word) and isinstance(b, int):
        b &= MASK
        if op == 'and':
            mask, ones = a.mask & b, a.ones & b
        elif op == 'or':
            mask, ones = a.mask & ~b, a.ones | b
        elif not a.mask & b:
            mask, ones = a.mask, a.ones ^ b
        else:
            return None
        return Word(a.origin, a.delta, mask, ones) if mask else ones
    return None


def shift(op, a, k):
    if not isinstance(k, int):
        return None
    k &= 31
    if not k:
        return a
    if isinstance(a, int):
        return ((a << k) if op == 'sll' else ((sx(a, 32) if op == 'sra' else a) >> k)) & MASK
    if isinstance(a, Word) and op != 'sra':
        f = (lambda x: x << k & MASK) if op == 'sll' else (lambda x: x >> k)
        m, n = f(a.mask), f(a.ones)
        return Word(a.origin, a.delta + (k if op == 'sll' else -k), m, n) if m else n
    return None


class State:
    def __init__(self, argument=None):
        self.regs = [None] * 32
        self.regs[X0], self.regs[RA], self.regs[SP], self.regs[A0] = 0, LINK, FRAME, argument
        self.stack = {}

    def fork(self):
        s = State()
        s.regs, s.stack = self.regs.copy(), self.stack.copy()
        return s

    def merge(self, other):
        """Meet of facts: keep only facts that agree on both incoming edges."""
        regs = [a if a == b else None for a, b in zip(self.regs, other.regs, strict=True)]
        stack = {k: v for k, v in self.stack.items() if v == other.stack.get(k)}
        changed = regs != self.regs or stack != self.stack
        self.regs, self.stack = regs, stack
        return changed

    def public_call(self):
        # Normal-return ABI summary, not an assertion that the callee returns.
        for r in CALLER:
            self.regs[r] = None

    def put(self, reg, value):
        if reg:
            self.regs[reg] = value

    def frame_range(self, addr, width, pc):
        sp = self.regs[SP]
        need(isinstance(addr, Ptr) and addr.space == FRAME.space and
             isinstance(sp, Ptr) and sp.space == FRAME.space and sp.off <= addr.off <= -width,
             f"frame extent at {pc:#x}: {addr!r}+{width}")
        return addr.off

    def stack_read(self, addr, width, pc):
        off = self.frame_range(addr, width, pc)
        return self.stack.get(off) if width == 4 and not off & 3 else None

    def stack_write(self, addr, width, value, pc):
        off = self.frame_range(addr, width, pc)
        self.stack = {k: v for k, v in self.stack.items() if not (k < off + width and off < k + 4)}
        if width == 4 and not off & 3 and value is not None:
            self.stack[off] = value


@dataclass(frozen=True)
class Effect:
    insn: Insn
    kind: str
    addr: int | Ptr | None
    width: int
    value: int | Word | Ptr | None


def step(i, s, trace=None):
    """Dataflow transfer for a non-control instruction. Trace is an evidence list."""
    o, a, r = i.op, i.args, s.regs
    if o in LOADS or o in STORES:
        reg, base, off = a
        addr = add(r[base], off)
        read = o in LOADS
        width = (LOADS if read else STORES)[o]
        if isinstance(addr, Ptr) and addr.space == FRAME.space:
            if read:
                s.put(reg, s.stack_read(addr, width, i.pc))
            else:
                s.stack_write(addr, width, r[reg], i.pc)
            return
        if trace is not None:
            need(isinstance(addr, int) or isinstance(addr, Ptr) and addr.space == ARG.space,
                 f"unresolved memory address at {i.pc:#x}")
            value = (Word(Origin(i.pc, addr)) if width == 4 else None) if read else r[reg]
            trace.append(Effect(i, 'read' if read else 'write', addr, width, value))
            if read:
                s.put(reg, value)
        elif read:
            s.put(reg, None)
        elif not isinstance(addr, int):
            # Unresolved stores may alias the frame; never use stale saved facts.
            s.stack.clear()
    elif o in ('lui', 'auipc'):
        s.put(a[0], (a[1] + (i.pc if o == 'auipc' else 0)) & MASK)
    elif o in ('addi', 'add', 'sub'):
        rhs = a[2] if o == 'addi' else r[a[2]]
        lhs = r[a[1]]
        if o == 'sub':
            rhs = -rhs if isinstance(rhs, int) else None
        s.put(a[0], lhs if rhs == 0 else add(lhs, rhs))
    elif o in ('and', 'andi', 'or', 'ori', 'xor', 'xori'):
        imm = o.endswith('i')
        s.put(a[0], logic(o[:-1] if imm else o, r[a[1]], a[2] if imm else r[a[2]]))
    elif o in ('sll', 'slli', 'srl', 'srli', 'sra', 'srai'):
        imm = o.endswith('i')
        s.put(a[0], shift(o[:3], r[a[1]], a[2] if imm else r[a[2]]))
    elif o in ('slt', 'sltu', 'slti', 'sltiu', 'mul', 'mulh', 'mulhsu', 'mulhu', 'div', 'divu', 'rem', 'remu'):
        s.put(a[0], None)  # neither branch feasibility nor these ALU results are evidence
    elif o in ('fence', 'csr'):
        if o == 'csr':
            need(trace is None, f"unexpected CSR in data leaf at {i.pc:#x}")
            s.put(a[1], None)
        elif trace is not None:
            trace.append(Effect(i, 'fence', None, 0, i.word))
    else:
        raise AuditError(f"unsupported transfer at {i.pc:#x}: {i.word:#x} ({o})")


def jump(i, s):
    if i.op == 'jal':
        return i.args
    rd, base, off = i.args
    target = add(s.regs[base], off)
    if isinstance(target, int):
        target &= ~1
    return rd, target
