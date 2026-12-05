"""Bounded, read-only RV32IMAC caller-edge decoder for the W23/W24 join.

This is not a CPU, disassembler for arbitrary programs, or reachability engine.
Only the named code windows are split into instruction boundaries. No memory
operand is dereferenced and no branch is followed.
"""
from dataclasses import dataclass
from typing import Optional

BASE = 0x84000000
PUBLIC = 0x84009DA4
WORKER = 0x8400EC48
HART2_ENTRY = 0x8400EE0A
CALLER_LINKS = {0x8400ED8E: 0x8400ED92, 0x8400EDD8: 0x8400EDDC}
DISPATCH = 0x84058800
BODY = DISPATCH + 20
FORWARD = 0x84057400
PUBLISH = 0x84057200
POP = 0x84004C16
DELAY = 0x8400BAD6
MASK = (1 << 32) - 1


class EvidenceError(ValueError):
    """Missing, contradictory, or unsupported evidence."""


def need(test, message):
    if not test:
        raise EvidenceError(message)


def sx(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


@dataclass(frozen=True)
class Word:
    pc: int
    size: int
    bits: int

    @property
    def end(self):
        return self.pc + self.size

    @property
    def encoding(self):
        return self.bits.to_bytes(self.size, 'little').hex()


class Image:
    def __init__(self, code):
        need(type(code) is bytes and 0 < len(code) <= (1 << 32) - BASE,
             'expected raw immutable RV32 code at the loader base')
        self.code = code

    def region(self, pc, size):
        offset = pc - BASE
        need(0 <= offset <= len(self.code) and 0 <= size <= len(self.code) - offset,
             f'out-of-image interval at {pc:#x}, size {size}')
        return self.code[offset:offset + size]

    def word(self, pc):
        need(pc % 2 == 0, f'not an RV32 instruction alignment: {pc:#x}')
        lo = int.from_bytes(self.region(pc, 2), 'little')
        if lo & 3 != 3:
            return Word(pc, 2, lo)
        need(lo & 31 != 31, f'unsupported instruction length at {pc:#x}')
        return Word(pc, 4, int.from_bytes(self.region(pc, 4), 'little'))


@dataclass(frozen=True)
class Control:
    kind: str
    rd: int = 0
    rs1: int = 0
    offset: int = 0
    target: Optional[int] = None


def control(word):
    """Return control-transfer operands; a JALR does not contain a target PC."""
    w, pc = word.bits, word.pc
    if word.size == 4:
        opcode, rd, funct3 = w & 127, (w >> 7) & 31, (w >> 12) & 7
        if opcode == 0x6f:
            imm = ((w >> 31) << 20) | (((w >> 12) & 255) << 12)
            imm |= (((w >> 20) & 1) << 11) | (((w >> 21) & 1023) << 1)
            return Control('jal', rd, target=(pc + sx(imm, 21)) & MASK)
        if opcode == 0x67:
            need(funct3 == 0, f'unsupported JALR encoding at {pc:#x}')
            return Control('jalr', rd, (w >> 15) & 31, sx(w >> 20, 12))
        if opcode == 0x63:
            imm = ((w >> 31) << 12) | (((w >> 7) & 1) << 11)
            imm |= (((w >> 25) & 63) << 5) | (((w >> 8) & 15) << 1)
            return Control('branch', target=(pc + sx(imm, 13)) & MASK)
        if opcode == 0x73 and funct3 == 0:
            return Control('system')  # trap/return, never propagate a definition through it
        return None

    quadrant, funct3 = w & 3, w >> 13
    if quadrant == 1 and funct3 in (1, 5):
        imm = (((w >> 12) & 1) << 11) | (((w >> 11) & 1) << 4)
        imm |= (((w >> 9) & 3) << 8) | (((w >> 8) & 1) << 10)
        imm |= (((w >> 7) & 1) << 6) | (((w >> 6) & 1) << 7)
        imm |= (((w >> 3) & 7) << 1) | (((w >> 2) & 1) << 5)
        return Control('c.jal' if funct3 == 1 else 'c.j', int(funct3 == 1),
                       target=(pc + sx(imm, 12)) & MASK)
    if quadrant == 1 and funct3 in (6, 7):
        imm = (((w >> 12) & 1) << 8) | (((w >> 10) & 3) << 3)
        imm |= (((w >> 5) & 3) << 6) | (((w >> 3) & 3) << 1) | (((w >> 2) & 1) << 5)
        return Control('branch', target=(pc + sx(imm, 9)) & MASK)
    if quadrant == 2 and funct3 == 4 and not (w & 0x7c):
        rs1, link = (w >> 7) & 31, (w >> 12) & 1
        if not rs1:
            return Control('system')  # C.EBREAK or reserved, not an edge
        return Control('c.jalr' if link else 'c.jr', link, rs1)
    return None


@dataclass(frozen=True)
class Edge:
    word: Word
    kind: str
    target: Optional[int]
    rd: int
    materializer: Optional[Word] = None
    rs1: Optional[int] = None

    @property
    def link(self):
        return self.word.end & MASK if self.rd else None

    def record(self):
        row = dict(pc=self.word.pc, width=self.word.size, encoding=self.word.encoding,
                   opcode=self.kind, target=self.target, rd=self.rd, link=self.link)
        if self.rs1 is not None:
            row['base_register'] = self.rs1
        if self.materializer is not None:
            row['materializer'] = dict(pc=self.materializer.pc,
                                       encoding=self.materializer.encoding)
        return row


@dataclass(frozen=True)
class Write:
    rd: int
    op: str
    inputs: tuple = ()
    imm: Optional[int] = None

    def fold(self, pc, operands):
        """Constant folding for the local definition, not instruction execution."""
        if None in operands:
            return None
        if self.op in ('li', 'c.li', 'lui', 'c.lui'):
            return self.imm & MASK
        if self.op == 'auipc':
            return (pc + self.imm) & MASK
        if self.op in ('mv', 'c.mv'):
            return operands[0]
        if self.op in ('addi', 'c.addi', 'c.addi4spn', 'c.addi16sp'):
            return (operands[0] + self.imm) & MASK
        if self.op in ('add', 'c.add'):
            return (operands[0] + operands[1]) & MASK
        if self.op in ('slli', 'c.slli'):
            return (operands[0] << self.imm) & MASK
        if self.op in ('srli', 'c.srli'):
            return operands[0] >> self.imm
        if self.op in ('andi', 'c.andi'):
            return operands[0] & (self.imm & MASK)
        if self.op == 'sltiu':
            return int(operands[0] < (self.imm & MASK))
        return None


OPAQUE = object()


def writer(word):
    """Describe local integer definitions, or a barrier for an unknown opcode.

    Unknown *values* from a recognized instruction still have a reported PC
    and destination. In particular a load is never folded from code or RAM.
    """
    w = word.bits
    rd = (w >> 7) & 31
    if word.size == 4:
        op, f3, rs1, rs2 = w & 127, (w >> 12) & 7, (w >> 15) & 31, (w >> 20) & 31
        if op == 0x13:
            imm = sx(w >> 20, 12)
            if f3 == 0:
                if rs1 == 0:
                    return Write(rd, 'li', (), imm)
                if imm == 0:
                    return Write(rd, 'mv', (rs1,))
                return Write(rd, 'addi', (rs1,), imm)
            if f3 in (1, 5) and w >> 25 == 0:
                return Write(rd, 'slli' if f3 == 1 else 'srli', (rs1,), rs2)
            return Write(rd, {3: 'sltiu', 7: 'andi'}.get(f3, 'op-imm'), (rs1,), imm)
        if op in (0x37, 0x17):
            return Write(rd, 'lui' if op == 0x37 else 'auipc', (), sx(w & 0xfffff000, 32))
        if op == 0x03:
            return Write(rd, 'load', (rs1,), sx(w >> 20, 12))
        if op == 0x33:
            return Write(rd, 'add' if w >> 25 == 0 and f3 == 0 else 'op-reg', (rs1, rs2))
        if op in (0x2f, 0x73):
            return Write(rd, 'atomic-or-csr')
        if op in (0x23, 0x0f):
            return None  # store or fence
        return OPAQUE

    q, f3, rs2 = w & 3, w >> 13, (w >> 2) & 31
    rdp = 8 + ((w >> 2) & 7)
    imm = sx((w >> 2 & 31) | ((w >> 12 & 1) << 5), 6)
    if q == 0:
        if f3 == 0 and w != 0:
            off = ((w >> 7 & 15) << 6) | ((w >> 11 & 3) << 4)
            off |= ((w >> 5 & 1) << 3) | ((w >> 6 & 1) << 2)
            return Write(rdp, 'c.addi4spn', (2,), off)
        if f3 == 2:
            off = ((w >> 5 & 1) << 6) | ((w >> 10 & 7) << 3) | ((w >> 6 & 1) << 2)
            return Write(rdp, 'c.lw', (8 + ((w >> 7) & 7),), off)
        if f3 == 6:
            return None
    elif q == 1:
        if f3 == 0:
            return Write(rd, 'c.addi', (rd,), imm) if rd else None
        if f3 == 2:
            return Write(rd, 'c.li', (), imm)
        if f3 == 3:
            if rd != 2:
                return Write(rd, 'c.lui', (), imm << 12)
            off = ((w >> 12 & 1) << 9) | ((w >> 3 & 3) << 7) | ((w >> 5 & 1) << 6)
            off |= ((w >> 2 & 1) << 5) | ((w >> 6 & 1) << 4)
            return Write(2, 'c.addi16sp', (2,), sx(off, 10))
        if f3 == 4:
            r = 8 + ((w >> 7) & 7)
            sub = (w >> 10) & 3
            if sub <= 2:
                if sub < 2 and imm < 0:
                    return OPAQUE  # not a supported RV32 shift
                return Write(r, ('c.srli', 'c.srai', 'c.andi')[sub], (r,), imm)
            return Write(r, 'c.op-reg', (r, rdp))
    elif q == 2:
        if f3 == 0 and imm >= 0:
            return Write(rd, 'c.slli', (rd,), imm)
        if f3 == 2:
            off = ((w >> 2 & 3) << 6) | ((w >> 12 & 1) << 5) | ((w >> 4 & 7) << 2)
            return Write(rd, 'c.lwsp', (2,), off)
        if f3 == 4 and rs2:
            return Write(rd, 'c.add', (rd, rs2)) if w & 0x1000 else Write(rd, 'c.mv', (rs2,))
        if f3 == 6:
            return None
    return OPAQUE


class Window:
    """Instruction boundaries and local lexical predecessors, not a trace."""
    def __init__(self, image, lo, hi):
        need(lo < hi and lo % 2 == hi % 2 == 0, 'bad code window')
        image.region(lo, hi - lo)
        self.words, self.prior, self.controls = {}, {}, {}
        pc = lo
        while pc < hi:
            w = image.word(pc)
            need(w.end <= hi, f'window cuts an instruction at {pc:#x}')
            self.words[pc] = self.prior[w.end] = w
            t = control(w)
            if t is not None:
                self.controls[pc] = t
            pc = w.end
        # Overapproximate *local* alternative entry points. A proposed pair
        # cannot be used if a local transfer can bypass its materializer.
        self.incoming = set()
        for pc, t in self.controls.items():
            addr, _ = self._candidate(pc, t)
            if addr is not None:
                self.incoming.add(addr)

    def _candidate(self, pc, t):
        if t.target is not None or t.kind not in ('jalr', 'c.jalr', 'c.jr'):
            return t.target, None
        if t.rs1 == 0:
            return t.offset & MASK & ~1, None
        prev = self.prior.get(pc)
        if prev and prev.size == 4 and (prev.bits >> 7 & 31) == t.rs1:
            op = prev.bits & 127
            if op in (0x17, 0x37):
                base = (prev.pc if op == 0x17 else 0) + (prev.bits & 0xfffff000)
                return (base + t.offset) & MASK & ~1, prev
        return None, None

    def edge(self, pc):
        need(pc in self.words, f'{pc:#x} is not a caller instruction boundary')
        t = self.controls.get(pc)
        if t is None or t.kind in ('branch', 'system'):
            return None
        target, materializer = self._candidate(pc, t)
        if materializer is not None and pc in self.incoming:
            target, materializer = None, None
        return Edge(self.words[pc], t.kind, target, t.rd, materializer,
                    t.rs1 if t.target is None else None)

    def arguments(self, pc):
        """Record local reaching definitions at the call, without following paths.

        A register input crossing an alternate entry, transfer or opaque word
        stays unresolved. Definitions are ordered use-to-source, not an event log.
        """
        need(pc in self.words, 'argument use is not an instruction boundary')
        memo = {}

        def find(reg, before):
            if reg == 0:
                return 0, (), ()
            key = reg, before
            if key in memo:
                return memo[key]
            cursor = before
            while cursor not in self.incoming and cursor in self.prior:
                w = self.prior[cursor]
                if w.pc in self.controls:
                    break
                d = writer(w)
                if d is OPAQUE:
                    break
                if d is not None and d.rd == reg:
                    parts = [find(src, w.pc) for src in d.inputs]
                    value = d.fold(w.pc, [p[0] for p in parts])
                    row = dict(pc=w.pc, width=w.size, encoding=w.encoding, op=d.op,
                               rd=d.rd, inputs=list(d.inputs), immediate=d.imm)
                    dependencies = tuple(item for p in parts for item in p[1])
                    unknown = tuple(item for p in parts for item in p[2])
                    if value is None and not unknown:
                        unknown = ((reg, w.pc),)  # definition found, value not folded
                    memo[key] = value, (row,) + dependencies, unknown
                    return memo[key]
                cursor = w.pc
            memo[key] = None, (), ((reg, cursor),)
            return memo[key]

        ans = {}
        for name, reg in (('a0', 10), ('a1', 11)):
            value, definitions, unknown = find(reg, pc)
            # Use a single row per PC even if two dependencies share a definition.
            ans[name] = dict(value=value, definitions=list({d['pc']: d for d in definitions}.values()),
                             unresolved=[dict(register=r, at=p) for r, p in dict.fromkeys(unknown)])
        return ans


def require_edge(window, site, target, rd, description, link=None):
    edge = window.edge(site)
    need(edge is not None and edge.target == target and edge.rd == rd and edge.link == link,
         f'{description}: no proven x{rd} edge at {site:#x} to {target:#x} with link {link!r}')
    return edge


def worker_callers(image):
    window = Window(image, WORKER, HART2_ENTRY)
    edges = [e for pc in window.controls if (e := window.edge(pc)) is not None]
    public_edges = [e for e in edges if e.target == PUBLIC]
    need([(e.word.pc, e.link, e.rd, e.word.size) for e in public_edges] ==
         [(site, link, 1, 4) for site, link in CALLER_LINKS.items()],
         'worker must have exactly the two documented statically proven public edges')
    return dict(window=[WORKER, HART2_ENTRY],
                edges=[dict(e.record(), arguments=window.arguments(e.word.pc)) for e in public_edges],
                unresolved_indirect_transfers=[e.record() for e in edges if e.target is None])
