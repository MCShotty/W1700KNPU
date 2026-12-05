"""Small RV32IMAC instruction reader for the offline RX contract checker.

Normalize the compressed forms to their RV32 operations, retaining the actual
width and PC. This is not a general disassembler: unsupported/reserved modes
raise, and non-control instructions that cannot produce an address fact merely
identify their destination register.
"""

from dataclasses import dataclass

U32 = 1 << 32
MASK = U32 - 1
_BRANCH = {0: 'beq', 1: 'bne', 4: 'blt', 5: 'bge', 6: 'bltu', 7: 'bgeu'}
BRANCHES = frozenset(_BRANCH.values())


class DecodeError(ValueError):
    pass


def signed(value: int, bits: int) -> int:
    top = 1 << (bits - 1)
    return (value ^ top) - top


@dataclass(frozen=True)
class Insn:
    pc: int
    size: int
    raw: int
    op: str
    rd: int = 0
    rs1: int = 0
    rs2: int = 0
    imm: int = 0

    @property
    def next_pc(self) -> int:
        return (self.pc + self.size) & MASK


def _decode(pc: int, word: int, size: int) -> Insn:
    def ins(op, rd=0, rs1=0, rs2=0, imm=0):
        return Insn(pc, size, word, op, rd, rs1, rs2, imm)

    rd = (word >> 7) & 31
    rs2 = (word >> 20) & 31
    rs1 = (word >> 15) & 31
    f3 = (word >> 12) & 7
    if size == 4:
        opcode = word & 127
        hi = word >> 25
        imm = signed(word >> 20, 12)
        if opcode == 0x6f:  # J
            off = ((word >> 31) << 20) | (((word >> 12) & 255) << 12)
            off |= (((word >> 20) & 1) << 11) | (((word >> 21) & 1023) << 1)
            return ins('jal', rd, imm=signed(off, 21))
        if opcode == 0x67 and f3 == 0:
            return ins('jalr', rd, rs1, imm=imm)
        if opcode == 0x63 and f3 in _BRANCH:  # B
            off = ((word >> 31) << 12) | (((word >> 7) & 1) << 11)
            off |= (((word >> 25) & 63) << 5) | (((word >> 8) & 15) << 1)
            return ins(_BRANCH[f3], rs1=rs1, rs2=rs2, imm=signed(off, 13))
        if opcode in (0x17, 0x37):
            return ins('auipc' if opcode == 0x17 else 'lui', rd, imm=word & 0xfffff000)
        if opcode == 0x13:
            if f3 in (0, 2, 3, 4, 6, 7):
                return ins(('addi', '', 'slti', 'sltiu', 'xori', '', 'ori', 'andi')[f3],
                           rd, rs1, imm=imm)
            if f3 == 1 and hi == 0:
                return ins('slli', rd, rs1, imm=rs2)
            if f3 == 5 and hi in (0, 0x20):
                return ins('srai' if hi else 'srli', rd, rs1, imm=rs2)
        if opcode == 0x33:
            if hi == 0:
                return ins(('add', 'sll', 'slt', 'sltu', 'xor', 'srl', 'or', 'and')[f3], rd, rs1, rs2)
            if hi == 0x20 and f3 in (0, 5):
                return ins('sub' if f3 == 0 else 'sra', rd, rs1, rs2)
            if hi == 1:  # M extension: register write, not a control transfer
                return ins('clobber', rd)
        if opcode == 0x03 and f3 in (0, 1, 2, 4, 5):
            return ins('lw' if f3 == 2 else 'load', rd, rs1, imm=imm)
        if opcode == 0x23 and f3 in (0, 1, 2):
            return ins('store', rs1=rs1, rs2=rs2, imm=signed((hi << 5) | rd, 12))
        if opcode == 0x0f and f3 in (0, 1):
            return ins('fence')
        if opcode == 0x2f and f3 == 2:  # RV32A word operations
            op5 = word >> 27
            if op5 in (0, 1, 3, 4, 8, 12, 16, 20, 24, 28) or (op5 == 2 and rs2 == 0):
                return ins('clobber', rd)
    else:
        f3 = word >> 13
        q = word & 3
        low = (word >> 2) & 31
        rd_p, rs2_p = 8 + (rd & 7), 8 + (low & 7)
        imm6 = signed((((word >> 12) & 1) << 5) | low, 6)
        if q == 0:
            if f3 == 0:  # C.ADDI4SPN; zero is reserved
                n = (((word >> 7) & 15) << 6) | (((word >> 11) & 3) << 4)
                n |= (((word >> 5) & 1) << 3) | (((word >> 6) & 1) << 2)
                if n:
                    return ins('addi', rs2_p, 2, imm=n)
            if f3 in (2, 6):
                n = (((word >> 10) & 7) << 3) | (((word >> 6) & 1) << 2) | (((word >> 5) & 1) << 6)
                if f3 == 2:
                    return ins('lw', rs2_p, rd_p, imm=n)
                return ins('store', rs1=rd_p, rs2=rs2_p, imm=n)
        elif q == 1:
            if f3 == 0:  # C.ADDI / C.NOP
                return ins('addi', rd, rd, imm=imm6)
            if f3 in (1, 5):  # C.JAL in RV32, C.J
                n = (((word >> 12) & 1) << 11) | (((word >> 11) & 1) << 4)
                n |= (((word >> 9) & 3) << 8) | (((word >> 8) & 1) << 10)
                n |= (((word >> 7) & 1) << 6) | (((word >> 6) & 1) << 7)
                n |= (((word >> 3) & 7) << 1) | (((word >> 2) & 1) << 5)
                return ins('jal', 1 if f3 == 1 else 0, imm=signed(n, 12))
            if f3 == 2:  # C.LI
                return ins('addi', rd, imm=imm6)
            if f3 == 3:
                if rd == 2:  # C.ADDI16SP
                    n = (((word >> 12) & 1) << 9) | (((word >> 6) & 1) << 4)
                    n |= (((word >> 5) & 1) << 6) | (((word >> 3) & 3) << 7) | (((word >> 2) & 1) << 5)
                    if n:
                        return ins('addi', 2, 2, imm=signed(n, 10))
                elif imm6:
                    return ins('lui', rd, imm=imm6 << 12)
            if f3 == 4:
                mode = (word >> 10) & 3
                if mode == 2:
                    return ins('andi', rd_p, rd_p, imm=imm6)
                if not (word & 0x1000):
                    if mode == 3:
                        return ins(('sub', 'xor', 'or', 'and')[(word >> 5) & 3], rd_p, rd_p, rs2_p)
                    return ins('srai' if mode else 'srli', rd_p, rd_p, imm=low)
            if f3 in (6, 7):  # C.BEQZ / C.BNEZ
                n = (((word >> 12) & 1) << 8) | (((word >> 10) & 3) << 3)
                n |= (((word >> 5) & 3) << 6) | (((word >> 3) & 3) << 1) | (((word >> 2) & 1) << 5)
                return ins('beq' if f3 == 6 else 'bne', rs1=rd_p, imm=signed(n, 9))
        elif q == 2:
            if f3 == 0 and not (word & 0x1000):
                return ins('slli', rd, rd, imm=low)
            if f3 == 2 and rd:  # C.LWSP
                n = (((word >> 12) & 1) << 5) | (((word >> 4) & 7) << 2) | (((word >> 2) & 3) << 6)
                return ins('lw', rd, 2, imm=n)
            if f3 == 4:
                bit12 = (word >> 12) & 1
                if low:  # C.MV / C.ADD
                    return ins('add', rd, rd if bit12 else 0, low)
                if rd:  # C.JR / C.JALR. Excludes C.EBREAK and reserved C.JR x0.
                    return ins('jalr', bit12, rd)
            if f3 == 6:  # C.SWSP
                n = (((word >> 9) & 15) << 2) | (((word >> 7) & 3) << 6)
                return ins('store', rs1=2, rs2=low, imm=n)
    raise DecodeError(f'{pc:#010x}: unsupported RV32 instruction {word:#0{2 + 2 * size}x}')


def decode_block(pc: int, data: bytes) -> dict[int, Insn]:
    """Decode a complete instruction-only range, keyed by instruction start."""
    if pc & 1 or not (0 <= pc <= pc + len(data) <= U32):
        raise DecodeError(f'{pc:#x}: invalid instruction range')
    out = {}
    pos = 0
    while pos < len(data):
        here = pc + pos
        if len(data) - pos < 2:
            raise DecodeError(f'{here:#010x}: truncated instruction parcel')
        half = int.from_bytes(data[pos:pos + 2], 'little')
        if half & 31 == 31:
            raise DecodeError(f'{here:#010x}: unsupported instruction longer than 32 bits')
        size = 4 if half & 3 == 3 else 2
        if pos + size > len(data):
            raise DecodeError(f'{here:#010x}: truncated {size}-byte instruction')
        out[here] = _decode(here, int.from_bytes(data[pos:pos + size], 'little'), size)
        pos += size
    return out


def branch_taken(op: str, left: int, right: int) -> bool:
    if op == 'beq':
        return left == right
    if op == 'bne':
        return left != right
    if op in ('blt', 'bge'):
        left, right = signed(left, 32), signed(right, 32)
    if op in ('blt', 'bltu'):
        return left < right
    if op in ('bge', 'bgeu'):
        return left >= right
    raise ValueError(f'not a branch: {op}')


def known_result(i: Insn, left: int | None, right: int | None) -> int | None:
    """Constant transfer for integer operations; unknown for loads/M/A, etc."""
    op = i.op
    if op == 'lui':
        return i.imm & MASK
    if op == 'auipc':
        return (i.pc + i.imm) & MASK
    if op in ('addi', 'slti', 'sltiu', 'xori', 'ori', 'andi', 'slli', 'srli', 'srai'):
        op, right = ('sltu' if op == 'sltiu' else op[:-1]), i.imm & MASK
    if left is None or right is None:
        return None
    if op == 'add':
        return (left + right) & MASK
    if op == 'sub':
        return (left - right) & MASK
    if op == 'xor':
        return left ^ right
    if op == 'or':
        return left | right
    if op == 'and':
        return left & right
    if op == 'sll':
        return (left << (right & 31)) & MASK
    if op == 'srl':
        return left >> (right & 31)
    if op == 'sra':
        return (signed(left, 32) >> (right & 31)) & MASK
    if op in ('slt', 'sltu'):
        return int(branch_taken('blt' if op == 'slt' else 'bltu', left, right))
    return None
