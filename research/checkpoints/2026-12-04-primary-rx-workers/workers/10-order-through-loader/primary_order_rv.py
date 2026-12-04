"""Small RV32/RVC decoder for the primary RX instruction-preservation audit.

Only the forms the audit needs are decoded. 'other' is not an opcode validity
check. Instruction boundaries come from the 16/32-bit length prefix, starting
at caller-supplied PCs; this module never searches for a signature.
"""
from dataclasses import dataclass


CODE_BASE = 0x84000000


class AuditError(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise AuditError(message)


def bits(w, lo, n=1):
    return (w >> lo) & ((1 << n) - 1)


def signed(w, n):
    sign = 1 << (n - 1)
    return (w ^ sign) - sign


@dataclass(frozen=True)
class Insn:
    pc: int
    size: int
    word: int
    op: str
    args: tuple[int, ...]

    @property
    def end(self):
        return self.pc + self.size

    @property
    def barrier(self):
        # Also reject FENCE.I and unrecognized MISC-MEM in no-barrier spans.
        return self.size == 4 and (self.word & 0x7f) == 0x0f

    @property
    def control(self):
        return self.op in {"jal", "jalr", "branch", "system", "c.j", "c.jal",
                           "c.jr", "c.jalr", "c.beqz", "c.bnez", "c.ebreak"}

    def hexword(self):
        return f"0x{self.word:0{2 * self.size}x}"


def _standard(pc, w):
    opc, rd, f3 = bits(w, 0, 7), bits(w, 7, 5), bits(w, 12, 3)
    rs1, rs2 = bits(w, 15, 5), bits(w, 20, 5)
    if opc == 0x6f:  # J immediate is not a contiguous field.
        imm = (bits(w, 31) << 20 | bits(w, 12, 8) << 12 |
               bits(w, 20) << 11 | bits(w, 21, 10) << 1)
        return "jal", (rd, (pc + signed(imm, 21)) & 0xffffffff)
    if opc == 0x63:
        imm = (bits(w, 31) << 12 | bits(w, 7) << 11 |
               bits(w, 25, 6) << 5 | bits(w, 8, 4) << 1)
        return "branch", (f3, rs1, rs2, (pc + signed(imm, 13)) & 0xffffffff)
    if opc == 0x67:
        return "jalr", (rd, rs1, signed(bits(w, 20, 12), 12))
    if opc == 0x73:
        return "system", ()
    if opc == 0x0f:
        if f3 == 0:
            return "fence", (bits(w, 28, 4), bits(w, 24, 4), bits(w, 20, 4), rs1, rd)
        return "misc-mem", (f3,)
    if opc == 0x23:
        off = signed(bits(w, 25, 7) << 5 | bits(w, 7, 5), 12)
        return {0: "sb", 1: "sh", 2: "sw"}.get(f3, "other-store"), (rs2, rs1, off)
    if opc == 0x03:
        return {0: "lb", 1: "lh", 2: "lw", 4: "lbu", 5: "lhu"}.get(f3, "other-load"), (
            rd, rs1, signed(bits(w, 20, 12), 12))
    return "other", ()


def _compressed(pc, w):
    q, f3 = bits(w, 0, 2), bits(w, 13, 3)
    rd, rs2 = bits(w, 7, 5), bits(w, 2, 5)
    ci = signed(bits(w, 12) << 5 | rs2, 6)
    if q == 0 and f3 in (2, 6):
        off = bits(w, 5) << 6 | bits(w, 10, 3) << 3 | bits(w, 6) << 2
        return ("c.lw" if f3 == 2 else "c.sw"), (8 + bits(w, 2, 3), 8 + bits(w, 7, 3), off)
    if q == 1:
        if f3 == 0:
            return "c.addi", (rd, ci)
        if f3 == 2:
            return "c.li", (rd, ci)
        if f3 == 3 and rd == 2:
            imm = (bits(w, 12) << 9 | bits(w, 3, 2) << 7 | bits(w, 5) << 6 |
                   bits(w, 2) << 5 | bits(w, 6) << 4)
            return "c.addi16sp", (2, signed(imm, 10))
        if f3 in (1, 5):
            imm = (bits(w, 12) << 11 | bits(w, 8) << 10 | bits(w, 9, 2) << 8 |
                   bits(w, 6) << 7 | bits(w, 7) << 6 | bits(w, 2) << 5 |
                   bits(w, 11) << 4 | bits(w, 3, 3) << 1)
            return ("c.jal" if f3 == 1 else "c.j"), ((pc + signed(imm, 12)) & 0xffffffff,)
        if f3 in (6, 7):
            imm = (bits(w, 12) << 8 | bits(w, 5, 2) << 6 | bits(w, 2) << 5 |
                   bits(w, 10, 2) << 3 | bits(w, 3, 2) << 1)
            return ("c.beqz" if f3 == 6 else "c.bnez"), (
                8 + bits(w, 7, 3), (pc + signed(imm, 9)) & 0xffffffff)
    if q == 2:
        if f3 == 2:
            off = bits(w, 2, 2) << 6 | bits(w, 12) << 5 | bits(w, 4, 3) << 2
            return "c.lwsp", (rd, 2, off)
        if f3 == 6:
            off = bits(w, 7, 2) << 6 | bits(w, 9, 4) << 2
            return "c.swsp", (rs2, 2, off)
        if f3 == 4:
            link = bits(w, 12)
            if rs2 == 0:
                if link and rd == 0:
                    return "c.ebreak", ()
                return ("c.jalr" if link else "c.jr"), (rd,)
            return ("c.add" if link else "c.mv"), (rd, rs2)
    return "other", ()


@dataclass(frozen=True)
class Image:
    code: bytes
    base: int = CODE_BASE

    def read(self, pc, n):
        off = pc - self.base
        need(n >= 0 and 0 <= off <= len(self.code) - n,
             f"0x{pc:08x}: extent {n} outside CODE")
        return self.code[off:off + n]

    def at(self, pc):
        need(pc % 2 == 0, f"0x{pc:08x}: unaligned RV32C PC")
        w = int.from_bytes(self.read(pc, 2), "little")
        if w & 3 != 3:
            return Insn(pc, 2, w, *_compressed(pc, w))
        need(w & 0x1f != 0x1f, f"0x{pc:08x}: unsupported long instruction")
        w = int.from_bytes(self.read(pc, 4), "little")
        return Insn(pc, 4, w, *_standard(pc, w))

    def walk(self, start, end):
        self.read(start, end - start)
        while start < end:
            insn = self.at(start)
            need(insn.end <= end, f"0x{start:08x}: instruction crosses span end 0x{end:08x}")
            yield insn
            start = insn.end
