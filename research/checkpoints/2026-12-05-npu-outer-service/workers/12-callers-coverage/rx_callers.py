"""Fixed-site RV32I/C reader for the two documented hart2 paths (s1:120–138).

No instruction is run, and no target or fallthrough is followed. An indirect
instruction has no target even if its link register and link value are known.
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
from types import MappingProxyType
from typing import Optional

BASE = 0x84000000
MASK = 0xFFFFFFFF
HART = 2
WORKER = 0x8400EC48
HART2_ENTRY = 0x8400EE0A
RX = 0x84009DA4
PREDECESSOR = 0x8400E87A

# Roles are fixed before reading an image. These are whole raw CODE pins, not
# hashes of convenient instruction slices or names from the input filenames.
CODE_SHA256 = MappingProxyType({
    "tx7": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "w22": "e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54",
    "retail": "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643",
    "publisher": "58deefd74ad32a6773f271649ba55783431b2a318dd6fe264c464e0419706360",
    "forward": "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac",
})
S1_ROLES = frozenset(("tx7", "w22", "retail"))
INDIRECT = frozenset(("jalr", "c.jr", "c.jalr"))
JUMPS = INDIRECT | {"jal", "c.jal", "c.j"}


class ValidationError(ValueError):
    """A pin, instruction, relation, or evidence schema failed validation."""


@dataclass(frozen=True)
class Insn:
    pc: int
    width: int
    op: str
    rd: Optional[int] = None
    rs1: Optional[int] = None
    rs2: Optional[int] = None
    imm: Optional[int] = None
    target: Optional[int] = None

    @property
    def link(self):
        if self.op in JUMPS and self.rd not in (None, 0):
            return (self.pc + self.width) & MASK
        return None

    def record(self):
        return {**asdict(self), "link": self.link}


def _signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _width(h, pc):
    if h & 3 != 3:
        return 2
    if h & 31 == 31:
        raise ValidationError(f"{pc:#010x}: instruction longer than 32 bits")
    return 4


def decode(raw: bytes, pc: int) -> Insn:
    """Decode just the needed encodings, with RV32 arithmetic and IALIGN=16."""
    if type(pc) is not int or not 0 <= pc < (1 << 32) or pc & 1:
        raise ValidationError("expected an even RV32 instruction address")
    if type(raw) is not bytes or len(raw) < 2:
        raise ValidationError(f"{pc:#010x}: short instruction")
    h = int.from_bytes(raw[:2], "little")
    size = _width(h, pc)
    if len(raw) < size or pc + size > (1 << 32):
        raise ValidationError(f"{pc:#010x}: truncated instruction")
    if size == 2:
        tag = h & 0xE003
        r = (h >> 7) & 31
        if tag in (0x2001, 0xA001):
            # CJ immediate bits 11|4|9:8|10|6|7|3:1|5 at bits 12..2.
            d = (((h >> 12) & 1) << 11 | ((h >> 11) & 1) << 4
                 | ((h >> 9) & 3) << 8 | ((h >> 8) & 1) << 10
                 | ((h >> 7) & 1) << 6 | ((h >> 6) & 1) << 7
                 | ((h >> 3) & 7) << 1 | ((h >> 2) & 1) << 5)
            rd = int(tag == 0x2001)
            return Insn(pc, size, "c.jal" if rd else "c.j", rd=rd,
                        target=(pc + _signed(d, 12)) & MASK)
        if tag == 0x4001 and r:
            d = ((h >> 12) & 1) << 5 | ((h >> 2) & 31)
            return Insn(pc, size, "c.li", rd=r, imm=_signed(d, 6))
        if h & 0xE07F == 0x8002 and r:
            rd = (h >> 12) & 1
            return Insn(pc, size, "c.jalr" if rd else "c.jr", rd=rd, rs1=r, imm=0)
    else:
        w = int.from_bytes(raw[:4], "little")
        op, rd, f3 = w & 127, (w >> 7) & 31, (w >> 12) & 7
        rs1, rs2 = (w >> 15) & 31, (w >> 20) & 31
        if op == 0x6F:
            d = ((w >> 31) << 20 | ((w >> 12) & 255) << 12
                 | ((w >> 20) & 1) << 11 | ((w >> 21) & 1023) << 1)
            return Insn(pc, size, "jal", rd=rd, target=(pc + _signed(d, 21)) & MASK)
        if op == 0x63 and f3 == 1:
            d = ((w >> 31) << 12 | ((w >> 7) & 1) << 11
                 | ((w >> 25) & 63) << 5 | ((w >> 8) & 15) << 1)
            return Insn(pc, size, "bne", rs1=rs1, rs2=rs2,
                        target=(pc + _signed(d, 13)) & MASK)
        imm = _signed(w >> 20, 12)
        if op == 0x13 and f3 == 0:
            return Insn(pc, size, "addi", rd=rd, rs1=rs1, imm=imm)
        if op == 0x67 and f3 == 0:
            return Insn(pc, size, "jalr", rd=rd, rs1=rs1, imm=imm)
    raise ValidationError(f"{pc:#010x}: unsupported instruction")


@dataclass(frozen=True)
class Path:
    band: int
    prior_pc: int
    rx_pc: int

    def expected(self):
        """Ordered documentary witness, not an executed instruction sequence."""
        p, r = self.prior_pc, self.rx_pc
        return (
            Insn(p - 4, 2, "c.li", rd=10, imm=self.band),
            Insn(p, 2, "c.jal", rd=1, target=PREDECESSOR),
            Insn(p + 2, 4, "bne", rs1=8, rs2=9, target=r - 6),
            Insn(r - 6, 4, "addi", rd=11, rs1=8, imm=-6),
            Insn(r - 2, 2, "c.li", rd=10, imm=self.band),
            Insn(r, 4, "jal", rd=1, target=RX),
        )


PATHS = (Path(0, 0x8400ED68, 0x8400EDD8), Path(1, 0x8400ED20, 0x8400ED8E))
S1_SETUP = Insn(0x8400ECBA, 2, "c.li", rd=9, imm=5)


def check_sites(read):
    """Check the exact 13 documented instruction starts using read(VA, size).

    This low-level function does not identify the input image. Use attest_code
    for pinned evidence. Only instruction bytes are read, not the e87a/RX targets
    or the undocumented halfword preceding each e87a call.
    """
    def take(addr, n):
        raw = read(addr, n)
        if type(raw) is not bytes or len(raw) != n:
            raise ValidationError(f"{addr:#010x}: short or invalid mapped read")
        return raw

    witnesses = {}
    for want in (S1_SETUP, *(i for path in PATHS for i in path.expected())):
        pc = want.pc
        raw = take(pc, 2)
        if _width(int.from_bytes(raw, "little"), pc) == 4:
            raw += take(pc + 2, 2)
        got = decode(raw, pc)
        if want.target is not None and got.op in INDIRECT:
            raise ValidationError(f"{pc:#010x}: unresolved indirect {got.op}; expected {want.op}")
        if got != want:
            raise ValidationError(f"{pc:#010x}: expected {want}, got {got}")
        witnesses[f"{pc:#010x}"] = raw.hex()
    return witnesses


def _raw_reader(code):
    if type(code) is not bytes or not 0 < len(code) <= (1 << 32) - BASE:
        raise ValidationError("expected an immutable, flat RV32 CODE byte string")

    def read(pc, size):
        offset = pc - BASE
        if not 0 <= offset <= offset + size <= len(code):
            raise ValidationError(f"{pc:#010x}: outside mapped CODE")
        return code[offset:offset + size]
    return read


def attest_code(role, code: bytes):
    """Authenticate a pre-existing CODE image by role, then check caller bytes."""
    if type(role) is not str or role not in CODE_SHA256:
        raise ValidationError("unknown CODE role")
    read = _raw_reader(code)
    digest = sha256(code).hexdigest()
    if digest != CODE_SHA256[role]:
        raise ValidationError(f"{role}: whole CODE SHA-256 mismatch ({digest})")
    return {"code_sha256": digest, "instruction_bytes_le": check_sites(read)}


def compare_caller_window(reference_role, reference: bytes, proposed: bytes):
    """Optional read-only preservation check against a pinned reference.

    The chosen VA interval includes both paths and their intervening bytes. It
    is not a claim about exact function boundaries. Equality transfers the
    static witness only, never a cold or callable run, to the proposed hash.
    """
    evidence = attest_code(reference_role, reference)
    n = HART2_ENTRY - WORKER
    original_window = _raw_reader(reference)(WORKER, n)
    proposed_window = _raw_reader(proposed)(WORKER, n)
    if proposed_window != original_window:
        raise ValidationError("documented caller window changed")
    return {
        "reference_role": reference_role,
        "reference_code_sha256": evidence["code_sha256"],
        "proposed_code_sha256": sha256(proposed).hexdigest(),
        "equal_window": [WORKER, HART2_ENTRY],  # half-open
        "window_sha256": sha256(original_window).hexdigest(),
        "instruction_bytes_le": evidence["instruction_bytes_le"],
    }
