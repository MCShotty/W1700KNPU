"""Offline structure and byte verification of the stationary 4e1c body.

This is a limited decoder and ELF reader, not an emulator or firmware tool.
"""

import argparse
from dataclasses import dataclass
from pathlib import Path
import struct
import sys

VMA = 0x84004E1C
END = 0x84004E76
SIZE = END - VMA
ACQUIRE = 0x840064B4
RELEASE = 0x8400651C
DESC_A = 0x3E901BA8
DESC_B = 0x3E901B9C
ABS_CURSOR = 0x3E901BA4
MAX_ELF_BYTES = 1 << 20
ELF_SECTION = ".text.reinit_reference"

ZERO, RA, SP, GP, A0, A3, A4, A5 = 0, 1, 2, 3, 10, 13, 14, 15
_MASK32 = (1 << 32) - 1


class CheckError(ValueError):
    """The supplied bytes or placement do not satisfy the reference contract."""


@dataclass(frozen=True)
class Instruction:
    pc: int
    size: int  # bytes
    op: str
    # x-register numbers; memory operands: (value or dest, base, displacement).
    # AUIPC uses the raw imm20; BNE and JAL use absolute destination VMAs.
    operands: tuple[int, ...]


@dataclass(frozen=True)
class Transfer:
    pc: int
    target: int
    argument: int
    link: int | None  # None for JAL x0, which leaves the restored ra intact.


@dataclass(frozen=True)
class ReinitReport:
    instructions: tuple[Instruction, ...]
    transfers: tuple[Transfer, ...]
    absolute_clear: int
    gp_clear_offset: int


# s2:28-54, with encodings derived from the listing, not from a linked ELF.
# Each row is (offset from VMA, little-endian bytes, mnemonic, operands).
_U = 0xBA8FD
_NATIVE = (
    (0x00, "4111",     "c.addi", (SP, -16)),
    (0x02, "17d58fba", "auipc",  (A0, _U)),
    (0x06, "1305a5d8", "addi",   (A0, A0, -0x276)),
    (0x0A, "06c6",     "c.swsp", (RA, SP, 12)),
    (0x0C, "ef10c068", "jal",    (RA, ACQUIRE)),
    (0x10, "17d58fba", "auipc",  (A0, _U)),
    (0x14, "130505d7", "addi",   (A0, A0, -0x290)),
    (0x18, "ef100068", "jal",    (RA, ACQUIRE)),
    (0x1C, "9387017e", "addi",   (A5, GP, 0x7E0)),
    (0x20, "9843",     "c.lw",   (A4, A5, 0)),
    (0x22, "9166",     "c.lui",  (A3, 4)),
    (0x24, "8147",     "c.li",   (A5, 0)),
    (0x26, "2310f700", "sh",     (A5, A4, 0)),
    (0x2A, "8507",     "c.addi", (A5, 1)),
    (0x2C, "0907",     "c.addi", (A4, 2)),
    (0x2E, "e39cd7fe", "bne",    (A5, A3, 0x84004E42)),
    (0x32, "17d58fba", "auipc",  (A0, _U)),
    (0x36, "1305a5d5", "addi",   (A0, A0, -0x2A6)),
    (0x3A, "97d78fba", "auipc",  (A5, _U)),
    (0x3E, "239707d4", "sh",     (ZERO, A5, -0x2B2)),
    (0x42, "239c017c", "sh",     (ZERO, GP, 0x7D8)),
    (0x46, "ef10a06b", "jal",    (RA, RELEASE)),
    (0x4A, "b240",     "c.lwsp", (RA, SP, 12)),
    (0x4C, "17d58fba", "auipc",  (A0, _U)),
    (0x50, "130545d3", "addi",   (A0, A0, -0x2CC)),
    (0x54, "4101",     "c.addi", (SP, 16)),
    (0x56, "6f10a06a", "jal",    (ZERO, RELEASE)),
)
EXPECTED_BYTES = bytes.fromhex(" ".join(row[1] for row in _NATIVE))
_SHAPE = tuple(Instruction(VMA + off, len(code) // 2, op, operands)
               for off, code, op, operands in _NATIVE)
_TRANSFERS = (
    Transfer(0x84004E28, ACQUIRE, DESC_A, 0x84004E2C),
    Transfer(0x84004E34, ACQUIRE, DESC_B, 0x84004E38),
    Transfer(0x84004E62, RELEASE, DESC_A, 0x84004E66),
    Transfer(0x84004E72, RELEASE, DESC_B, None),
)


def _signed(n: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (n ^ sign) - sign


def _rvc(h: int) -> tuple[str, tuple[int, ...]] | None:
    form = (h & 3, h >> 13)
    rd = (h >> 7) & 31
    imm = _signed((((h >> 12) & 1) << 5) | ((h >> 2) & 31), 6)
    if form == (1, 0) and rd and imm:
        return "c.addi", (rd, imm)
    if form == (1, 2) and rd:
        return "c.li", (rd, imm)
    if form == (1, 3) and rd not in (ZERO, SP) and imm:
        return "c.lui", (rd, imm)
    if form == (2, 6):
        disp = (((h >> 9) & 15) << 2) | (((h >> 7) & 3) << 6)
        return "c.swsp", ((h >> 2) & 31, SP, disp)
    if form == (2, 2) and rd:
        disp = (((h >> 12) & 1) << 5) | (((h >> 4) & 7) << 2) | (((h >> 2) & 3) << 6)
        return "c.lwsp", (rd, SP, disp)
    if form == (0, 2):
        disp = (((h >> 10) & 7) << 3) | (((h >> 6) & 1) << 2) | (((h >> 5) & 1) << 6)
        return "c.lw", (8 + ((h >> 2) & 7), 8 + ((h >> 7) & 7), disp)
    return None


def _rv32(w: int, pc: int) -> tuple[str, tuple[int, ...]] | None:
    opcode, rd, f3 = w & 127, (w >> 7) & 31, (w >> 12) & 7
    rs1, rs2 = (w >> 15) & 31, (w >> 20) & 31
    if opcode == 0x17:
        return "auipc", (rd, w >> 12)
    if opcode == 0x13 and f3 == 0:
        return "addi", (rd, rs1, _signed(w >> 20, 12))
    if opcode == 0x23 and f3 == 1:
        return "sh", (rs2, rs1, _signed(((w >> 25) << 5) | rd, 12))
    if opcode == 0x63 and f3 == 1:
        imm = ((w >> 31) << 12) | (((w >> 7) & 1) << 11)
        imm |= (((w >> 25) & 63) << 5) | (((w >> 8) & 15) << 1)
        return "bne", (rs1, rs2, (pc + _signed(imm, 13)) & _MASK32)
    if opcode == 0x6F:
        imm = ((w >> 31) << 20) | (((w >> 12) & 255) << 12)
        imm |= (((w >> 20) & 1) << 11) | (((w >> 21) & 1023) << 1)
        return "jal", (rd, (pc + _signed(imm, 21)) & _MASK32)
    return None


def _decode_at(body: bytes, off: int) -> Instruction:
    pc = VMA + off
    if off + 2 > len(body):
        raise CheckError(f"0x{pc:08x}: truncated instruction")
    h = int.from_bytes(body[off:off + 2], "little")
    if (h & 3) != 3:
        size, decoded = 2, _rvc(h)
    else:
        if (h & 31) == 31 or off + 4 > len(body):
            raise CheckError(f"0x{pc:08x}: unsupported width or truncated instruction")
        size = 4
        decoded = _rv32(int.from_bytes(body[off:off + 4], "little"), pc)
    if decoded is None:
        raise CheckError(f"0x{pc:08x}: unsupported {size * 8}-bit instruction")
    return Instruction(pc, size, *decoded)


def check_body(body: bytes, *, vma: int) -> ReinitReport:
    """Check exactly SIZE file bytes at a caller-specified original VMA."""
    if vma != VMA:
        raise CheckError(f"expected VMA 0x{VMA:08x}, got 0x{vma:08x}")
    if len(body) != SIZE:
        raise CheckError(f"expected {SIZE} body bytes, got {len(body)}")
    instructions = []
    off = 0
    for want in _SHAPE:
        insn = _decode_at(body, off)
        if insn != want:
            raise CheckError(f"0x{insn.pc:08x}: expected {want.size * 8}-bit "
                             f"{want.op}{want.operands}, got {insn.size * 8}-bit "
                             f"{insn.op}{insn.operands}")
        instructions.append(insn)
        off += insn.size
    if off != SIZE:
        raise CheckError("instruction coverage does not end at 0x84004e76")
    if body != EXPECTED_BYTES:
        for i, (got, want) in enumerate(zip(body, EXPECTED_BYTES)):
            if got != want:
                raise CheckError(f"byte mismatch at 0x{VMA + i:08x}: {got:02x} != {want:02x}")
        raise CheckError("byte oracle length mismatch")

    at = {insn.pc - VMA: insn for insn in instructions}

    def pcrel(off: int) -> int:
        hi, lo = at[off], at[off + 4]
        return (hi.pc + (hi.operands[-1] << 12) + lo.operands[-1]) & _MASK32

    transfers = []
    for anchor, jal_off in ((0x02, 0x0C), (0x10, 0x18), (0x32, 0x46), (0x4C, 0x56)):
        insn = at[jal_off]
        rd, target = insn.operands
        transfers.append(Transfer(insn.pc, target, pcrel(anchor),
                                  insn.pc + insn.size if rd != ZERO else None))
    transfers = tuple(transfers)
    if transfers != _TRANSFERS:
        raise CheckError("descriptor, transfer target, order, or link mismatch")
    absolute_clear, gp_clear = pcrel(0x3A), at[0x42].operands[-1]
    if (absolute_clear, gp_clear) != (ABS_CURSOR, 0x7D8):
        raise CheckError("cursor clear address mismatch")
    return ReinitReport(tuple(instructions), transfers, absolute_clear, gp_clear)


_EHDR = struct.Struct("<16sHHIIIII6H")
_PHDR = struct.Struct("<8I")
_SHDR = struct.Struct("<10I")


def _span(image: bytes, off: int, size: int, what: str) -> None:
    if not 0 <= off <= len(image) or not 0 <= size <= len(image) - off:
        raise CheckError(f"{what} is outside the file")


def extract_elf_body(image: bytes) -> bytes:
    """Extract the fixed reference section from a bounded, standalone ELF32.

    Checks section placement and its file-backed RX PT_LOAD mapping; does not
    act as a general ELF validator or follow any referenced address.
    """
    if len(image) > MAX_ELF_BYTES:
        raise CheckError(f"ELF exceeds the {MAX_ELF_BYTES}-byte limit")
    _span(image, 0, _EHDR.size, "ELF header")
    (ident, kind, machine, version, entry, phoff, shoff, flags, ehsize,
     phentsize, phnum, shentsize, shnum, strndx) = _EHDR.unpack_from(image)
    if ident[:7] != b"\x7fELF\x01\x01\x01" or (kind, machine, version) != (2, 243, 1):
        raise CheckError("expected a little-endian ELF32 RISC-V executable")
    if (flags & 0xF) != 1:
        raise CheckError("expected ILP32 soft-float ELF flags with RVC")
    if entry != VMA:
        raise CheckError(f"expected ELF entry marker at 0x{VMA:08x}")
    if (ehsize, phentsize, shentsize) != (_EHDR.size, _PHDR.size, _SHDR.size):
        raise CheckError("unexpected ELF header/table entry sizes")
    if not (1 <= phnum <= 64 and 2 <= shnum <= 256 and 0 < strndx < shnum):
        raise CheckError("unsupported ELF table count or string-table index")
    if min(phoff, shoff) < _EHDR.size:
        raise CheckError("ELF table starts inside the file header")
    _span(image, phoff, phnum * phentsize, "program header table")
    _span(image, shoff, shnum * shentsize, "section header table")

    sections = [_SHDR.unpack_from(image, shoff + i * shentsize) for i in range(shnum)]
    names_hdr = sections[strndx]
    names_off, names_size = names_hdr[4:6]
    if names_hdr[1] != 3:
        raise CheckError("section names must be in a string table")
    _span(image, names_off, names_size, "section names")
    names = image[names_off:names_off + names_size]
    if not names.startswith(b"\0") or not names.endswith(b"\0"):
        raise CheckError("invalid section name string table")
    matches = []
    key = ELF_SECTION.encode("ascii") + b"\0"
    for sh in sections:
        if sh[0] >= len(names):
            raise CheckError("section name offset is out of bounds")
        if names.startswith(key, sh[0]):
            matches.append(sh)
    if len(matches) != 1:
        raise CheckError(f"expected one {ELF_SECTION} section")
    _, kind, flags, addr, body_off, size, *_ = matches[0]
    if (kind, flags & 7, addr, size) != (1, 6, VMA, SIZE):
        raise CheckError("wrong section type, permissions, VMA, or size")
    _span(image, body_off, SIZE, "reference section")

    loads = []
    for i in range(phnum):
        kind, off, addr, _, filesz, memsz, flags, align = _PHDR.unpack_from(
            image, phoff + i * phentsize)
        if kind != 1:  # PT_LOAD
            continue
        if filesz > memsz or addr + memsz > 1 << 32:
            raise CheckError("invalid PT_LOAD extent")
        if align > 1 and (align & (align - 1) or (addr - off) % align):
            raise CheckError("invalid PT_LOAD alignment")
        _span(image, off, filesz, "PT_LOAD bytes")
        if memsz and addr < END and VMA < addr + memsz:
            loads.append((off, addr, filesz, flags))
    if len(loads) != 1:
        raise CheckError("expected one PT_LOAD intersecting the body")
    off, addr, filesz, flags = loads[0]
    delta = VMA - addr
    if (flags & 7) != 5 or delta < 0 or delta + SIZE > filesz or off + delta != body_off:
        raise CheckError("reference section is not backed by matching RX PT_LOAD bytes")
    return image[body_off:body_off + SIZE]


def check_elf(image: bytes) -> ReinitReport:
    """Verify structure and every byte at the required ELF VMA."""
    return check_body(extract_elf_body(image), vma=VMA)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("elf", type=Path, help="locally linked reference ELF (regular file)")
    args = parser.parse_args(argv)
    try:
        if not args.elf.is_file():
            raise CheckError("expected a local regular ELF file")
        with args.elf.open("rb") as f:
            report = check_elf(f.read(MAX_ELF_BYTES + 1))
    except (OSError, CheckError) as exc:
        print(f"w26_reinit: {exc}", file=sys.stderr)
        return 1
    print(f"Match: {SIZE} bytes, {len(report.instructions)} instructions "
          f"at [0x{VMA:08x}, 0x{END:08x}).")
    for t in report.transfers:
        link = "no link (tail)" if t.link is None else f"ra=0x{t.link:08x}"
        print(f"  0x{t.pc:08x} -> 0x{t.target:08x}, a0=0x{t.argument:08x}, {link}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
