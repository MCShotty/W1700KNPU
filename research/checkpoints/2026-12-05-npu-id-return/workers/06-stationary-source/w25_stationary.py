"""Static RV32IMAC checks of the W24 ordinary ID-put bytes (no execution)."""

import argparse
import hashlib
from pathlib import Path

ENTRY = 0x84004B96
SIZE = 0x80
_U32 = 0xFFFFFFFF

# s2: offsets from ENTRY, including the exclusive end. Not assembler output.
_BOUNDARIES = (
    0x00, 0x02, 0x04, 0x06, 0x0A, 0x0E, 0x10, 0x14, 0x18, 0x1C, 0x1E,
    0x22, 0x26, 0x28, 0x2A, 0x2C, 0x30, 0x34, 0x36, 0x3A, 0x3C, 0x3E,
    0x42, 0x46, 0x4A, 0x4E, 0x50, 0x52, 0x56, 0x5A, 0x5E, 0x62, 0x66,
    0x68, 0x6A, 0x6C, 0x6E, 0x70, 0x72, 0x76, 0x7A, 0x7C, 0x80,
)
_C_EVIDENCE = (
    (0x00, 0x1141),  # c.addi sp,-16
    (0x02, 0xC422),  # c.swsp s0,8(sp)
    (0x04, 0x842A),  # c.mv s0,a0
    (0x0E, 0xC606),  # c.swsp ra,12(sp)
    (0x1C, 0x439C),  # c.lw a5,0(a5) (capacity)
    (0x26, 0x420C),  # c.lw a1,0(a2) (table base)
    (0x34, 0x4210),  # c.lw a2,0(a2) (total)
    (0x3A, 0x0686),  # c.slli a3,1 (slot byte offset)
    (0x3C, 0x96AE),  # c.add a3,a1 (slot address)
    (0x4E, 0x418C),  # c.lw a1,0(a1) (stats pointer)
    (0x68, 0x45FC),  # c.lw a5,0x4c(a1)
    (0x6A, 0x0785),  # c.addi a5,1
    (0x6C, 0xC5FC),  # c.sw a5,0x4c(a1)
    (0x6E, 0x4422),  # c.lwsp s0,8(sp)
    (0x70, 0x40B2),  # c.lwsp ra,12(sp)
    (0x7A, 0x0141),  # c.addi sp,16
)


def walk(code):
    """Yield (PC, width, little-endian bits) using the RISC-V length prefix."""
    off = 0
    while off < len(code):
        pc = ENTRY + off
        if off + 2 > len(code):
            raise ValueError(f"{pc:#010x}: truncated instruction parcel")
        first = int.from_bytes(code[off:off + 2], "little")
        if first & 3 != 3:
            width = 2
        elif first & 0x1F == 0x1F:
            raise ValueError(f"{pc:#010x}: instruction longer than 32 bits")
        else:
            width = 4
        if off + width > len(code):
            raise ValueError(f"{pc:#010x}: truncated {width}-byte instruction")
        yield pc, width, int.from_bytes(code[off:off + width], "little")
        off += width


def _signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _i(word):
    # op, funct3, rd, rs1, signed immediate
    return (word & 0x7F, (word >> 12) & 7, (word >> 7) & 31,
            (word >> 15) & 31, _signed(word >> 20, 12))


def _s(word):
    # op, funct3, rs1, rs2, signed immediate
    imm = ((word >> 25) << 5) | ((word >> 7) & 31)
    return (word & 0x7F, (word >> 12) & 7, (word >> 15) & 31,
            (word >> 20) & 31, _signed(imm, 12))


def _jal(word, pc):
    imm = (((word >> 31) << 20) | (((word >> 12) & 0xFF) << 12)
           | (((word >> 20) & 1) << 11) | (((word >> 21) & 0x3FF) << 1))
    rd = (word >> 7) & 31
    return rd, (pc + _signed(imm, 21)) & _U32, ((pc + 4) & _U32 if rd else None)


def _cb_delta(half):
    imm = (((half & 0x1000) >> 4) | ((half & 0x0C00) >> 7)
           | ((half & 0x0060) << 1) | ((half & 0x0018) >> 2)
           | ((half & 0x0004) << 3))
    return _signed(imm, 9)


def verify(code):
    """Check all boundaries and selected operands at ENTRY; return walk records."""
    if len(code) != SIZE:
        raise ValueError("expected exactly 128 bytes of ID-put code")
    insns = tuple(walk(code))
    if tuple(pc - ENTRY for pc, _, _ in insns) + (len(code),) != _BOUNDARIES:
        raise ValueError("instruction boundaries do not match s2")
    words = {pc - ENTRY: bits for pc, _, bits in insns}

    def need(off, ok, evidence):
        if not ok:
            raise ValueError(f"{ENTRY + off:#010x}: expected {evidence}")

    for off, rd, target, link in (
        (0x10, 1, 0x840064B4, 0x84004BAA),
        (0x7C, 0, 0x8400651C, None),
    ):
        word = words[off]
        need(off, word & 0x7F == 0x6F and _jal(word, ENTRY + off) == (rd, target, link),
             f"jal x{rd} to {target:#010x} with the original link behavior")

    for off, fields, text in (
        (0x14, (0x03, 5, 13, 3, 0x7EC), "lhu a3,0x7ec(gp) at the acquire link"),
        (0x18, (0x13, 0, 15, 3, -0x7E8), "addi a5,gp,-0x7e8"),
        (0x22, (0x13, 0, 12, 3, 0x7DC), "addi a2,gp,0x7dc"),
    ):
        need(off, _i(words[off]) == fields, text)
    need(0x52, _s(words[0x52]) == (0x23, 1, 13, 8, 0), "sh s0,0(a3)")
    need(0x62, _s(words[0x62]) == (0x23, 1, 3, 14, 0x7EC), "sh a4,0x7ec(gp)")

    # Each low relocation is relative to its own AUIPC PC, not the low PC.
    for hi, reg, imm, addr, store in (
        (0x06, 10,  0x28, 0x3E901BC4, False),
        (0x2C, 12, -0x12, 0x3E901BB0, False),
        (0x42, 11, 0x330, 0x3E901F08, False),
        (0x5A, 15, -0x40, 0x3E901BB0, True),
        (0x72, 10, -0x44, 0x3E901BC4, False),
    ):
        upper, lower = words[hi], words[hi + 4]
        need(hi, upper >> 12 == 0xBA8FD and (upper & 0xFFF) == (reg << 7 | 0x17),
             f"auipc x{reg},0xba8fd")
        low = _s(lower) if store else _i(lower)
        want = (0x23, 2, reg, 13, imm) if store else (0x13, 0, reg, reg, imm)
        need(hi + 4, low == want, "original AUIPC consumer and signed low immediate")
        resolved = (ENTRY + hi + _signed(upper & 0xFFFFF000, 32) + low[-1]) & _U32
        need(hi, resolved == addr, f"PC-relative address {addr:#010x}")

    for off, half in _C_EVIDENCE:
        need(off, words[off] == half, f"compressed instruction {half:#06x}")
    branch = words[0x66]
    need(0x66, (branch & 0xE003) == 0xC001 and ((branch >> 7) & 7) == 3
         and ENTRY + 0x66 + _cb_delta(branch) == 0x84004C04,
         "c.beqz a1 to the epilogue at 0x84004c04")
    return insns


def pinned_slice(image, offset, expected_sha256):
    """Pin the whole local raw CODE image before extracting its put window."""
    if hashlib.sha256(image).hexdigest() != expected_sha256.lower():
        raise ValueError("W24 CODE SHA-256 mismatch")
    if not 0 <= offset <= len(image) - SIZE:
        raise ValueError("ID-put file offset is outside the W24 CODE image")
    return image[offset:offset + SIZE]


def compare_bytes(reference, assembled):
    """Require equality of the entire extracted and assembled sections."""
    if len(reference) != SIZE or len(assembled) != SIZE:
        raise ValueError("byte comparison requires two 128-byte slices")
    if reference != assembled:
        off = next(i for i in range(SIZE) if reference[i] != assembled[i])
        raise ValueError(f"{ENTRY + off:#010x}: byte mismatch: "
                         f"W24 {reference[off]:#04x}, assembled {assembled[off]:#04x}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="offline raw W24 CODE file")
    parser.add_argument("--offset", required=True, type=lambda s: int(s, 0),
                        help="trusted file offset for 0x84004b96 (decimal or 0xhex)")
    parser.add_argument("--sha256", required=True, help="trusted whole-CODE SHA-256 pin")
    parser.add_argument("--assembled", type=Path, help="optional raw assembled put section")
    args = parser.parse_args(argv)
    try:
        reference = pinned_slice(args.image.read_bytes(), args.offset, args.sha256)
        insns = verify(reference)
        if args.assembled is not None:
            compare_bytes(reference, args.assembled.read_bytes())
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(f"W24 {ENTRY:#010x}..{ENTRY + SIZE:#010x}: "
          f"{len(insns)} instruction boundaries and critical operands verified")
    if args.assembled is not None:
        print(f"All {SIZE} bytes identical to the assembled section")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
