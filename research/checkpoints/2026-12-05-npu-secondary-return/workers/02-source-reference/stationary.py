"""Verify the stationary secondary return offline (Python 3 standard library)."""

import argparse
import hashlib
import os
from pathlib import Path
from struct import Struct
import sys

CODE_BASE = 0x84000000
ENTRY, END = 0x84004D0E, 0x84004D80
SIZE = END - ENTRY
PARENT_SHA256 = "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a"

# s2:29-67 encoded independently of the assembler/linker. Each row is a
# CODE-relative instruction address and a 16- or 32-bit word in hex.
_ROWS = """
4d0e 1141
4d10 c422
4d12 842a
4d14 ba8fd517
4d18 e9450513
4d1c c606
4d1e 796010ef
4d22 7e018793
4d26 4394
4d28 7e418713
4d2c 7d81d783
4d30 4318
4d32 00179613
4d36 96b2
4d38 ba8fd617
4d3c 1d060613
4d40 4210
4d42 0705
4d44 00869023
4d48 0785
4d4a 07c2
4d4c 7ee1a223
4d50 83c1
4d52 c601
4d54 4e18
4d56 0705
4d58 ce18
4d5a 6711
4d5c 40e78733
4d60 00e03733
4d64 40e00733
4d68 4422
4d6a 40b2
4d6c 8ff9
4d6e 7cf19c23
4d72 ba8fd517
4d76 e3650513
4d7a 0141
4d7c 7a00106f
"""
_ROWS = tuple(
    (CODE_BASE + int(site, 16), int(word, 16).to_bytes(len(word) // 2, "little"))
    for site, word in (line.split() for line in _ROWS.strip().splitlines())
)
EXPECTED_BODY = b"".join(data for _, data in _ROWS)
BOUNDARIES = tuple((pc, len(data)) for pc, data in _ROWS)


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _walk(body, source):
    off = 0
    while off < len(body):
        pc = ENTRY + off
        _require(off + 2 <= len(body), f"{source}: truncated halfword at {pc:#010x}")
        half = int.from_bytes(body[off:off + 2], "little")
        _require(half & 0x1F != 0x1F, f"{source}: unsupported instruction width at {pc:#010x}")
        width = 4 if half & 3 == 3 else 2
        _require(off + width <= len(body), f"{source}: truncated instruction at {pc:#010x}")
        yield pc, width, int.from_bytes(body[off:off + width], "little")
        off += width


def _signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _jal(pc, word):
    if word & 0x7F != 0x6F:
        return None
    imm = ((word >> 31) << 20 | (word & 0xFF000) |
           ((word >> 20) & 1) << 11 | ((word >> 21) & 0x3FF) << 1)
    return (word >> 7) & 31, (pc + _signed(imm, 21)) & 0xFFFFFFFF


def _c_beqz(pc, word):
    if word & 0xE003 != 0xC001:
        return None
    imm = (((word >> 12) & 1) << 8 | ((word >> 5) & 3) << 6 |
           ((word >> 2) & 1) << 5 | ((word >> 10) & 3) << 3 |
           ((word >> 3) & 3) << 1)
    return 8 + ((word >> 7) & 7), (pc + _signed(imm, 9)) & 0xFFFFFFFF


def _auipc_addi(pc, upper, lower, rd):
    if (upper & 0xFFF != ((rd << 7) | 0x17) or
            lower & 0xFFFFF != ((rd << 15) | (rd << 7) | 0x13)):
        return None
    return (pc + (upper & 0xFFFFF000) + _signed(lower >> 20, 12)) & 0xFFFFFFFF


def verify_body(body, source="body"):
    """Raise ValueError unless this complete body matches the stationary reference."""
    def need(ok, message):
        _require(ok, f"{source}: {message}")

    need(len(body) == SIZE, f"body must be exactly {SIZE} bytes, got {len(body)}")
    decoded = tuple(_walk(body, source))
    need(tuple((pc, n) for pc, n, _ in decoded) == BOUNDARIES,
         "native instruction boundaries or widths differ")
    at = {pc: (n, word) for pc, n, word in decoded}
    call = 0x84004D1E
    need(_jal(call, at[call][1]) == (1, 0x840064B4) and call + at[call][0] == 0x84004D22,
         "acquire JAL must write ra = 0x84004d22 and target 0x840064b4")
    tail = END - 4
    need(_jal(tail, at[tail][1]) == (0, 0x8400651C),
         "release JAL tail must write no link and target 0x8400651c")
    skip = 0x84004D52
    need(_c_beqz(skip, at[skip][1]) == (12, 0x84004D5A),
         "optional stats branch must test a2 and skip to the native mask")
    for pc, rd, target in ((0x84004D14, 10, 0x3E901BA8),
                           (0x84004D38, 12, 0x3E901F08),
                           (0x84004D72, 10, 0x3E901BA8)):
        need(_auipc_addi(pc, at[pc][1], at[pc + 4][1], rd) == target,
             f"wrong PC-relative address pair at {pc:#010x}")

    # C.LUI, SUB, SLTU, NEG, *both* frame restores, C.AND, then cursor SH.
    mask = slice(0x84004D5A - ENTRY, 0x84004D72 - ENTRY)
    need(body[mask] == EXPECTED_BODY[mask], "native mask/restore/cursor order differs")
    if body != EXPECTED_BODY:
        off = next(i for i, (a, b) in enumerate(zip(body, EXPECTED_BODY)) if a != b)
        raise ValueError(f"{source}: full-body mismatch at {ENTRY + off:#010x}")


def body_from_parent(image):
    _require(hashlib.sha256(image).hexdigest() == PARENT_SHA256,
             "parent CODE: SHA-256 does not match the s1 pin")
    _require(len(image) >= END - CODE_BASE, "parent CODE: native body is not present")
    return image[ENTRY - CODE_BASE:END - CODE_BASE]


_ELF_HEADER = Struct("<16sHHIIIIIHHHHHH")
_PROGRAM_HEADER = Struct("<8I")


def body_from_elf(image):
    """Read the native VMA from a linked RV32 reference, not from byte search."""
    _require(len(image) >= _ELF_HEADER.size, "reference ELF: truncated header")
    ident, kind, machine, version, entry, phoff, _, _, ehsize, entsize, count, *_ = (
        _ELF_HEADER.unpack_from(image)
    )
    _require(ident[:7] == b"\x7fELF\x01\x01\x01" and (kind, machine, version) == (2, 243, 1),
             "reference ELF: expected little-endian ELF32 RISC-V executable")
    _require(entry == ENTRY, "reference ELF: wrong public entry")
    _require(ehsize == _ELF_HEADER.size and entsize == _PROGRAM_HEADER.size
             and 0 < count < 0xFFFF and phoff >= ehsize
             and phoff + count * entsize <= len(image),
             "reference ELF: invalid program-header table")
    hits = []
    for i in range(count):
        pt, off, va, _, filesz, memsz, flags, _ = _PROGRAM_HEADER.unpack_from(
            image, phoff + i * entsize
        )
        if pt != 1:  # PT_LOAD
            continue
        _require(filesz <= memsz and off + filesz <= len(image) and va + memsz <= 1 << 32,
                 "reference ELF: invalid PT_LOAD bounds")
        if memsz and va < END and ENTRY < va + memsz:
            hits.append((off, va, filesz, flags))
    _require(len(hits) == 1, "reference ELF: no unique PT_LOAD for the native range")
    off, va, filesz, flags = hits[0]
    delta = ENTRY - va
    _require(flags & 1 and 0 <= delta and delta + SIZE <= filesz,
             "reference ELF: native range is not fully file-backed and executable")
    return image[off + delta:off + delta + SIZE]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent-code", type=Path, default=os.getenv("W27_PARENT_CODE") or None,
                        help="local pinned CODE (default: W27_PARENT_CODE)")
    parser.add_argument("--reference-elf", type=Path, default=os.getenv("W27_REFERENCE_ELF") or None,
                        help="linked standalone reference (default: W27_REFERENCE_ELF)")
    args = parser.parse_args(argv)
    checked = ["s2 listing-derived oracle"]
    try:
        verify_body(EXPECTED_BODY, checked[0])
        for path, extract, label in (
            (args.parent_code, body_from_parent, "s1-pinned parent CODE"),
            (args.reference_elf, body_from_elf, "linked reference ELF"),
        ):
            if path is not None:
                verify_body(extract(path.read_bytes()), label)
                checked.append(label)
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"OK: [{ENTRY:#010x}, {END:#010x}), {SIZE} bytes, {len(BOUNDARIES)} instructions")
    print("Checked: " + ", ".join(checked))
    if len(checked) == 1:
        print("Listing-only check; no parent CODE or reference ELF compared.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
