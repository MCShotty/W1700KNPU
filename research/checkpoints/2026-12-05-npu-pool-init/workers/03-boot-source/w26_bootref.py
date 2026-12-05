#!/usr/bin/env python3
"""Offline exact-byte verifier for the W26 stationary boot reference (Python 3.10+)."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
from itertools import zip_longest
import json
import os
import stat
from struct import Struct
import sys

START, RET, END = 0x84004E76, 0x84004F48, 0x84004F4A
SIZE = END - START
GETTER, DELAY = 0x84005200, 0x8400420A
SECTION = b".text.boot_reference"
CODE_BASE = 0x84000000
MAX_INPUT = 16 * 1024 * 1024  # Tool policy, not a claim about native CODE size.
NATIVE_PINS = {  # s4 lines 16–26: hashes of complete raw CODE, not of this span.
    "production": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "w20": "9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e",
    "retail": "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643",
}

# Little-endian witness encoded independently of boot_reference.S from s2's
# PCs and operands. Group labels are native PCs (low 16 bits), not offsets.
# s2 prints RET as a mnemonic alias: the final 82 80 is the c.jr ra inference.
REFERENCE = bytes.fromhex(
    # 4e76
    "f147 17d78fba 2322f7d2 97d78fba 23a007d2 "
    # 4e88
    "f547 17d78fba 232ff7d0 97d78fba 23ad07d0 "
    # 4e9a
    "cd47 17d78fba 232ef7d0 97d78fba 23ac07d0 "
    # 4eac
    "d147 4111 1305a008 17d78fba 2328f7d0 06c6 97d78fba 23a507d0 22c4 "
    # 4ec8
    "252e 23a0a17e 8147 1167 "
    # 4ed2
    "2310f500 8507 0905 e39ce7fe "
    # 4ede
    "4945 97d78fba 239207cc 239c017c 112e "
    # 4eee
    "23aea17c 8147 1d67 "
    # 4ef6
    "2310f500 8507 0905 e39ce7fe "
    # 4f02
    "17f48fba 1304a479 1c40 99e7 "
    # 4f0e
    "13054006 eff08faf 1c40 fddb "
    # 4f1a
    "3967 3e97 23900700 8907 e31df7fe "
    # 4f28
    "7545 d92c b240 2244 "
    # 4f30
    "97d78fba 23a8a7c8 97d78fba 239e07c6 2396017e "
    # 4f44
    "0145 4101 8280"
)


class VerifyError(ValueError):
    """Input did not meet this reference's contract."""


def _need(ok, message):
    if not ok:
        raise VerifyError(message)


def _pc(value):
    return None if value is None else f"0x{value:08x}"


def _signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


@dataclass(frozen=True)
class Transfer:
    pc: int
    op: str
    target: int | None
    registers: tuple[int, ...]
    link: int | None = None


# Control evidence from s2, separate from the encoded witness. Registers are
# x numbers: ra for calls/return, comparison operands in instruction order.
FLOW = (
    Transfer(0x84004EC8, "c.jal", GETTER, (1,), 0x84004ECA),
    Transfer(0x84004EDA, "bne", 0x84004ED2, (15, 14)),
    Transfer(0x84004EEC, "c.jal", GETTER, (1,), 0x84004EEE),
    Transfer(0x84004EFE, "bne", 0x84004EF6, (15, 14)),
    Transfer(0x84004F0C, "c.bnez", 0x84004F1A, (15,)),
    Transfer(0x84004F12, "jal", DELAY, (1,), 0x84004F16),
    Transfer(0x84004F18, "c.beqz", 0x84004F0E, (15,)),
    Transfer(0x84004F24, "bne", 0x84004F1E, (14, 15)),
    Transfer(0x84004F2A, "c.jal", GETTER, (1,), 0x84004F2C),
    Transfer(0x84004F48, "c.jr", None, (1,)),
)


def _transfer(pc, w, width):
    if width == 2:
        quadrant, kind = w & 3, w >> 13
        if quadrant == 1 and kind in (1, 5):
            imm = (((w >> 12 & 1) << 11) | ((w >> 11 & 1) << 4)
                   | ((w >> 9 & 3) << 8) | ((w >> 8 & 1) << 10)
                   | ((w >> 7 & 1) << 6) | ((w >> 6 & 1) << 7)
                   | ((w >> 3 & 7) << 1) | ((w >> 2 & 1) << 5))
            target = pc + _signed(imm, 12)
            return (Transfer(pc, "c.jal", target, (1,), pc + 2) if kind == 1
                    else Transfer(pc, "c.j", target, ()))
        if quadrant == 1 and kind in (6, 7):
            imm = (((w >> 12 & 1) << 8) | ((w >> 10 & 3) << 3)
                   | ((w >> 5 & 3) << 6) | ((w >> 3 & 3) << 1)
                   | ((w >> 2 & 1) << 5))
            return Transfer(pc, "c.beqz" if kind == 6 else "c.bnez",
                            pc + _signed(imm, 9), (8 + (w >> 7 & 7),))
        if quadrant == 2 and kind == 4 and not (w >> 2 & 31):
            reg = (w >> 7 & 31,)
            return (Transfer(pc, "c.jalr", None, reg, pc + 2) if w & 0x1000
                    else Transfer(pc, "c.jr", None, reg))
        return None

    op, rd, rs1 = w & 0x7F, w >> 7 & 31, w >> 15 & 31
    if op == 0x6F:
        imm = (((w >> 31) << 20) | ((w >> 12 & 0xFF) << 12)
               | ((w >> 20 & 1) << 11) | ((w >> 21 & 0x3FF) << 1))
        return Transfer(pc, "jal", pc + _signed(imm, 21), (rd,), pc + 4 if rd else None)
    if op == 0x63:
        imm = (((w >> 31) << 12) | ((w >> 7 & 1) << 11)
               | ((w >> 25 & 63) << 5) | ((w >> 8 & 15) << 1))
        kind = w >> 12 & 7
        return Transfer(pc, "bne" if kind == 1 else f"branch/{kind}",
                        pc + _signed(imm, 13), (rs1, w >> 20 & 31))
    if op == 0x67:
        return Transfer(pc, "jalr", None, (rd, rs1), pc + 4 if rd else None)
    return None


def audit_layout(section: bytes) -> tuple[Transfer, ...]:
    """Check the static widths and jump/branch/return topology at START.

    Deliberately weaker than verify_section; not a decoder for non-control
    instructions and not a behavioral check.
    """
    _need(type(section) is bytes and len(section) == SIZE, f"layout needs exactly {SIZE} bytes")
    offset, widths, transfers = 0, {}, []
    while offset < SIZE:
        pc = START + offset
        half = int.from_bytes(section[offset:offset + 2], "little")
        _need(half & 0x1F != 0x1F, f"unsupported instruction width at {_pc(pc)}")
        width = 4 if half & 3 == 3 else 2
        _need(offset + width <= SIZE, f"truncated instruction at {_pc(pc)}")
        word = int.from_bytes(section[offset:offset + width], "little")
        widths[pc] = width
        transfer = _transfer(pc, word, width)
        if transfer is not None:
            transfers.append(transfer)
        offset += width
    _need(len(widths) == 69 and widths.get(RET) == 2, "wrong instruction count or RET width")
    for got, want in zip_longest(transfers, FLOW):
        _need(got == want, f"control transfer differs: {got!r}, expected {want!r}")
    for t in transfers:
        if t.target not in (None, GETTER, DELAY):
            _need(t.target in widths, f"branch target {_pc(t.target)} is not an instruction start")
        if t.link is not None:
            _need(t.link in widths, f"link {_pc(t.link)} is not an instruction start")
    return tuple(transfers)


def verify_section(section: bytes, *, label="section") -> tuple[Transfer, ...]:
    """Require byte equality of the entire span, including the RET and no tail."""
    _need(type(section) is bytes, f"{label}: expected bytes")
    if section != REFERENCE:
        at = next((i for i, (a, b) in enumerate(zip(section, REFERENCE)) if a != b),
                  min(len(section), len(REFERENCE)))
        got = f"{section[at]:02x}" if at < len(section) else "<end>"
        want = f"{REFERENCE[at]:02x}" if at < len(REFERENCE) else "<end>"
        raise VerifyError(f"{label}: first difference at {_pc(START + at)} (+0x{at:x}): "
                          f"expected {want}, got {got} (sizes {len(REFERENCE)}, {len(section)})")
    return audit_layout(section)


_EHDR = Struct("<16sHHIIIIIHHHHHH")
_SHDR = Struct("<10I")


def _slice(blob, offset, length, label):
    _need(0 <= offset <= len(blob) and 0 <= length <= len(blob) - offset,
          f"ELF: {label} is outside the file")
    return blob[offset:offset + length]


def section_from_elf(blob: bytes) -> bytes:
    """Extract the named section from a final little-endian RV32 ELF at START.

    Section-table reader only: no loading, symbol execution, or relocation.
    """
    _need(type(blob) is bytes and _EHDR.size <= len(blob) <= MAX_INPUT,
          "ELF: missing header or input exceeds limit")
    _need(blob[:7] == b"\x7fELF\x01\x01\x01", "ELF: expected little-endian ELF32 v1")
    (_, kind, machine, version, entry, _, shoff, flags, ehsize, _, _,
     shentsize, shnum, shstr) = _EHDR.unpack_from(blob)
    _need((kind, machine, version) == (2, 243, 1), "ELF: expected linked RISC-V ET_EXEC")
    _need(entry == START, f"ELF: wrong entry, got {_pc(entry)}")
    _need(flags & 0xF == 1, "ELF: expected RVC, soft-float, full integer registers")
    _need(ehsize == _EHDR.size and shentsize == _SHDR.size and 0 < shstr < shnum <= 4096,
          "ELF: unsupported section table")
    _need(shoff >= ehsize and shoff % 4 == 0 and shnum * shentsize <= len(blob) - shoff,
          "ELF: section table is outside the file or misaligned")
    headers = [_SHDR.unpack_from(blob, shoff + i * shentsize) for i in range(shnum)]
    strings = headers[shstr]
    _need(strings[1] == 3, "ELF: invalid section-name table type")
    names = _slice(blob, strings[4], strings[5], "section-name table")
    _need(names.startswith(b"\0") and names.endswith(b"\0"), "ELF: invalid section names")
    matches = []
    for i, h in enumerate(headers[1:], 1):
        _need(h[0] < len(names), "ELF: section name out of range")
        if names.startswith(SECTION + b"\0", h[0]):
            matches.append((i, h))
    _need(len(matches) == 1, "ELF: expected exactly one .text.boot_reference")
    idx, (_, typ, sflags, addr, off, size, _, _, align, _) = matches[0]
    _need(typ == 1 and (sflags & 0x807) == 6, "ELF: boot section must be plain read-only code")
    _need(addr == START, f"ELF: wrong section VMA, got {_pc(addr)}")
    _need(align in (0, 1, 2) and off >= ehsize and (align != 2 or off % 2 == 0),
          "ELF: bad section alignment or offset")
    _need(not any(h[1] in (4, 9) and h[7] == idx and h[5] for h in headers),
          "ELF: unexpected relocation section for boot code")
    return _slice(blob, off, size, "boot section")


def native_section(role: str, code: bytes) -> bytes:
    """Pin complete raw CODE first, then extract by the s4 raw CODE base."""
    _need(role in NATIVE_PINS, f"unknown native CODE role {role!r}")
    _need(type(code) is bytes and GETTER + 2 - CODE_BASE <= len(code) <= MAX_INPUT,
          "native CODE must be a full bounded raw image, not an ELF or section")
    digest = sha256(code).hexdigest()
    _need(digest == NATIVE_PINS[role], f"{role} raw CODE SHA-256 {digest}, expected {NATIVE_PINS[role]}")
    return code[START - CODE_BASE:END - CODE_BASE]


def _read(path, limit=MAX_INPUT):
    _need(stat.S_ISREG(os.stat(path).st_mode), f"{path}: not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        info = os.fstat(f.fileno())
        _need(stat.S_ISREG(info.st_mode) and info.st_size <= limit,
              f"{path}: not a regular file or larger than {limit} bytes")
        blob = f.read(info.st_size + 1)
    _need(len(blob) == info.st_size, f"{path}: size changed during read")
    return blob


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    form = parser.add_mutually_exclusive_group()
    form.add_argument("--elf", help="check section bytes, section VMA and ELF entry")
    form.add_argument("--section", help="check bytes of the already extracted section (no VMA metadata)")
    parser.add_argument("--native-code", nargs=2, metavar=("ROLE", "FILE"),
                        help="optional pinned raw CODE comparison: production, w20 or retail")
    args = parser.parse_args(argv)
    try:
        flow = audit_layout(REFERENCE)
        candidate = native = None
        if args.elf is not None:
            candidate = section_from_elf(_read(args.elf))
            verify_section(candidate, label="linked ELF section")
        elif args.section is not None:
            candidate = _read(args.section, SIZE + 1)
            verify_section(candidate, label="raw section")
        role = None
        if args.native_code is not None:
            role, path = args.native_code
            _need(role in NATIVE_PINS, f"unknown native CODE role {role!r}")
            native = native_section(role, _read(path))
            verify_section(native, label=f"pinned {role} native span vs s2 witness")
    except (OSError, VerifyError) as exc:
        print(f"check failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps({
        "witness": {"basis": "s2 encodings inferred from listing", "start": _pc(START),
                    "ret_pc": _pc(RET), "end_exclusive": _pc(END), "size": SIZE,
                    "sha256": sha256(REFERENCE).hexdigest()},
        "control": [{"pc": _pc(t.pc), "op": t.op, "target": _pc(t.target),
                     "x_registers": t.registers, "link": _pc(t.link)} for t in flow],
        "candidate": None if candidate is None else {
            "format": "elf" if args.elf is not None else "section",
            "exact_to_witness": True, "vma_checked": args.elf is not None},
        "native": None if native is None else {"role": role, "exact_to_witness": True},
        "candidate_exact_to_pinned_native": (None if candidate is None or native is None
                                              else candidate == native),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
