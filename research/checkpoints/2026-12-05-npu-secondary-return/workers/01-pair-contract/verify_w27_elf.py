#!/usr/bin/env python3
"""Read-only W27 section-to-CODE contract. validate() takes immutable bytes.

CLI: verify_w27_elf.py [elf parent child], or set W27_ELF, W27_PARENT_CODE
and W27_CHILD_CODE. This is not a loader or a C-body behavior check.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
from struct import Struct, unpack, unpack_from

BASE = 0x84000000
HOOK, NEXT, MASK, POP = 0x84004D22, 0x84004D26, 0x84004D5A, 0x84004D80
SELECT, BODY, CEILING = 0x84059800, 0x8405981C, 0x84059C00
ORIGINAL = 0x7E018793  # LE 93 87 01 7e: addi a5,gp,0x7e0
PARENT_SHA256 = "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a"
# W27's evidence pins geometry, not section-name spellings.
PINS = {HOOK: ("hook", 4, 4), SELECT: ("selector", 28, 28),
        BODY: ("body", 2, CEILING - BODY)}
EH, SH = Struct("<16sHHIIIIIHHHHHH"), Struct("<10I")


class ValidationError(ValueError):
    """An input does not satisfy the W27 offline contract."""


def _require(ok, message):
    if not ok:
        raise ValidationError(message)


def _sections(elf):
    _require(len(elf) >= EH.size and elf[:7] == b"\x7fELF\x01\x01\x01",
             "expected little-endian ELF32 v1")
    (_, kind, machine, version, _, phoff, shoff, _, ehsize, phsize, phnum,
     shsize, shnum, shstr) = EH.unpack_from(elf)
    _require((kind, machine, version, ehsize, shsize) == (2, 243, 1, EH.size, SH.size),
             "expected linked RISC-V ELF32 executable with standard headers")
    _require(0 < shstr < shnum < 0xFF00, "invalid or extended ELF section indices")
    shend = shoff + shnum * SH.size
    _require(EH.size <= shoff and shend <= len(elf), "ELF section header table out of bounds")
    ranges = [(0, EH.size), (shoff, shend)]
    if phnum:
        phend = phoff + phnum * phsize
        _require(phnum != 0xFFFF and phsize == 32 and EH.size <= phoff
                 and phend <= len(elf), "ELF program header table out of bounds")
        ranges.append((phoff, phend))
    else:
        _require(phoff == 0, "unexpected ELF program header offset")

    rows = [SH.unpack_from(elf, shoff + i * SH.size) for i in range(shnum)]
    _require(rows[0] == (0,) * 10, "invalid null ELF section")
    _, typ, flags, _, off, size, _, _, _, _ = rows[shstr]
    _require(typ == 3 and flags == 0 and off + size <= len(elf), "invalid ELF section name table")
    names = elf[off:off + size]
    _require(names.startswith(b"\0") and names.endswith(b"\0"), "invalid ELF section name table")

    sections, seen_names = {}, set()
    for ni, typ, flags, pc, off, size, _, _, align, _ in rows[1:]:
        if typ not in (0, 8):  # SHT_NULL and SHT_NOBITS have no file payload
            _require(off + size <= len(elf), "ELF section file bounds")
            if size:
                ranges.append((off, off + size))
        if not (flags & 2):  # SHF_ALLOC, including zero-size alloc sections
            continue
        _require(pc in PINS and pc not in sections, f"unexpected/duplicate allocatable section at {pc:#010x}")
        role, lo, hi = PINS[pc]
        _require(typ == 1 and flags == 6, f"{role}: expected allocatable RX PROGBITS")
        _require(lo <= size <= hi and size % 2 == 0, f"{role}: section size/bounds")
        _require(not align or ((align & (align - 1)) == 0 and pc % align == 0),
                 f"{role}: invalid section alignment")
        end = names.find(b"\0", ni)
        _require(0 < ni < end, f"{role}: invalid section name")
        name = names[ni:end]
        _require(name not in seen_names, f"{role}: duplicate allocatable section name")
        seen_names.add(name)
        sections[pc] = (name.decode("ascii", "backslashreplace"), elf[off:off + size])
    _require(sections.keys() == PINS.keys(), "expected exactly the three pinned allocatable sections")
    ranges.sort()
    _require(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), "overlapping ELF file ranges")
    return sections


def _sext(value, width):
    sign = 1 << (width - 1)
    return (value ^ sign) - sign


def _expect_jal(word, pc, rd, target, label):
    _require(word & 0x7F == 0x6F, f"{label}: expected 32-bit JAL")
    imm = ((word >> 31) << 20) | (((word >> 12) & 0xFF) << 12) | (
        ((word >> 20) & 1) << 11) | (((word >> 21) & 0x3FF) << 1)
    dest = (pc + _sext(imm, 21)) & 0xFFFFFFFF
    _require((word >> 7 & 31, dest) == (rd, target), f"{label}: wrong JAL link or target")


def _move(word, rd, src):
    d, s = rd << 7, src << 15
    return word in (d | s | 0x13, d | s | 0x33, d | (src << 20) | 0x33)


def _selector(data):
    # Static path check only. The first branch and the two blocks must cover
    # all seven words, with no unexamined bytes or interior branch targets.
    w = unpack("<7I", data)
    b = w[0]
    cond, rs1, rs2 = b >> 12 & 7, b >> 15 & 31, b >> 20 & 31
    _require(b & 0x7F == 0x63 and cond in (0, 1) and (rs1, rs2) in ((10, 0), (0, 10)),
             "selector guard: expected BEQ/BNE comparing a0 with x0")
    imm = ((b >> 31) << 12) | (((b >> 7) & 1) << 11) | (
        ((b >> 25) & 0x3F) << 5) | (((b >> 8) & 0xF) << 1)
    delta = _sext(imm, 13)
    _require(delta % 4 == 0, "selector branch target is not a word boundary")
    take, native = (delta // 4, 1) if cond == 0 else (1, delta // 4)
    _require((take, native) in ((1, 5), (3, 1)), "selector path layout")
    _require(_move(w[take], 10, 8), "selector raw-ID move into a0")
    _expect_jal(w[take + 1], SELECT + 4 * (take + 1), 1, BODY, "selector C call")
    _require(_move(w[take + 2], 15, 10), "selector cursor move into a5")
    _expect_jal(w[take + 3], SELECT + 4 * (take + 3), 0, MASK, "selector return-to-mask")
    _require(w[native] == ORIGINAL, "selector fallback must preserve the original word")
    _expect_jal(w[native + 1], SELECT + 4 * (native + 1), 0, NEXT, "selector native continuation")


def _compare(elf, parent, child):
    """Structural core; the public entry point also authenticates the parent."""
    _require(len(parent) == len(child), "raw CODE lengths differ")
    sections = _sections(elf)
    _require(all(pc - BASE + len(payload) <= len(parent)
                 for pc, (_, payload) in sections.items()), "section outside raw CODE bounds")
    _require(unpack_from("<I", parent, HOOK - BASE)[0] == ORIGINAL, "wrong original hook word")
    for pc, rd, target, label in ((0x84004D1E, 1, 0x840064B4, "native acquire"),
                                   (0x84004D7C, 0, 0x8400651C, "native release")):
        _expect_jal(unpack_from("<I", parent, pc - BASE)[0], pc, rd, target, label)
    _expect_jal(unpack("<I", sections[HOOK][1])[0], HOOK, 0, SELECT, "hook")
    _selector(sections[SELECT][1])

    def unchanged(start, end, label):
        p, c = parent[start:end], child[start:end]
        if p != c:
            i = next(i for i, (a, b) in enumerate(zip(p, c)) if a != b)
            raise ValidationError(f"{label} at {BASE + start + i:#010x}")

    # Explicit diagnostic for the entry; full gap comparison also covers the
    # remaining native bytes and historical pop call sites outside the overlay.
    unchanged(POP - BASE, POP - BASE + 4, "adjacent secondary pop entry changed")
    cursor, total, report = 0, 0, {}
    for pc, (name, payload) in sorted(sections.items()):
        start = pc - BASE
        end = start + len(payload)
        unchanged(cursor, start, "raw difference outside ELF sections")
        role = PINS[pc][0]
        _require(child[start:end] == payload, f"{role}: raw/ELF mismatch at {pc:#010x}")
        count = sum(a != b for a, b in zip(parent[start:end], payload))
        report[role] = {"name": name, "pc": pc, "bytes": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(), "changed_bytes": count}
        total += count
        cursor = end
    unchanged(cursor, len(parent), "raw difference outside ELF sections")
    return {"sections": report, "different_code_bytes": total, "unchanged_pop_entry_pc": POP}


def validate(elf: bytes, parent: bytes, child: bytes) -> dict:
    """Return a JSON-ready static report or raise ValidationError. No writes."""
    if not all(isinstance(blob, bytes) for blob in (elf, parent, child)):
        raise TypeError("validate expects immutable bytes for ELF, parent and child")
    digest = hashlib.sha256(parent).hexdigest()
    _require(digest == PARENT_SHA256, "parent CODE does not match the pinned W26 SHA-256")
    report = _compare(elf, parent, child)
    report.update(parent_sha256=digest, child_sha256=hashlib.sha256(child).hexdigest(),
                  elf_sha256=hashlib.sha256(elf).hexdigest())
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name, env in (("elf", "W27_ELF"), ("parent", "W27_PARENT_CODE"), ("child", "W27_CHILD_CODE")):
        parser.add_argument(name, nargs="?", default=os.getenv(env), help=f"path (default: {env})")
    args = parser.parse_args()
    paths = (args.elf, args.parent, args.child)
    if not all(paths):
        parser.error("supply an ELF, parent CODE and child CODE, or set all three defaults")
    try:
        report = validate(*(Path(p).read_bytes() for p in paths))
    except (ValidationError, OSError) as exc:
        parser.exit(1, f"W27 refused: {exc}\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
