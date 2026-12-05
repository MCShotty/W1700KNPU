"""Extract and verify the six original, fixed-VMA public wrappers offline."""

import argparse
import json
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Mapping, Union


CODE_BASE = 0x84000000
TOTAL_BYTES = 142


class VerificationError(ValueError):
    """An input is not the original reference at the specified spans."""


@dataclass(frozen=True)
class Wrapper:
    name: str
    request: int
    vma: int
    size: int
    argument_bytes: int
    setter_pc: int
    setter_target: int

    @property
    def section(self) -> str:
        return ".ref." + self.name


# s1 lines 5–12; individual instructions in s2–s7. Nominal request order.
WRAPPERS = (
    Wrapper("band0",   18, 0x8400FF88, 20, 1, 0x8400FF90, 0x8400DCC0),
    Wrapper("txcheck", 32, 0x8400FB84, 48, 4, 0x8400FBA6, 0x8400E30E),
    Wrapper("pkt",      8, 0x8400FEBE, 18, 4, 0x8400FEC4, 0x8400DBBE),
    Wrapper("txpkt",   23, 0x8400FB2E, 18, 4, 0x8400FB34, 0x8400E2BC),
    Wrapper("ba",       7, 0x8400FEAC, 18, 4, 0x8400FEB2, 0x8400DC0E),
    Wrapper("force",   12, 0x8400FF0C, 20, 1, 0x8400FF14, 0x8400DACE),
)
DIAGNOSTIC_PC, DIAGNOSTIC_TARGET = 0x8400FBA0, 0x840048F4
NAME_AUIPC_PC, NAME_VMA = 0x8400FB8E, 0x8401D0B4
FORMAT_AUIPC_PC, FORMAT_VMA = 0x8400FB96, 0x8401D244


def _encode_jal(pc, target):
    delta = target - pc
    if delta & 1 or not -(1 << 20) <= delta < (1 << 20):
        raise VerificationError("original JAL displacement is not encodable")
    imm = delta & 0x1FFFFF
    word = ((imm & 0x100000) << 11) | ((imm & 0x7FE) << 20)
    word |= ((imm & 0x800) << 9) | (imm & 0xFF000) | 0xEF  # rd=ra
    return struct.pack("<I", word)


def _encode_address(pc, target, reg):
    delta = target - pc
    hi = (delta + 0x800) >> 12
    lo = delta - (hi << 12)
    return struct.pack("<II", ((hi & 0xFFFFF) << 12) | (reg << 7) | 0x17,
                       ((lo & 0xFFF) << 20) | (reg << 15) | (reg << 7) | 0x13)


def reference_bytes() -> dict[str, bytes]:
    """ISA-derived byte oracle; reads no image and does not invoke the assembler."""
    spans = {}
    for w in WRAPPERS:
        setter = _encode_jal(w.setter_pc, w.setter_target)
        result = bytes.fromhex("05 45 41 01 82 80")  # li 1; free frame; jr ra
        if w.name == "txcheck":
            spans[w.name] = (
                bytes.fromhex("41 11 22 c4 13 06 e0 0b 2a 84")
                + _encode_address(NAME_AUIPC_PC, NAME_VMA, 11)
                + _encode_address(FORMAT_AUIPC_PC, FORMAT_VMA, 10)
                + bytes.fromhex("06 c6")  # save incoming ra before the logger
                + _encode_jal(DIAGNOSTIC_PC, DIAGNOSTIC_TARGET)
                + bytes.fromhex("08 44")  # c.lw a0, 8(s0), at the diagnostic link
                + setter + bytes.fromhex("b2 40 22 44") + result
            )
        else:
            load = "03 45 85 00" if w.argument_bytes == 1 else "08 45"
            spans[w.name] = (bytes.fromhex(load + " 41 11 06 c6")
                             + setter + bytes.fromhex("b2 40") + result)
    return spans


def _signed(n, width):
    sign = 1 << (width - 1)
    return (n ^ sign) - sign


def _instructions(vma, blob):
    insns = {}
    off = 0
    while off < len(blob):
        pc = vma + off
        head = int.from_bytes(blob[off:off + 2], "little")
        if head & 0x1F == 0x1F:
            raise VerificationError(f"unexpected instruction length at {pc:#010x}")
        width = 4 if head & 3 == 3 else 2
        if off + width > len(blob):
            raise VerificationError(f"truncated instruction at {pc:#010x}")
        insns[pc] = (width, int.from_bytes(blob[off:off + width], "little"))
        off += width
    return insns


def _at(insns, pc, width, role):
    insn = insns.get(pc)
    if insn is None or insn[0] != width:
        raise VerificationError(f"{role} at {pc:#010x}: expected a {width}-byte instruction")
    return insn[1]


def _payload(w, insns):
    tx = w.name == "txcheck"
    pc, base = (w.vma + 0x20, 8) if tx else (w.vma, 10)
    if w.argument_bytes == 1:
        width, kind = 4, "lbu"
        i = _at(insns, pc, width, "payload load")
        dest, src = (i >> 7) & 31, (i >> 15) & 31
        offset = _signed(i >> 20, 12)
        op_ok = (i & 0x707F) == 0x4003
    else:
        width, kind = 2, "c.lw"
        i = _at(insns, pc, width, "payload load")
        dest, src = 8 + ((i >> 2) & 7), 8 + ((i >> 7) & 7)
        offset = (((i >> 10) & 7) << 3) | (((i >> 6) & 1) << 2) | (((i >> 5) & 1) << 6)
        op_ok = (i & 0xE003) == 0x4000
    if not op_ok or (dest, src, offset) != (10, base, 8):
        raise VerificationError(f"{w.name}: wrong payload load at {pc:#010x}")
    return {"pc": pc, "mnemonic": kind, "instruction_bytes": width,
            "argument_bytes": w.argument_bytes, "base": "s0" if tx else "a0",
            "destination": "a0", "offset": offset}


def _native_calls(w, insns):
    sites = [("setter", w.setter_pc, w.setter_target)]
    if w.name == "txcheck":
        sites.insert(0, ("diagnostic", DIAGNOSTIC_PC, DIAGNOSTIC_TARGET))
    pcs = [pc for pc, (width, i) in insns.items() if width == 4 and i & 0x7F == 0x6F]
    if pcs != [pc for _, pc, _ in sites]:
        raise VerificationError(f"{w.name}: wrong 32-bit JAL sites")
    calls = []
    for role, pc, expected in sites:
        width, i = insns[pc]
        imm = ((i >> 31) << 20) | (((i >> 21) & 0x3FF) << 1)
        imm |= (((i >> 20) & 1) << 11) | (i & 0xFF000)
        target = (pc + _signed(imm, 21)) & 0xFFFFFFFF
        link = pc + width
        if (i >> 7) & 31 != 1 or target != expected or link not in insns:
            raise VerificationError(f"{w.name}: wrong {role} JAL at {pc:#010x}")
        calls.append({"role": role, "pc": pc, "target": target, "link": link,
                      "instruction_bytes": width})
    return calls


def _diagnostic_address(insns, pc, reg, expected):
    u = _at(insns, pc, 4, "diagnostic AUIPC")
    i = _at(insns, pc + 4, 4, "diagnostic ADDI")
    target = (pc + _signed(u & 0xFFFFF000, 32) + _signed(i >> 20, 12)) & 0xFFFFFFFF
    if ((u & 0xFFF) != ((reg << 7) | 0x17)
            or (i & 0xFFFFF) != ((reg << 15) | (reg << 7) | 0x13)
            or target != expected):
        raise VerificationError(f"txcheck: wrong diagnostic reference at {pc:#010x}")
    return target


def _diagnostic_arguments(insns):
    line = _at(insns, 0x8400FB88, 4, "diagnostic line argument")
    if (line & 0xFFFFF) != 0x613 or _signed(line >> 20, 12) != 0xBE:
        raise VerificationError("txcheck: wrong diagnostic line argument")
    return {"format_vma": _diagnostic_address(insns, FORMAT_AUIPC_PC, 10, FORMAT_VMA),
            "function_name_vma": _diagnostic_address(insns, NAME_AUIPC_PC, 11, NAME_VMA),
            "line": _signed(line >> 20, 12)}


def _return(w, insns, setter_link):
    saved = (0x40B2, 0x4422) if w.name == "txcheck" else (0x40B2,)
    tail = saved + (0x4505, 0x0141, 0x8082)  # c.li a0,1; c.addi sp,16; c.jr ra
    if tuple(i for pc, i in insns.items() if pc >= setter_link) != tuple((2, i) for i in tail):
        raise VerificationError(f"{w.name}: wrong return sequence after the setter")
    return {"pc": w.vma + w.size - 2, "value": 1, "instruction_bytes": 2,
            "link_source": "saved incoming ra"}


def verify_spans(spans: Mapping[str, bytes]) -> dict:
    """Require all six exact spans and report decoded loads, native links, and returns.

    Address fields are integers. Size and width fields are in bytes. The caller's
    incoming RA is not a fixed address, unlike the nested JAL links.
    """
    oracle = reference_bytes()
    if set(spans) != set(oracle):
        raise VerificationError("expected exactly the six original wrapper spans")
    total, reports = 0, []
    for w in WRAPPERS:
        blob = spans[w.name]
        if len(blob) != w.size:
            raise VerificationError(f"{w.name}: expected {w.size} bytes, found {len(blob)}")
        insns = _instructions(w.vma, blob)
        payload = _payload(w, insns)
        calls = _native_calls(w, insns)
        report = {"name": w.name, "request_id": w.request, "vma": w.vma, "span_bytes": w.size,
                  "payload": payload, "native_calls": calls,
                  "return": _return(w, insns, calls[-1]["link"])}
        if w.name == "txcheck":
            report["diagnostic_arguments"] = _diagnostic_arguments(insns)
        if blob != oracle[w.name]:
            off = next(j for j, (a, b) in enumerate(zip(blob, oracle[w.name])) if a != b)
            raise VerificationError(f"{w.name}: byte mismatch at {w.vma + off:#010x}")
        total += len(blob)
        reports.append(report)
    if total != TOTAL_BYTES:
        raise VerificationError(f"expected {TOTAL_BYTES} wrapper bytes, found {total}")
    return {"total_bytes": total, "wrappers": reports}


def extract_parent_code(stream: BinaryIO) -> dict[str, bytes]:
    """Read only the six spans of a seekable flat original CODE file at CODE_BASE."""
    spans = {}
    for w in WRAPPERS:
        stream.seek(w.vma - CODE_BASE)
        blob = stream.read(w.size)
        if len(blob) != w.size:
            raise VerificationError(f"{w.name}: short CODE read at {w.vma - CODE_BASE:#x}")
        spans[w.name] = blob
    return spans


_EHDR = struct.Struct("<16sHHIIIIIHHHHHH")
_SHDR = struct.Struct("<10I")


def extract_reference_elf(image: Union[bytes, bytearray]) -> dict[str, bytes]:
    """Extract the named sections from the linked reference, not from an ET_REL object."""
    if isinstance(image, bytearray):
        image = bytes(image)  # Keep section-name keys and returned spans immutable.
    if len(image) < _EHDR.size:
        raise VerificationError("short ELF header")
    (ident, etype, machine, version, _, _, shoff, _, ehsize,
     _, _, shentsize, shnum, shstrndx) = _EHDR.unpack_from(image)
    if (ident[:7] != b"\x7fELF\x01\x01\x01"
            or (etype, machine, version, ehsize) != (2, 243, 1, _EHDR.size)):
        raise VerificationError("expected a linked little-endian RISC-V ELF32 reference")
    shend = shoff + shnum * _SHDR.size
    if not (0 < shstrndx < shnum and shentsize == _SHDR.size
            and _EHDR.size <= shoff <= shend <= len(image)):
        raise VerificationError("invalid ELF section table")
    headers = [_SHDR.unpack_from(image, shoff + j * _SHDR.size) for j in range(shnum)]
    _, typ, _, _, off, size, *_ = headers[shstrndx]
    if typ != 3 or off + size > len(image):
        raise VerificationError("invalid ELF section-name table")
    strings = image[off:off + size]
    occupied = [(0, _EHDR.size), (shoff, shend), (off, off + size)]
    wanted = {w.section.encode("ascii"): w for w in WRAPPERS}
    spans = {}
    for name_off, typ, flags, vma, off, size, *_ in headers[1:]:
        end = strings.find(b"\0", name_off)
        if end < 0:
            raise VerificationError("unterminated or out-of-range ELF section name")
        name = strings[name_off:end]
        w = wanted.get(name)
        if w is None:
            if size and flags & 2:
                raise VerificationError(f"unexpected allocated section {name!r}")
            continue
        if w.name in spans:
            raise VerificationError(f"duplicate section {w.section}")
        if typ != 1 or (flags & 7) != 6 or (vma, size) != (w.vma, w.size):
            raise VerificationError(f"wrong type, flags, VMA, or span for {w.section}")
        if off + size > len(image) or any(off < hi and lo < off + size for lo, hi in occupied):
            raise VerificationError(f"invalid file range for {w.section}")
        occupied.append((off, off + size))
        spans[w.name] = image[off:off + size]
    if len(spans) != len(WRAPPERS):
        raise VerificationError("missing original reference sections")
    return spans


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, help="ELF linked at original VMAs with reference.ld")
    parser.add_argument("--parent-code", type=Path, help="local flat original CODE at 0x84000000")
    args = parser.parse_args(argv)
    if args.elf is None and args.parent_code is None:
        parser.error("specify --elf and/or --parent-code")
    verified = []
    try:
        if args.elf is not None:
            role = "reference_elf"
            report = verify_spans(extract_reference_elf(args.elf.read_bytes()))
            verified.append(role)
        if args.parent_code is not None:
            role = "parent_code_spans"
            with args.parent_code.open("rb") as stream:
                report = verify_spans(extract_parent_code(stream))
            verified.append(role)
    except (OSError, VerificationError) as exc:
        parser.exit(1, f"{role}: {exc}\n")
    print(json.dumps({"verified_inputs": verified, **report}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
