"""Offline verification of the stationary RV32IMAC descriptor leaf."""
import argparse
import hashlib
import os
import struct
from typing import BinaryIO, NamedTuple

ENTRY, END = 0x84004CCC, 0x84004D0E
SIZE = END - ENTRY
CODE_BASE = 0x84000000
PARENT_SHA256 = "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71"
MASK32 = (1 << 32) - 1
INITIAL = (0,) + tuple(0xA5000000 + 3*i for i in range(1, 32))
FINAL_A = (28, 29, 19, 20, 0x3E901BC4)


class VerificationError(ValueError):
    pass


class Instruction(NamedTuple):
    pc: int
    width: int
    op: str
    args: tuple


class Store(NamedTuple):
    pc: int
    address: int
    width: int
    value: int


class Trace(NamedTuple):
    instructions: tuple
    stores: tuple
    regs: tuple
    return_target: int


# s2, offsets from ENTRY. AUIPC carries the encoded 20 high bits.
NATIVE_INSTRUCTIONS = tuple(Instruction(ENTRY + off, width, op, args)
                            for off, width, op, args in (
    (0x00, 4, "auipc", (12, 0xBA8FD)),
    (0x04, 4, "addi",  (12, 12, -0x130)),
    (0x08, 2, "c.li",  (11, 28)),
    (0x0A, 4, "auipc", (13, 0xBA8FD)),
    (0x0E, 4, "addi",  (13, 13, -0x12E)),
    (0x12, 2, "c.sw",  (11, 12, 0)),
    (0x14, 4, "sw",    (0, 12, 4)),
    (0x18, 2, "c.li",  (12, 29)),
    (0x1A, 4, "auipc", (14, 0xBA8FD)),
    (0x1E, 4, "addi",  (14, 14, -0x12E)),
    (0x22, 2, "c.sw",  (12, 13, 0)),
    (0x24, 4, "sw",    (0, 13, 4)),
    (0x28, 2, "c.li",  (13, 19)),
    (0x2A, 4, "auipc", (15, 0xBA8FD)),
    (0x2E, 4, "addi",  (15, 15, -0x132)),
    (0x32, 2, "c.sw",  (13, 14, 0)),
    (0x34, 4, "sw",    (0, 14, 4)),
    (0x38, 2, "c.li",  (14, 20)),
    (0x3A, 2, "c.sw",  (14, 15, 0)),
    (0x3C, 4, "sw",    (0, 15, 4)),
    (0x40, 2, "c.jr",  (1,)),
))
NATIVE_STORES = tuple(Store(ENTRY + off, addr, 4, val) for off, addr, val in (
    (0x12, 0x3E901B9C, 28), (0x14, 0x3E901BA0, 0),
    (0x22, 0x3E901BA8, 29), (0x24, 0x3E901BAC, 0),
    (0x32, 0x3E901BB8, 19), (0x34, 0x3E901BBC, 0),
    (0x3A, 0x3E901BC4, 20), (0x3C, 0x3E901BC8, 0),
))


def _signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _decode(code, off, pc):
    h = int.from_bytes(code[off:off+2], "little")
    if h & 3 != 3:
        reg = (h >> 7) & 31
        kind = h & 0xE003
        if kind == 0x4001 and reg:
            imm = ((h >> 7) & 0x20) | ((h >> 2) & 31)
            return Instruction(pc, 2, "c.li", (reg, _signed(imm, 6)))
        if kind == 0xC000:
            base, src = 8 + ((h >> 7) & 7), 8 + ((h >> 2) & 7)
            imm = ((h >> 7) & 0x38) | ((h >> 4) & 4) | ((h << 1) & 0x40)
            return Instruction(pc, 2, "c.sw", (src, base, imm))
        if h & 0xF07F == 0x8002 and reg:
            return Instruction(pc, 2, "c.jr", (reg,))
    elif h & 0x1F != 0x1F and off + 4 <= len(code):
        w = int.from_bytes(code[off:off+4], "little")
        op, f3 = w & 0x7F, (w >> 12) & 7
        rd, rs1 = (w >> 7) & 31, (w >> 15) & 31
        if op == 0x17:
            return Instruction(pc, 4, "auipc", (rd, w >> 12))
        if op == 0x13 and f3 == 0:
            return Instruction(pc, 4, "addi", (rd, rs1, _signed(w >> 20, 12)))
        if op == 0x23 and f3 == 2:
            imm = ((w >> 25) << 5) | rd  # S encoding uses bits 11:7 for imm[4:0].
            return Instruction(pc, 4, "sw", ((w >> 20) & 31, rs1, _signed(imm, 12)))
    raise VerificationError(f"unsupported or truncated instruction at {pc:#010x}")


def replay(code: bytes, vma: int = ENTRY) -> Trace:
    """Interpret only this leaf's instruction subset, using integer registers and a store log."""
    if len(code) != SIZE or vma & 1 or not 0 <= vma <= (1 << 32) - SIZE:
        raise VerificationError("expected 66 bytes at a halfword-aligned RV32 VMA")
    regs = list(INITIAL)
    instructions, stores = [], []
    off = 0
    while off < SIZE:
        i = _decode(code, off, vma + off)
        instructions.append(i)
        off += i.width
        if i.op == "auipc":
            dst, high = i.args
            regs[dst] = (i.pc + (high << 12)) & MASK32
        elif i.op == "addi":
            dst, src, imm = i.args
            regs[dst] = (regs[src] + imm) & MASK32
        elif i.op == "c.li":
            dst, imm = i.args
            regs[dst] = imm & MASK32
        elif i.op in ("sw", "c.sw"):
            src, base, imm = i.args
            stores.append(Store(i.pc, (regs[base] + imm) & MASK32, 4, regs[src]))
        else:  # c.jr: JALR x0, 0(rs1); do not follow the caller.
            if off != SIZE:
                raise VerificationError(f"nonterminal c.jr at {i.pc:#010x}")
            return Trace(tuple(instructions), tuple(stores), tuple(regs), regs[i.args[0]] & ~1)
        regs[0] = 0
    raise VerificationError("missing terminal c.jr")


def check_native(code: bytes) -> Trace:
    trace = replay(code, ENTRY)
    for expected, actual in zip(NATIVE_INSTRUCTIONS, trace.instructions):
        if actual != expected:
            raise VerificationError(f"instruction at {expected.pc:#010x}: expected {expected}, got {actual}")
    if len(trace.instructions) != len(NATIVE_INSTRUCTIONS):
        raise VerificationError("native instruction count differs")
    if trace.stores != NATIVE_STORES:
        raise VerificationError("ordered native store trace differs")
    if trace.regs != INITIAL[:11] + FINAL_A + INITIAL[16:]:
        raise VerificationError("native register poststate differs")
    if trace.return_target != INITIAL[1] & ~1:
        raise VerificationError("native return does not use the incoming ra")
    return trace


def _parent_bytes(code: BinaryIO, expected_sha256: str) -> bytes:
    # Hash the raw CODE and collect its native window from the same stream.
    code.seek(0)
    start, end = ENTRY - CODE_BASE, END - CODE_BASE
    digest, window, pos = hashlib.sha256(), bytearray(), 0
    for block in iter(lambda: code.read(65536), b""):
        digest.update(block)
        lo, hi = max(0, start - pos), min(len(block), end - pos)
        if lo < hi:
            window.extend(block[lo:hi])
        pos += len(block)
    if len(window) != SIZE:
        raise VerificationError("parent CODE does not contain the native interval")
    if digest.hexdigest() != expected_sha256:
        raise VerificationError("parent SHA-256 mismatch")
    return bytes(window)


_EHDR = struct.Struct("<16sHHIIIIIHHHHHH")
_PHDR = struct.Struct("<8I")


def _read_at(file: BinaryIO, off: int, count: int, what: str) -> bytes:
    file.seek(off)
    data = file.read(count)
    if len(data) != count:
        raise VerificationError(f"truncated {what}")
    return data


def loaded_leaf(elf: BinaryIO) -> bytes:
    """Read the standalone executable's exact RX PT_LOAD, not a named section."""
    ident, kind, machine, version, entry, phoff, _, _, ehsize, phsize, phnum, _, _, _ = (
        _EHDR.unpack(_read_at(elf, 0, _EHDR.size, "ELF header")))
    if ident[:7] != b"\x7fELF\x01\x01\x01" or (kind, machine, version) != (2, 243, 1):
        raise VerificationError("expected little-endian ELF32 RISC-V ET_EXEC")
    if entry != ENTRY:
        raise VerificationError(f"ELF entry {entry:#010x} is not {ENTRY:#010x}")
    if (ehsize, phsize) != (_EHDR.size, _PHDR.size) or phoff < ehsize or not 1 <= phnum <= 64:
        raise VerificationError("invalid ELF program header table")
    table = _read_at(elf, phoff, phnum * phsize, "ELF program header table")
    loads = []
    for ph in _PHDR.iter_unpack(table):
        if ph[0] in (2, 3):  # PT_DYNAMIC, PT_INTERP
            raise VerificationError("expected a static standalone ELF")
        if ph[0] == 1:
            loads.append(ph)
    if len(loads) != 1:
        raise VerificationError("expected exactly one PT_LOAD")
    _, offset, vma, lma, filesz, memsz, flags, align = loads[0]
    if vma != ENTRY or lma != ENTRY:
        raise VerificationError(f"PT_LOAD VMA/LMA {vma:#010x}/{lma:#010x} must both be {ENTRY:#010x}")
    if (filesz, memsz, flags) != (SIZE, SIZE, 5):
        raise VerificationError("PT_LOAD must be exactly 66 file-backed RX bytes")
    if align > 1 and (align & (align - 1) or (vma - offset) % align):
        raise VerificationError("invalid PT_LOAD alignment")
    return _read_at(elf, offset, SIZE, "PT_LOAD bytes")


def verify(parent: BinaryIO, elf: BinaryIO, *, parent_sha256: str = PARENT_SHA256) -> Trace:
    """Compare actual loaded bytes, then check the shared trace at the native PC."""
    native = _parent_bytes(parent, parent_sha256)
    linked = loaded_leaf(elf)
    for i, (a, b) in enumerate(zip(native, linked)):
        if a != b:
            raise VerificationError(f"loaded byte differs from parent at {ENTRY + i:#010x}")
    return check_native(native)  # Same bytes and PCs imply the same candidate trace.


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", default=os.environ.get("W28_PARENT_CODE"), help="local W27 raw CODE")
    parser.add_argument("--elf", default=os.environ.get("W28_ELF"), help="linked standalone reference")
    args = parser.parse_args(argv)
    if not args.parent or not args.elf:
        parser.error("supply --parent and --elf (or W28_PARENT_CODE and W28_ELF)")
    try:
        with open(args.parent, "rb") as parent, open(args.elf, "rb") as elf:
            trace = verify(parent, elf)
    except (OSError, VerificationError) as exc:
        parser.exit(1, f"leaf: {exc}\n")
    print(f"OK: 66 loaded bytes match W27 at {ENTRY:#010x}; "
          f"{len(trace.instructions)} instructions, ret at {trace.instructions[-1].pc:#010x}")
    for s in trace.stores:
        print(f"{s.pc:#010x}: u32[{s.address:#010x}] = {s.value:#x}")
    print("Final " + " ".join(f"a{i}={value:#x}" for i, value in enumerate(trace.regs[11:16], 1)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
