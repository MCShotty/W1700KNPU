"""Static decoder and pure reference for the native RX empty-input diagnostic.

Only the RV32I/C forms in the supplied helper and its caller's empty branch
are supported. Input is an immutable byte view supplied by a reader, or an
optional existing local executable ELF. Nothing is executed or patched.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

U32_MAX = 0xffffffff
HELPER_VA = 0x8400bad6
STATUS_VA = 0x84009e2e
EMPTY_VA = 0x84009fa4
EXIT_VA = 0x84009ee0
DIAGNOSTIC_ARGUMENT = 0x96

ReadAt = Callable[[int, int], bytes]  # (virtual address, length) -> file bytes
_BRANCHES = frozenset(("c.beqz", "c.bnez", "bge", "bne"))
_TRANSFERS = _BRANCHES | {"c.j", "jal"}


class DecodeError(ValueError):
    """Unsupported instruction, short read, or mismatch with the evidence."""


def _int(value: int) -> int:
    if type(value) is not int:
        raise TypeError("expected a plain Python int")
    return value


def word32(value: int) -> int:
    """Explicitly convert a Python integer to RV32 register bits."""
    return _int(value) & U32_MAX


def _word(value: int) -> int:
    if not 0 <= _int(value) <= U32_MAX:
        raise ValueError("expected an RV32 word in [0, 0xffffffff]")
    return value


def _bits(value: int, start: int, length: int = 1) -> int:
    return (value >> start) & ((1 << length) - 1)


def _signed(value: int, length: int) -> int:
    sign = 1 << (length - 1)
    return (value ^ sign) - sign


@dataclass(frozen=True)
class Instruction:
    """Register numbers in operand order, then the immediate if applicable.

    Loads use (destination, base); c.swsp uses (value, sp). A branch/jump
    immediate is a signed byte delta from pc. AUIPC's imm is already shifted.
    mem_bytes is the data access width, zero for non-memory instructions.
    """

    pc: int
    size: int
    op: str
    regs: tuple[int, ...] = ()
    imm: int = 0
    mem_bytes: int = 0

    @property
    def end(self) -> int:
        return word32(self.pc + self.size)

    @property
    def target(self) -> int | None:
        return word32(self.pc + self.imm) if self.op in _TRANSFERS else None

    @property
    def successors(self) -> tuple[int, ...]:
        """Immediate static successors (a ret has a dynamic RA target).

        For jal the only immediate successor is its target; end is the
        return/link address when jal writes ra.
        """
        if self.op == "ret":
            return ()
        target = self.target
        if target is None:
            return (self.end,)
        return (self.end, target) if self.op in _BRANCHES else (target,)


def _half(read_at: ReadAt, pc: int) -> int:
    data = read_at(pc, 2)
    if len(data) != 2:
        raise DecodeError(f"expected two file bytes at 0x{pc:08x}")
    return int.from_bytes(data, "little")


def decode_at(read_at: ReadAt, pc: int) -> Instruction:
    """Decode one supported instruction from little-endian RV32I/C bytes."""
    if _word(pc) & 1:
        raise DecodeError(f"odd instruction address 0x{pc:08x}")
    h = _half(read_at, pc)
    q, f = h & 3, h >> 13
    if q != 3:
        reg = _bits(h, 7, 5)
        small = _signed((_bits(h, 12) << 5) | _bits(h, 2, 5), 6)
        if q == 1 and f == 0 and reg and small:
            return Instruction(pc, 2, "c.addi", (reg,), small)
        if q == 1 and f == 2 and reg:
            return Instruction(pc, 2, "c.li", (reg,), small)
        if q == 1 and f in (6, 7):
            offset = ((_bits(h, 12) << 8) | (_bits(h, 10, 2) << 3)
                      | (_bits(h, 5, 2) << 6) | (_bits(h, 3, 2) << 1)
                      | (_bits(h, 2) << 5))
            return Instruction(pc, 2, "c.beqz" if f == 6 else "c.bnez",
                               (8 + _bits(h, 7, 3),), _signed(offset, 9))
        if q == 1 and f == 5:
            offset = ((_bits(h, 12) << 11) | (_bits(h, 11) << 4)
                      | (_bits(h, 9, 2) << 8) | (_bits(h, 8) << 10)
                      | (_bits(h, 7) << 6) | (_bits(h, 6) << 7)
                      | (_bits(h, 3, 3) << 1) | (_bits(h, 2) << 5))
            return Instruction(pc, 2, "c.j", (), _signed(offset, 12))
        if q == 2 and f == 6:
            offset = (_bits(h, 9, 4) << 2) | (_bits(h, 7, 2) << 6)
            return Instruction(pc, 2, "c.swsp", (_bits(h, 2, 5), 2), offset, 4)
        if q == 0 and f == 2:
            offset = ((_bits(h, 10, 3) << 3) | (_bits(h, 6) << 2)
                      | (_bits(h, 5) << 6))
            return Instruction(pc, 2, "c.lw", (8 + _bits(h, 2, 3),
                                               8 + _bits(h, 7, 3)), offset, 4)
        if h == 0x8082:  # c.jr ra
            return Instruction(pc, 2, "ret")
        raise DecodeError(f"unsupported compressed instruction {h:#06x} at {pc:#x}")

    if (h & 0x1f) == 0x1f:
        raise DecodeError(f"instruction longer than 32 bits at {pc:#x}")
    w = h | (_half(read_at, word32(pc + 2)) << 16)
    op, f = w & 0x7f, _bits(w, 12, 3)
    rd, rs1, rs2 = _bits(w, 7, 5), _bits(w, 15, 5), _bits(w, 20, 5)
    if w == 0x00008067:  # jalr x0, 0(ra)
        return Instruction(pc, 4, "ret")
    if (op, f) == (0x13, 0):
        return Instruction(pc, 4, "addi", (rd, rs1), _signed(w >> 20, 12))
    if (op, f) == (0x03, 2):
        return Instruction(pc, 4, "lw", (rd, rs1), _signed(w >> 20, 12), 4)
    if op == 0x17:
        return Instruction(pc, 4, "auipc", (rd,), _signed(w & 0xfffff000, 32))
    if op == 0x63 and f in (1, 5):
        offset = ((_bits(w, 31) << 12) | (_bits(w, 7) << 11)
                  | (_bits(w, 25, 6) << 5) | (_bits(w, 8, 4) << 1))
        return Instruction(pc, 4, "bne" if f == 1 else "bge", (rs1, rs2),
                           _signed(offset, 13))
    if op == 0x6f:
        offset = ((_bits(w, 31) << 20) | (_bits(w, 12, 8) << 12)
                  | (_bits(w, 20) << 11) | (_bits(w, 21, 10) << 1))
        return Instruction(pc, 4, "jal", (rd,), _signed(offset, 21))
    raise DecodeError(f"unsupported instruction {w:#010x} at {pc:#x}")


# The signatures check decoded operands against s1/s2, not raw byte strings.
# A signature size of 0 allows either supported encoding of the terminal ret.
_Spec = tuple[str, int, tuple[int, ...], int, int]


def _checked(read_at: ReadAt, pc: int, spec: tuple[_Spec, ...]) -> tuple[Instruction, ...]:
    decoded = []
    for op, size, regs, imm, mem_bytes in spec:
        insn = decode_at(read_at, pc)
        if ((size != 0 and insn.size != size)
                or (insn.op, insn.regs, insn.imm, insn.mem_bytes)
                != (op, regs, imm, mem_bytes)):
            raise DecodeError(f"listing mismatch at {pc:#x}: expected {op} "
                              f"{regs} imm={imm:#x}, got {insn!r}")
        decoded.append(insn)
        pc = insn.end
    return tuple(decoded)


def decode_helper(read_at: ReadAt) -> tuple[Instruction, ...]:
    """Decode and validate the s2 function at its listed virtual address."""
    return _checked(read_at, HELPER_VA, (
        ("c.beqz", 2, (10,), 14, 0),
        ("c.addi", 2, (2,), -16, 0),
        ("c.addi", 2, (10,), -1, 0),
        ("c.swsp", 2, (10, 2), 12, 4),
        ("c.bnez", 2, (10,), -4, 0),
        ("c.addi", 2, (2,), 16, 0),
        ("ret", 2, (), 0, 0),
        ("ret", 0, (), 0, 0),
    ))


@dataclass(frozen=True)
class CallerGuard:
    status_path: tuple[Instruction, ...]
    empty_path: tuple[Instruction, ...]

    @property
    def flag_va(self) -> int:
        auipc, addi, load = self.empty_path[:3]
        return word32(auipc.pc + auipc.imm + addi.imm + load.imm)


def decode_caller_guard(read_at: ReadAt) -> CallerGuard:
    """Decode only the native status test and diagnostic call/skip block (s1)."""
    status_path = _checked(read_at, STATUS_VA, (
        ("lw", 4, (25, 26), 4, 4),
        ("bge", 4, (25, 0), EMPTY_VA - 0x84009e32, 0),
    ))
    empty_path = _checked(read_at, EMPTY_VA, (
        ("auipc", 4, (15,), _signed(0xba8fa000, 32), 0),
        ("addi", 4, (15, 15), 0x69c, 0),
        ("c.lw", 2, (14, 15), 0, 4),
        ("c.li", 2, (15,), 1, 0),
        ("bne", 4, (14, 15), EXIT_VA - 0x84009fb0, 0),
        ("addi", 4, (10, 0), DIAGNOSTIC_ARGUMENT, 0),
        ("jal", 4, (1,), HELPER_VA - 0x84009fb8, 0),
        ("c.j", 2, (), EXIT_VA - 0x84009fbc, 0),
    ))
    return CallerGuard(status_path, empty_path)


@dataclass(frozen=True)
class StackStoreRun:
    """Symbolic writes to one slot, relative to the helper's own stack."""

    count: int
    width_bytes: int = 4
    frame_sp_offset: int = 12
    entry_sp_offset: int = -4

    def value_at(self, index: int) -> int:
        """Value of the zero-based store, without a trace allocation."""
        if not 0 <= _int(index) < self.count:
            raise IndexError("stack-store index out of range")
        return self.count - 1 - index


@dataclass(frozen=True)
class Countdown:
    decrements: int
    taken_backedges: int
    frame_bytes: int
    ret_pc: int                # PC of the executed ret, not its RA target
    stores: StackStoreRun | None
    final_a0: int = 0          # register at ret; the helper has a void ABI
    final_sp_delta: int = 0    # relative to entry sp


def countdown(a0_word: int) -> Countdown:
    """Closed form for s2 on an already formed RV32 word and a valid stack."""
    n = _word(a0_word)
    if n == 0:
        return Countdown(0, 0, 0, 0x8400bae4, None)
    return Countdown(n, n - 1, 16, 0x8400bae2, StackStoreRun(n))


def diagnostic_on_probe(status_word: int, flag_word: int | None = None) -> Countdown | None:
    """Describe the helper call, if any, for a reached descriptor probe.

    The flag is not read on a negative (ready) status. Supply its full word
    only for the empty branch. No caller state or callbacks are modeled.
    """
    if _word(status_word) & 0x80000000:
        return None
    if flag_word is None:
        raise ValueError("empty status requires the diagnostic flag word")
    return countdown(DIAGNOSTIC_ARGUMENT) if _word(flag_word) == 1 else None


def inspect_elf(path: str | Path, *, with_caller: bool = False
                ) -> tuple[tuple[Instruction, ...], CallerGuard | None]:
    """Optional adapter for an existing, fixed-VA RV32 executable ELF."""
    path = Path(path)
    if not path.is_file():
        raise DecodeError("expected a regular local ELF file")
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile

    try:
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            if (elf.elfclass != 32 or not elf.little_endian
                    or elf["e_machine"] != "EM_RISCV" or elf["e_type"] != "ET_EXEC"):
                raise DecodeError("expected a little-endian RV32 ET_EXEC ELF")
            spans = [(seg["p_vaddr"], seg["p_offset"],
                      min(seg["p_filesz"], seg["p_memsz"]))
                     for seg in elf.iter_segments()
                     if seg["p_type"] == "PT_LOAD" and seg["p_flags"] & 1]

            def read_at(pc: int, length: int) -> bytes:
                offsets = [offset + pc - va for va, offset, size in spans
                           if va <= pc and pc + length <= va + size]
                if len(offsets) != 1:
                    raise DecodeError(f"no unique executable file range at {pc:#x}")
                stream.seek(offsets[0])
                return stream.read(length)

            helper = decode_helper(read_at)
            return helper, decode_caller_guard(read_at) if with_caller else None
    except ELFError as exc:
        raise DecodeError(f"invalid ELF: {exc}") from exc


def _show(instructions: tuple[Instruction, ...]) -> None:
    for insn in instructions:
        args = [f"x{r}" for r in insn.regs]
        if insn.target is not None:
            args.append(f"{insn.target:#x}")
        elif insn.op != "ret":
            args.append(f"{insn.imm:#x}")
        data_width = f"  [data: {insn.mem_bytes} B]" if insn.mem_bytes else ""
        print(f"{insn.pc:08x}  ({insn.size} B)  {insn.op} {', '.join(args)}{data_width}")


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", help="existing local ELF file (read only)")
    parser.add_argument("--caller", action="store_true", help="also verify the native call guard")
    args = parser.parse_args()
    try:
        helper, guard = inspect_elf(args.elf, with_caller=args.caller)
    except (DecodeError, OSError, ImportError) as exc:
        parser.exit(2, f"error: {exc}\n")
    _show(helper)
    if guard is not None:
        print(f"\nNative guard, flag VA {guard.flag_va:#x}:")
        _show(guard.status_path + guard.empty_path)


if __name__ == "__main__":
    main()
