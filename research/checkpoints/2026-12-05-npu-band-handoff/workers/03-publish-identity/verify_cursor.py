#!/usr/bin/env python3
"""Qualify the pinned native f1b4 leaf with isolated RV32 execution."""
import argparse
import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path

from cursor_oracle import BANKS, MASK32, Access, U16, U32, predict

PINS = {
    "W23_PARENT": "e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54",
    "W23_TX7": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
}
CODE_BASE = 0x84000000
ENTRY, LEAF_END = 0x8400F1B4, 0x8400F1EA
BANK_ENTRY = (0x8400F1B6, 0x8400F1D4)
SELECT_ONE, COMPARE_ONE, UNSUPPORTED_RET = 0x8400F1CC, 0x8400F1CE, 0x8400F1D2
BANK_STEPS = ((0, 4), (4, 4), (8, 2), (10, 4), (14, 4), (18, 2), (20, 2))
# jal, lbu producing a0, sub producing a1
CALLERS = ((0x84009F58, 0x84009F4C, 0x84009F50),
           (0x84009F9E, 0x84009F96, 0x84009F9A))
PAGE = 0x1000
STACK = 0x46400000
DATA = ((0x3E902000, 3 * PAGE), (0x41000000, 2 * PAGE), (STACK, PAGE))
# Two distinct, ordinary local register-block fixtures and their alternates.
TARGETS = ((0x41000240, 0x410002C0), (0x41001180, 0x41001200))
DIRTY_REGISTER = 0xF3C5A17B
COUNTS = (0, 1, 3, 7, 8, 0x80000000, 0xFFFFFFFF)
CURSORS = (0, 1, 0x3FE, 0x3FF, 0, 0x400, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF, 0)
UNSUPPORTED = (2, 3, 0x7F, 0xFF, 0x100, 0x101, 0x10000, 0x10001,
               0x7FFFFFFF, 0x80000000, 0x80000001, 0xFFFFFFFF)


class VerificationError(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_images(env: Mapping[str, str] | None = None) -> dict[str, bytes]:
    env = os.environ if env is None else env
    images = {}
    for name, expected in PINS.items():
        path = env.get(name)
        if not path:
            raise VerificationError(f"{name} is required for paired verification")
        try:
            file = Path(path)
            require(file.is_file(), f"{name} is not a local regular file")
            data = file.read_bytes()
        except (OSError, ValueError) as exc:
            raise VerificationError(f"cannot read local CODE for {name}") from exc
        require(sha(data) == expected, f"{name} whole-file SHA-256 mismatch")
        images[name] = data
    return images


def raw_at(code: bytes, pc: int, n: int) -> bytes:
    p = pc - CODE_BASE
    require(0 <= p <= len(code) - n, f"CODE bounds at {pc:#010x}")
    return code[p:p + n]


def signed(x: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (x ^ sign) - sign


def fields(w: int) -> tuple[int, int, int, int, int]:
    # op, rd, funct3, rs1, bits [31:20]
    return (w & 0x7F, (w >> 7) & 31, (w >> 12) & 7, (w >> 15) & 31, w >> 20)


def c_mem(h: int) -> tuple[int, int, int, int, int]:
    offset = (((h >> 10) & 7) << 3) | (((h >> 6) & 1) << 2) | (((h >> 5) & 1) << 6)
    return (h & 3, h >> 13, 8 + ((h >> 7) & 7), 8 + ((h >> 2) & 7), offset)


@dataclass(frozen=True)
class Link:
    jal_pc: int
    return_pc: int


def audit_layout(code: bytes) -> tuple[Link, ...]:
    """Check s2/s3 against raw instruction fields, not against generated code."""
    def word(pc: int, n: int = 4) -> int:
        return int.from_bytes(raw_at(code, pc, n), "little")

    h = word(ENTRY, 2)
    cb = (((h >> 12) & 1) << 8) | (((h >> 10) & 3) << 3) | (((h >> 5) & 3) << 6)
    cb |= (((h >> 3) & 3) << 1) | (((h >> 2) & 1) << 5)
    require((h & 3, h >> 13, (h >> 7) & 7, ENTRY + signed(cb, 9)) ==
            (1, 7, 2, SELECT_ONE), "leaf c.bnez a0 anchor")
    h = word(SELECT_ONE, 2)
    ci = (((h >> 12) & 1) << 5) | ((h >> 2) & 31)
    require((h & 3, h >> 13, (h >> 7) & 31, signed(ci, 6)) ==
            (1, 2, 15, 1), "leaf c.li a5,1 anchor")
    w = word(COMPARE_ONE)
    b = ((w >> 31) << 12) | (((w >> 7) & 1) << 11)
    b |= (((w >> 25) & 63) << 5) | (((w >> 8) & 15) << 1)
    require((w & 0x7F, (w >> 12) & 7, (w >> 15) & 31, (w >> 20) & 31,
             COMPARE_ONE + signed(b, 13)) == (0x63, 0, 10, 15, BANK_ENTRY[1]),
            "leaf beq a0,a5 anchor")
    require(word(UNSUPPORTED_RET, 2) == 0x8082, "unsupported leaf ret anchor")

    def pcrel(pc: int, reg: int, op: int, funct3: int) -> int:
        hi, lo = word(pc), word(pc + 4)
        actual_op, rd, f3, rs1, imm = fields(lo)
        require((hi & 0xFFF) == ((reg << 7) | 0x17) and
                (actual_op, rd, f3, rs1) == (op, reg, funct3, reg),
                f"leaf AUIPC pair at {pc:#010x}")
        return (pc + (hi & 0xFFFFF000) + signed(imm, 12)) & MASK32

    for bank, pc in enumerate(BANK_ENTRY):
        # AUIPC/ADDI for the pointer cell; AUIPC/LHU for the cursor cell.
        require((pcrel(pc, 15, 0x13, 0), pcrel(pc + 10, 14, 0x03, 5)) == BANKS[bank],
                f"leaf bank {bank} global addresses")
        require(c_mem(word(pc + 8, 2)) == (0, 2, 15, 15, 0), "leaf pointer c.lw anchor")
        require(c_mem(word(pc + 18, 2)) == (0, 6, 15, 14, 8), "leaf register c.sw anchor")
        require(word(pc + 20, 2) == 0x8082, "valid-band leaf ret anchor")

    links = []
    for jal, lbu, sub in CALLERS:
        require(fields(word(lbu)) == (0x03, 10, 4, 2, 0x2B), f"caller a0 at {lbu:#010x}")
        require(fields(word(sub)) == (0x33, 11, 0, 23, (0x20 << 5) | 18),
                f"caller a1 at {sub:#010x}")
        w = word(jal)
        j = ((w >> 31) << 20) | (((w >> 12) & 255) << 12)
        j |= (((w >> 20) & 1) << 11) | (((w >> 21) & 1023) << 1)
        require((w & 0x7F, (w >> 7) & 31, jal + signed(j, 21)) == (0x6F, 1, ENTRY),
                f"caller jal ra,f1b4 at {jal:#010x}")
        raw_at(code, jal + 4, 2)
        links.append(Link(jal, jal + 4))
    return tuple(links)


def expected_path(a0: int) -> tuple[tuple[tuple[int, int], ...], tuple[int, ...]]:
    path = ((ENTRY, 2),)
    if a0 != 0:
        path += ((SELECT_ONE, 2), (COMPARE_ONE, 4))
    if a0 not in (0, 1):
        return path + ((UNSUPPORTED_RET, 2),), ()
    pc = BANK_ENTRY[a0]
    return path + tuple((pc + off, size) for off, size in BANK_STEPS), (pc + 8, pc + 14, pc + 18)


def locate(regions: Mapping[int, bytes], address: int, n: int) -> tuple[int, int]:
    for base, blob in regions.items():
        off = address - base
        if 0 <= off <= len(blob) - n:
            return base, off
    raise VerificationError(f"outside synthetic data regions: {address:#010x}/{n}")


@dataclass(frozen=True)
class Snapshot:
    regions: Mapping[int, bytes]

    def _read(self, address: int, n: int) -> int:
        base, off = locate(self.regions, address, n)
        return int.from_bytes(self.regions[base][off:off + n], "little")

    def read_u32(self, address: int) -> U32:
        return U32(self._read(address, 4))

    def read_u16(self, address: int) -> U16:
        return U16(self._read(address, 2))

    def applying(self, accesses: tuple[Access, ...]) -> dict[int, bytes]:
        result = dict(self.regions)
        for event in accesses:
            if event.op == "write":
                base, off = locate(result, event.address, event.width)
                old = result[base]
                result[base] = (old[:off] + event.value.to_bytes(event.width, "little") +
                                old[off + event.width:])
        return result


@dataclass(frozen=True)
class Observation:
    pc: int
    gprs: tuple[int, ...]
    path: tuple[tuple[int, int], ...]
    accesses: tuple[tuple[int, Access], ...]
    data_sha256: str

    def effects(self) -> tuple:
        return (self.pc, self.gprs[10], self.path, self.accesses, self.data_sha256)


class LeafProbe:
    def __init__(self, code: bytes, link: Link) -> None:
        import unicorn as uc
        from unicorn import riscv_const as rv

        self.uc = uc
        self.link = link
        self.x = tuple(getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32))
        self.pc = rv.UC_RISCV_REG_PC
        self.vm = uc.Uc(uc.UC_ARCH_RISCV, uc.UC_MODE_RISCV32)
        # Map the unmodified leaf page and a return-boundary page. The latter
        # is never executed; the code hook also stops any unexpected escape.
        for page in sorted({ENTRY & -PAGE, link.return_pc & -PAGE}):
            self.vm.mem_map(page, PAGE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
            self.vm.mem_write(page, raw_at(code, page, PAGE))
            self.vm.mem_protect(page, PAGE, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        for base, size in DATA:
            self.vm.mem_map(base, size, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
            self.vm.mem_write(base, bytes(0x80 | ((i * 17 + (base >> 12)) & 0x7F)
                                          for i in range(size)))
        self.path: list[tuple[int, int]] = []
        self.accesses: list[tuple[int, Access]] = []
        self.escaped_data = False
        self.vm.hook_add(uc.UC_HOOK_CODE, self._at)
        self.vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self._mem)

    def _at(self, vm, pc, size, _):
        self.path.append((pc, size))
        if not ENTRY <= pc < LEAF_END:
            vm.emu_stop()

    def _mem(self, vm, op, address, size, value, _):
        if not self.path or not any(base <= address <= base + n - size for base, n in DATA):
            self.escaped_data = True
            vm.emu_stop()
            return
        if op == self.uc.UC_MEM_READ:
            # Unicorn's pre-read hook has no loaded value. Inspect inert
            # backing bytes by host API; this is not another CPU read.
            value = int.from_bytes(vm.mem_read(address, size), "little")
            event = Access("read", address, size, value)
        else:
            event = Access("write", address, size, value & ((1 << (8 * size)) - 1))
        self.accesses.append((self.path[-1][0], event))

    def seed(self, address: int, width: int, word: int) -> None:
        self.vm.mem_write(address, word.to_bytes(width, "little"))

    def snapshot(self) -> Snapshot:
        return Snapshot({base: bytes(self.vm.mem_read(base, size)) for base, size in DATA})

    def trial(self, name: str, a0: int, a1: int, zero_other_args: bool) -> Observation:
        vm = self.vm
        before = self.snapshot()
        expected = predict(before, U32(a0), U32(a1))
        path, data_pcs = expected_path(a0)
        regs = [0] + [(0xBA18E701 + i * 0x01020305) & MASK32 for i in range(1, 32)]
        regs[1:4] = [self.link.return_pc, STACK + 0xFC0, 0x3E9013A8]
        regs[10:12] = [a0, a1]
        if zero_other_args:
            regs[12:18] = [0] * 6
        for i in range(1, 32):
            vm.reg_write(self.x[i], regs[i])
        self.path.clear()
        self.accesses.clear()
        self.escaped_data = False
        try:
            vm.emu_start(ENTRY, self.link.return_pc, count=32)
        except self.uc.UcError as exc:
            raise VerificationError(f"{name}: native execution failed: {exc}") from exc

        exit_pc = vm.reg_read(self.pc) & MASK32
        after_regs = tuple(vm.reg_read(reg) & MASK32 for reg in self.x)
        require(exit_pc == self.link.return_pc and after_regs[1] == self.link.return_pc,
                f"{name}: did not return through the genuine link value")
        require(tuple(self.path) == path, f"{name}: unexpected native control path")
        require(not self.escaped_data and tuple(pc for pc, _ in self.accesses) == data_pcs and
                tuple(event for _, event in self.accesses) == expected.accesses,
                f"{name}: ordered CPU data accesses differ from oracle")
        require(after_regs[10] == expected.post_a0, f"{name}: actual x10/a0 changed")
        if expected.accesses:
            regs[14] = expected.accesses[1].value  # unsigned cursor in a4
            regs[15] = expected.accesses[0].value  # loaded base in a5
        else:
            regs[15] = 1  # only the c.li on the unsupported path
        require(after_regs == tuple(regs), f"{name}: GPR frame or scratch values differ")
        after = self.snapshot().regions
        require(after == before.applying(expected.accesses), f"{name}: data or guard bytes differ")
        return Observation(exit_pc, after_regs, tuple(self.path), tuple(self.accesses),
                           sha(b"".join(after.values())))


def exercise(code: bytes, link: Link) -> dict[str, Observation]:
    probe = LeafProbe(code, link)
    rows: dict[str, Observation] = {}

    def take(label: str, a0: int, a1: int = 0, zero_other_args: bool = False) -> Observation:
        name = f"{link.return_pc:08x}/{label}"
        row = probe.trial(name, a0, a1, zero_other_args)
        require(name not in rows, f"duplicate case: {name}")
        rows[name] = row
        return row

    for bank, (slot, cursor_cell) in enumerate(BANKS):
        probe.seed(slot, 4, TARGETS[bank][0])
        probe.seed(cursor_cell, 2, (0x216E, 0xD17C)[bank])

    for bank, (slot, cursor_cell) in enumerate(BANKS):
        label = f"bank{bank}"
        primary, alternate = TARGETS[bank]
        probe.seed(cursor_cell, 2, 0x8013)
        reference = None
        for count in COUNTS:
            probe.seed(primary + 8, 4, DIRTY_REGISTER)
            effects = take(f"{label}/a1-{count:08x}", bank, count).effects()
            if reference is None:
                reference = effects
            require(effects == reference, f"{label}: sensitive to a1")
        probe.seed(primary + 8, 4, DIRTY_REGISTER)
        require(take(f"{label}/zero-a2-a7", bank, zero_other_args=True).effects() == reference,
                f"{label}: sensitive to a2-a7")

        for index, cursor in enumerate(CURSORS):
            probe.seed(cursor_cell, 2, cursor)
            probe.seed(primary + 8, 4, DIRTY_REGISTER)
            take(f"{label}/cursor-{index}-{cursor:04x}", bank)

        probe.seed(cursor_cell, 2, 0xFEDB)
        probe.seed(primary + 8, 4, DIRTY_REGISTER)
        probe.seed(alternate + 8, 4, DIRTY_REGISTER)
        first = take(f"{label}/pointer-before", bank, 3)
        probe.seed(slot, 4, alternate)  # same machine, inputs and cursor
        second = take(f"{label}/pointer-after", bank, 3)
        require((first.accesses[-1][1].address, second.accesses[-1][1].address) ==
                (primary + 8, alternate + 8), f"{label}: did not follow pointer reload")
        require(take(f"{label}/idempotent-store", bank, 3).effects() == second.effects(),
                f"{label}: identical backing value suppressed or changed the store")
        probe.seed(slot, 4, primary)

    for band in UNSUPPORTED:
        take(f"unsupported-{band:08x}", band, 0xA6B9237D)
    return rows


def verify(env: Mapping[str, str] | None = None) -> dict:
    images = load_images(env)  # pin both whole files before reading any instruction fields
    links = {}
    for name, code in images.items():
        try:
            links[name] = audit_layout(code)
        except VerificationError as exc:
            raise VerificationError(f"{name}: {exc}") from exc
    paired = {}
    for name, code in images.items():
        rows: dict[str, Observation] = {}
        for site in links[name]:
            try:
                rows.update(exercise(code, site))
            except VerificationError as exc:
                raise VerificationError(f"{name}: {exc}") from exc
        paired[name] = rows
    tx7, w22 = paired["W23_TX7"], paired["W23_PARENT"]
    require(tx7.keys() == w22.keys(), "TX7 / W22 case sets differ")
    for label in tx7:
        require(tx7[label] == w22[label], f"TX7 / W22 native observation differs: {label}")

    bodies = {name: raw_at(code, ENTRY, LEAF_END - ENTRY) for name, code in images.items()}
    observed = [row.gprs[10] for row in tx7.values()]
    receipt = json.dumps({case: asdict(row) for case, row in tx7.items()},
                         sort_keys=True, separators=(",", ":")).encode("ascii")
    return {
        "entry": hex(ENTRY),
        "images": {name: {"whole_file_sha256": sha(code), "leaf_sha256": sha(bodies[name]),
                          "caller_links": {hex(s.jal_pc): hex(s.return_pc) for s in links[name]}}
                   for name, code in images.items()},
        "raw_leaf_equal": bodies["W23_TX7"] == bodies["W23_PARENT"],
        "native_observations_match": True,
        "observation_sha256": sha(receipt),
        "cases_per_image": len(tx7),
        "valid_calls_per_image": {str(i): observed.count(i) for i in (0, 1)},
        "unsupported_calls_per_image": sum(i not in (0, 1) for i in observed),
        "native_a0_words": [f"0x{i:08x}" for i in sorted(set(observed))],
        "scope": "Isolated leaf CPU accesses and backing state only; no device or engine retirement.",
    }


def main() -> None:
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        result = verify()
    except (VerificationError, ImportError) as exc:
        raise SystemExit(f"verify_cursor: {exc}") from exc
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
