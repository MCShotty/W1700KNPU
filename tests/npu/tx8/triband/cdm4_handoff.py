"""Compare the private fast submitter to the original writer in the same image.

Model the logger, changing descriptor ownership and status readbacks. Compare
the ordered non-stack accesses, group output, TXP fields and return status.
No polling loop, retry, or instruction in either writer is skipped.
"""

import random
from dataclasses import dataclass
from pathlib import Path

import npu_image as img
from unicorn import (
    UC_ARCH_RISCV,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_MEM_READ,
    UC_MODE_RISCV32,
    UC_PROT_EXEC,
    UC_PROT_READ,
    Uc,
)
from unicorn import riscv_const as rv

X = [getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32)]
SRC, SP, END = 0x46000000, 0x46403000, 0x46510000
OUT = (0x46600000, 0x46610000)
TXP = (0x46800000, 0x46900000)
REG = (0x47A00000, 0x47A01000)
STATS = (0x47000000, 0x47001000)
CURSOR = (img.SRAM + 0x3978, img.SRAM + 0x21F4)
LOGGER = 0x840048F4
SIGN = 1 << 31


@dataclass(frozen=True)
class Case:
    group: int
    index: int
    wc: int = 113
    bss: int = 37
    tid: int = 8
    length: int = 1193
    raw: int = 0xFFFF8001
    current: int = 0
    following: int = 0
    retry: int = 0
    flag: int = 0
    change_group: bool = False
    fresh_cursor: int | None = None
    change_base: bool = False


def exercise(code, start, case):
    cpu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    cpu.mem_map(img.CODE, (len(code) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_write(img.CODE, code)
    for addr, n in [(img.SRAM, 0x8000), (SRC, 4096), (SP - 0x1000, 8192), (END, 4096)]:
        cpu.mem_map(addr, n)
    trace = []
    current = following = retries = logs = 0

    def put(addr, value, n=4):
        cpu.mem_write(addr, value.to_bytes(n, "little"))

    def log(u, pc, size, ctx):
        nonlocal logs
        logs += 1
        trace.append(("log", *(u.reg_read(X[i]) for i in (10, 11, 12))))
        # Stress live register handling across the actual diagnostic call.
        for i in (5, 6, 7, *range(10, 18), 28, 29, 30, 31):
            u.reg_write(X[i], 0xDEAD0000 + i)
        u.reg_write(rv.UC_RISCV_REG_PC, u.reg_read(X[1]))

    def access(u, kind, address, size, value, data):
        nonlocal current, following, retries
        if kind == UC_MEM_READ:
            for b, base in enumerate(OUT):
                if not base <= address < base + 0x8000:
                    continue
                assert size == 4 and address % 16 == 4
                now = base + case.index * 16 + 4
                if address == now and retries:
                    put(address, SIGN if retries <= case.retry else 0)
                    if case.fresh_cursor is not None:
                        put(CURSOR[b], case.fresh_cursor, 2)
                elif address == now:
                    put(address, 0 if current < case.current else SIGN)
                    if not current and case.change_group:
                        put(SRC + 16, word0 ^ (1 << 25) ^ (1 << 14))
                        put(SRC + 24, word2 ^ (1 << 24))
                    if not current and case.change_base:
                        put(img.SRAM + (0x21EC, 0x459C)[b], base + 0x4000)
                    current += 1
                else:
                    offset = ((case.index + 1) % (512, 1024)[b]) * 16
                    assert address == base + offset + 4 + 0x4000 * case.change_base
                    put(address, 0 if following < case.following else SIGN)
                    following += 1
            value = int.from_bytes(u.mem_read(address, size), "little")
        elif any(address == base + case.index * 16 + 4 for base in OUT):
            assert value & 0xFFFFFFFF == 0x40800000
            retries += 1
        trace.append((kind, address, size, value & ((1 << (8 * size)) - 1)))

    word0 = (case.group << 25) | (case.wc << 14) | (case.tid << 26) | 0xC0001234
    word2 = (case.bss << 24) | 0x987654
    put(SRC + 16, word0)
    put(SRC + 24, word2)
    put(img.SRAM + 0x46F5, case.flag, 1)
    watched = [(SRC, 32), (SP + 43, 1), (img.SRAM, 0x8000)]
    for b in (0, 1):
        for base, size in ((OUT[b], 0x8000), (TXP[b], 0x20000), (REG[b], 4096), (STATS[b], 4096)):
            cpu.mem_map(base, size)
            watched.append((base, size))
        for off, val in [
            ((0x21EC, 0x459C)[b], OUT[b]),
            ((0x1F38, 0x2ABC)[b], TXP[b]),
            ((0x4700, 0x46FC)[b], REG[b]),
            ((0x1F04, 0x1F18)[b], STATS[b]),
        ]:
            put(img.SRAM + off, val)
        put(CURSOR[b], case.index, 2)
        put(REG[b] + 12, 0x661 + b)
        for off in (0x158, 0x180, 0x188):
            put(STATS[b] + off, 0xFFFFFFFF)
    for base, size in watched:
        cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access, begin=base, end=base + size - 1)
    cpu.hook_add(UC_HOOK_CODE, log, begin=LOGGER, end=LOGGER)
    for i in range(1, 32):
        cpu.reg_write(X[i], 0xABC00000 + i)
    for i, val in (
        (1, END),
        (2, SP),
        (3, img.SRAM + 0x13A8),
        (26, SRC),
        (10, 0x93338000),
        (11, case.length),
        (12, case.raw),
        (13, SRC + 16),
        (14, SP + 43),
    ):
        cpu.reg_write(X[i], val)
    protected = [2, 3, 4, 8, 9, *range(18, 24), 25, 26, 27]
    if start == img.CDM4_SUBMIT:
        protected.extend([5, 15, 16, 17])
    saved = [cpu.reg_read(X[i]) for i in protected]
    cpu.emu_start(start, END, count=35000000)
    assert cpu.reg_read(rv.UC_RISCV_REG_PC) == END
    assert saved == [cpu.reg_read(X[i]) for i in protected]
    if start == img.CDM4_SUBMIT:
        assert cpu.reg_read(X[24]) == case.length
    result = cpu.reg_read(X[10])
    assert result == (0xFFFFFFFF if case.retry >= 5 else 0)
    assert current == 1 + (0 if case.flag else min(case.current, 1000))
    assert following == 1 + (0 if case.flag else case.following)
    assert retries == 1 + min(5, case.retry)
    assert logs == (0 if case.flag else int(case.current > 0) + int(case.current >= 1000))
    return trace, result, logs


def verify(pair):
    code = (Path(pair) / "CODE.bin").read_bytes()
    rng = random.Random(7581)
    cases = []
    for b, depth in enumerate((512, 1024)):
        for n in (0, 1, 2, 4, 5, 6):
            cases.append(Case(b, depth - 1, retry=n))
        for cursor in (0, depth - 1, depth + 1, 65535):
            cases.append(Case(b, 1, fresh_cursor=cursor))
        cases.extend(
            [
                Case(b, 7, current=1, change_group=True, following=2, retry=3),
                Case(b, 4, current=3, following=3),
                Case(b, 0, current=1, following=1, flag=1),
                Case(b, 0, change_base=True, following=1),
                Case(b, 3, current=1001),
            ]
        )
        for i in range(64):
            cases.append(
                Case(
                    b,
                    rng.randrange(depth),
                    wc=(0, 1, 2046, 2047)[i % 4],
                    bss=rng.randrange(256),
                    tid=i % 16,
                    length=(0, 13, 14, 64, 1500, 4095, 4096, 65535)[i % 8],
                    raw=rng.randrange(2**32),
                )
            )
    accesses = logs = 0
    for case in cases:
        old = exercise(code, 0x8400F1EA, case)
        new = exercise(code, img.CDM4_SUBMIT, case)
        assert old == new, (case, next(((a, b) for a, b in zip(old[0], new[0]) if a != b), None))
        accesses += len(new[0])
        logs += new[2]
    return {
        "physical": False,
        "pairs": len(cases),
        "trace_events": accesses,
        "logger_calls": logs,
        "exhausted_current": 2,
        "fifth_rewrite_failed": True,
    }
