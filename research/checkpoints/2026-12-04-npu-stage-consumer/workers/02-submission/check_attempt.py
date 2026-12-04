#!/usr/bin/env python3
"""Usage: python3 check_attempt.py [directory containing stage.h].
Requires clang/LLD with RV32 support and Python Unicorn. Offline ABI oracle;
only service stubs run in place of the publisher and delay backend.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

from unicorn import (Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ)
from unicorn import riscv_const as rv

CODE, PUB, DELAY, FREE, STOP = 0x10000, 0x11000, 0x11004, 0x11008, 0x1100C
STACK, TOP = 0x22000000, 0x22001000
POOL, STATS, BUDGET = 0x3E90396C, 0x3E901F18, 0x3E9021F0
SLOT, BANK, FINAL = 0x42500000, 0x42000000, 0x30007
U32 = 0xFFFFFFFF
R = [getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32)]
# id, pool word, literal metadata address and source ABI word, flags, frags, last.
# First metadata addition crosses a 30-bit alias boundary. The two retry
# snapshots have different pool words and IDs but share a metadata address.
PACKETS = (
    (0x10003, 0xBFFFF800, 0x88001000, 0x88001080, 0x27, 9, 1),
    (0x20004, 0xC2500000, 0x52502000, 0x92502080, 0xA9, 42, 0),
    (0x20006, 0xC24FF000, 0x52502000, 0x92502080, 0x6F, 27, 1),
)


def need(ok, message):
    if not ok:
        raise AssertionError(message)


def build(include):
    with tempfile.TemporaryDirectory() as tmp:
        ld, image = Path(tmp) / "attempt.ld", Path(tmp) / "attempt.bin"
        ld.write_text(f"""ENTRY(rxs_attempt)
SECTIONS {{
  .text {CODE:#x} : {{ *(.text.rxs_attempt) *(.text .text.*) }}
  /DISCARD/ : {{ *(.eh_frame*) }}
}}
rxs_publish = {PUB:#x};
rxs_delay = {DELAY:#x};
rxs_free = {FREE:#x};
""")
        subprocess.run([
            "clang", "--target=riscv32-unknown-elf", "-march=rv32imc", "-mabi=ilp32",
            "-std=c11", "-O2", "-ffreestanding", "-ffunction-sections", "-mno-relax",
            "-nostdlib", "-fuse-ld=lld", "-I", str(include),
            str(Path(__file__).with_name("attempt.c")),
            f"-Wl,-T,{ld},--oformat=binary", "-o", str(image),
        ], check=True)
        text = image.read_bytes()
        need(0 < len(text) <= PUB - CODE, "candidate does not fit test text page")
        return text


def case(text, cap, replies):
    u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    regions = [(CODE, 0x2000), (STACK, 0x1000), (0x3E901000, 0x4000),
               (SLOT, 0x1000), (BANK, 0x1000)]
    regions += [(a, 0x1000) for a in {p[2] & ~0xFFF for p in PACKETS}]
    for a, n in regions:
        u.mem_map(a, n)
    u.mem_write(CODE, text)
    u.mem_write(PUB, b"\x67\x80\x00\x00" * 4)  # ret at each stub/stop address

    def get(a, n):
        return int.from_bytes(u.mem_read(a, n), "little")

    def put(a, v, n=4):
        u.mem_write(a, v.to_bytes(n, "little"))

    def fields(i):
        return 0xF123 + i, 0x8123 + i, 0xDEED0000 + i

    def bank(i):
        return BANK + 0x100 * i

    def next_id(i):
        return PACKETS[i][0] if i < len(replies) else FINAL

    def prepare(i):
        # Distinct snapshots at stub boundaries only, not a live producer.
        put(SLOT, next_id(i))
        if i < len(replies):
            _, base, ptr, _, flags, _, _ = PACKETS[i]
            total, segment, meta = fields(i)
            put(POOL, base)
            put(ptr, meta)
            put(SLOT + 4, total, 2)
            put(SLOT + 6, segment, 2)
            put(SLOT + 8, flags, 1)

    expected = []
    for i, rc in enumerate(replies):
        _, base, ptr, source, flags, fragments, last = PACKETS[i]
        total, segment, meta = fields(i)
        expected += [('r', POOL, 4, base), ('r', SLOT + 8, 1, flags),
                     ('r', SLOT + 8, 1, flags), ('r', ptr, 4, meta),
                     ('r', SLOT + 6, 2, segment), ('r', SLOT + 4, 2, total),
                     ('publish', source, total, 0, 0, 0, fragments, segment, last, meta)]
        if rc is None:
            break
        if rc == 0 or i == 0:
            stats = bank(i + 1)
            addr = stats + (0xBC if rc == 0 else 0x88)
            expected += [('r', STATS, 4, stats), ('r', addr, 4, U32)]
            if rc != 0:
                expected.append(('r', BUDGET, 2, cap))
            expected += [('r', SLOT, 4, FINAL if rc == 0 else next_id(i + 1)),
                         ('w', addr, 4, 0)]
        else:
            expected += [('delay', 8000), ('r', SLOT, 4, next_id(i + 1))]
    trace = iter(expected)

    def event(*got):
        want = next(trace, None)
        need(got == want, f"cap={cap:#x} replies={replies}: expected {want}, got {got}")

    def memory(vm, op, a, n, value, _):
        if not STACK <= a < TOP:
            if op == UC_MEM_READ:
                event('r', a, n, get(a, n))
            else:
                event('w', a, n, value & ((1 << (8 * n)) - 1))

    calls = 0

    def service(vm, pc, size, _):
        nonlocal calls
        need(pc != FREE, "attempt must not free the source")
        if pc == PUB:
            sp = vm.reg_read(R[2])
            need(STACK <= sp <= TOP - 4 and sp % 16 == 0, "publisher stack ABI")
            event('publish', *(vm.reg_read(R[r]) for r in range(10, 18)), get(sp, 4))
            rc = replies[calls]
            calls += 1
            if rc is None:
                vm.emu_stop()  # Observe entry with the publisher still holding the source.
                return
            put(STATS, bank(calls))
            put(BUDGET, 0xA55A0000 | (cap if calls == 1 else 0))
            if rc == 0:
                put(SLOT, FINAL)
            elif calls == 1:
                prepare(calls)
        else:
            event('delay', vm.reg_read(R[10]))
            prepare(calls)
        for r in (5, 6, 7, *range(10, 18), 28, 29, 30, 31):
            vm.reg_write(R[r], 0xDEAD0000 + r)
        if pc == PUB:
            vm.reg_write(R[10], rc & U32)

    put(STATS, bank(0))
    put(BUDGET, 0xA55A1234)  # Different from any post-rejection sample.
    for i in range(len(replies) + 1):
        put(bank(i) + 0x88, U32)
        put(bank(i) + 0xBC, U32)
    prepare(0)
    for r, v in ((1, STOP), (2, TOP), (10, SLOT), (11, next_id(0))):
        u.reg_write(R[r], v)
    u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, memory)
    u.hook_add(UC_HOOK_CODE, service, begin=PUB, end=FREE)
    u.emu_start(CODE, STOP, count=10000)
    need(calls == len(replies) and next(trace, None) is None, "missing ABI/retry events")
    pc = u.reg_read(rv.UC_RISCV_REG_PC)
    if replies[-1] is None:
        need(pc == PUB, "pending publish advanced or returned")
    else:
        need(pc == STOP and u.reg_read(R[2]) == TOP and u.reg_read(R[10]) == FINAL,
             "wrong return, stack, or final ID")


if __name__ == '__main__':
    if len(sys.argv) > 2:
        sys.exit(__doc__)
    include = Path(sys.argv[1] if len(sys.argv) == 2 else "firmware/npu/rx-consumer")
    text = build(include)
    for cap, replies in ((0, (0,)), (0, (-1,)), (0x8001, (-1, 0)),
                         (2, (-1, 7, 0)), (2, (-1, 7, -1)),
                         (0, (None,)), (1, (-1, None))):
        case(text, cap, replies)
    print("rxs_attempt: ABI and retry traces matched")
