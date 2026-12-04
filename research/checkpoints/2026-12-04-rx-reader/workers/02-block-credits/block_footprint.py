"""Offline block-footprint check: python block_footprint.py CHECKOUT

Run against the assembled reader candidate and its ingress baseline using the
checkpoint's published pairs. Only the guest indication decoder is executed.
I/A = invalidate/ACK; B/C/L = sample and visit / credit / link for a block.
"""
from collections import defaultdict
from itertools import zip_longest
from pathlib import Path
from tempfile import TemporaryDirectory
import sys

from unicorn import (UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                     UC_HOOK_MEM_WRITE, UC_MEM_READ, riscv_const as rv)

DATA = 0x3e900000
WAIT_PTR, STATS_PTR, INDEX, ORIGIN, RING_PTR = (
    DATA + off for off in (0x1f04, 0x1f08, 0x1f40, 0x2ce4, 0x4634)
)
NATIVE = (0x8400c284, 0x8400c9b0)
MASK, U32, SLOTS = 0x3fffffff, 0xffffffff, 8192
PAGE, WAIT, STATS = 0x32000000, 0x32000100, 0x32000300  # guest scratch
FIRST, SELECTOR = 0x405, 0x400
VECTORS = (
    # name, records, tickets, cursor, credit stats?, negative block, native order
    ("empty",        0, 1,   19, True,  -1, "I A"),
    ("short-final",  2, 1,   31, False, -1, "B0 I C0 A"),
    ("three-fourth", 3, 4,   17, True,  -1, "I I I B0 I A C0"),
    ("exact-five",   5, 1, 8191, False, -1, "B0 C0 L0 I A"),
    ("full-and-tail",6, 4, 8191, True,   1, "I I I B0 C0 L0 B1 I A C1"),
)


def check_vector(Reader, r, pair, build, vector):
    name, count, tickets, cursor, stats, negative, plan = vector
    label = f"{name} ({'native' if build is None else 'candidate'})"
    g = Reader(*pair)
    g.prepare(0, max(2, count), 1)
    u = g.u

    def rd(a, width=4):
        return int.from_bytes(u.mem_read(a, width), "little")

    def put(a, value, width=4):
        u.mem_write(a, value.to_bytes(width, "little"))

    # Keep the prepared primary phase. Give it one or four valid special-table
    # tickets, with the packet on the last one and empty tickets before it.
    assert all(hi < PAGE or lo >= PAGE + 4096 for lo, hi, _ in u.mem_regions())
    u.mem_map(PAGE, 4096, r.RW)
    primary = rd(DATA + 0x2aa0) + 8 * rd(DATA + 0x1fd4)
    ind = (rd(primary) & ~0x0fff0fff) | (FIRST << 16) | SELECTOR
    put(primary, ind)
    put(primary + 4, (rd(primary + 4) & ~0x1fff) | tickets)
    put(DATA + 0x458c, PAGE)
    raw = (g.blocks[0], (g.blocks[1] & MASK) | 0x80000000)
    block = tuple((a & MASK) | 0x40000000 for a in raw)
    rows = [PAGE + 8 * ((FIRST + t) & 0x3ff) for t in range(tickets)]
    for t, row in enumerate(rows):
        records = count if t == tickets - 1 else 0
        put(row, raw[0])
        put(row + 4, (((FIRST + t) >> 10) << 24) | (records << 4))
    # Status signs are fixed fixture inputs, never changed during execution.
    for b, a in enumerate(block):
        put(a + 0x7c, 0x80000123 if b == negative else 0x7fffffff)
        put(a + 0x78, raw[1] if b == 0 else 0)
    for j in range(count):
        put(block[j // 5] + 0x18 * (j % 5) + 0xc, (j & 1) << 25)
    put(INDEX, cursor, 2)
    put(WAIT_PTR, WAIT)
    put(STATS_PTR, STATS if stats else 0)
    waits, credits = U32, U32 - 1
    put(WAIT + 0x150, waits)
    put(STATS + 0x40, credits)
    origin, ring, ack = rd(ORIGIN), rd(RING_PTR), rd(DATA + 0x4610)

    want, steps = [], []

    def read(a, width=4, value=None):
        value = rd(a, width) if value is None else value
        want.append(("r", a, width, value))
        return value

    def write(a, width, value):
        want.append(("w", a, width, value))

    def bump(a, value):
        read(a, 4, value)
        value = (value + 1) & U32
        write(a, 4, value)
        return value

    t = 0
    for op in plan.split():
        if op == "I":
            write(rows[t] + 7, 1, 0xff)
            t += 1
        elif op == "A":
            write(ack, 4, ((FIRST + t - 1) << 16) | SELECTOR)
        else:
            b = int(op[1])
            if op[0] == "B":
                read(block[b] + 0x7c)
                steps.append([10, 1000] if b == negative else [1, 0])
                if b == negative:
                    read(WAIT_PTR)
                    waits = bump(WAIT + 0x150, waits)
                for slot in range(min(5, count - 5 * b)):
                    d = ((block[b] + 0x18 * slot) & MASK) | 0x80000000
                    if slot in (0, 2):
                        want.append(("discard", d if slot == 0 else d + 0x18))
                    w4, wc, ident = read(d + 4), read(d + 0xc), read(d + 0x10, 2)
                    want.append(("record", ind, w4, wc, ident))
            elif op[0] == "C":
                read(INDEX, 2, cursor)
                for cell in (ORIGIN, RING_PTR, STATS_PTR):
                    read(cell)
                token = (((raw[b] - origin) & U32) >> 7) & 0xffff
                write(ring + 2 * cursor, 2, token)
                cursor = (cursor + 1) % SLOTS
                write(INDEX, 2, cursor)
                if stats:
                    credits = bump(STATS + 0x40, credits)
            else:
                assert op[0] == "L"
                read(block[b] + 0x78)

    lo, hi = NATIVE if build is None else (build["entry"], build["entry"] + build["body_bytes"])
    got, pc_steps, delay_writes, packets, return_args = [], [], [], [], []
    status_addrs = {a + 0x7c for a in block}
    active = None

    def mem(_, access, a, width, value, _opaque):
        nonlocal active
        if not lo <= g.pc < hi:
            return
        if access == UC_MEM_READ:
            value = rd(a, width)
            got.append(("r", a, width, value))
            if a in status_addrs:
                if build is None:
                    assert g.pc == 0x8400c812, label
                    pc_steps.append([0, 0])
                if value & 0x80000000:
                    active = defaultdict(list)
                    delay_writes.append(active)
            if a == WAIT_PTR:
                active = None
        else:
            got.append(("w", a, width, value & ((1 << (8 * width)) - 1)))

    def counters(_, _access, a, width, value, _opaque):
        # Only during the sampled-negative delay, without stack offsets.
        if active is not None and width == 4:
            active[a].append(value & U32)

    access = UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE
    for addr, size in ((r.BANK, 4096), (r.BANK_NC, 4096), (ring, 2 * SLOTS),
                       (WAIT_PTR, 4), (STATS_PTR, 4), (INDEX, 2), (ORIGIN, 4),
                       (RING_PTR, 4), (WAIT + 0x150, 4), (STATS + 0x40, 4)):
        u.hook_add(access, mem, begin=addr, end=addr + size - 1)
    u.hook_add(UC_HOOK_MEM_WRITE, mem, begin=rows[0], end=rows[-1] + 7)
    u.hook_add(UC_HOOK_MEM_WRITE, mem, begin=ack, end=ack + 3)
    if negative >= 0:
        u.hook_add(UC_HOOK_MEM_WRITE, counters)

    def x(n):
        return u.reg_read(getattr(rv, f"UC_RISCV_REG_X{n}")) & U32

    def at(pc, fn, kind=UC_HOOK_CODE):
        u.hook_add(kind, lambda *_: fn(), begin=pc, end=pc)

    if build is None:
        # Observe the taken discard paths before the guest's cache handling.
        def slot_zero():
            if x(15) == 0:
                got.append(("discard", x(14)))

        def tick(i):
            pc_steps[-1][i] += 1

        at(0x8400c566, slot_zero)
        at(0x8400c71c, lambda: got.append(("discard", (x(14) + 0x18) & U32)))
        at(0x8400c576, lambda: got.append(("record", ind, x(12), x(11), x(8))))
        at(0x8400c822, lambda: tick(0))
        at(0x8400c830, lambda: tick(1))
    else:
        sym = build["symbols"]

        def record():
            packets.append(x(10))
            got.append(("record", x(11), x(12), x(13), x(14)))

        at(sym["rxr_discard"], lambda: got.append(("discard", x(10))), UC_HOOK_BLOCK)
        at(sym["rxr_record"], record)
        at(sym["rxr_return_block"], lambda: return_args.append(x(10)))

    g.hart, g.phase, g.events = 0, "indication", []
    assert g.call(r.PRODUCE) == 0, label
    for i, (seen, expected) in enumerate(zip_longest(got, want)):
        assert seen == expected, f"{label} event {i}: {seen!r} != {expected!r}"
    if build is None:
        assert pc_steps == steps, (label, pc_steps, steps)
    else:
        assert len(packets) == count and (not count or (packets[0] and len(set(packets)) == 1)), label
        # Full credits may inline. The caller's deferred credit must use the raw tail.
        if count % 5:
            assert return_args and return_args[-1] == raw[count // 5], (label, return_args)
    assert len(delay_writes) == int(negative >= 0), label
    for writes in delay_writes:
        assert list(range(1001)) in writes.values(), (label, "cumulative delay ticks")
        assert [0] + list(range(101)) * 10 in writes.values(), (label, "ten 100-step delays")


def main(checkout):
    ck = Path(checkout) / "research" / "checkpoints"
    sys.path[:0] = [str(ck / p) for p in ("2026-12-04-rx-reader", "2026-12-04-npu-api-workers")]
    from reader_build import published
    from reader_guest import Reader
    from many_fifo import r

    with TemporaryDirectory(prefix="block-footprint-") as tmp:
        (_, native, candidate), proof = published(Path(tmp))
        for vector in VECTORS:
            check_vector(Reader, r, native, None, vector)
            check_vector(Reader, r, candidate, proof["build"], vector)
            print(f"{vector[0]}: native and candidate matched the block trace")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
