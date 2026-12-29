"""Exercise the checked r6 CDM4 observer at its real RV32 call site.

Use the earlier W23 service topology. Frame-engine metadata, descriptor
ownership, credits and the two MMIO windows are supplied by the harness.
Neither the PPE's MSG1 format on silicon nor RF delivery can be tested here.
"""

import json
import struct
from pathlib import Path
import sys

from unicorn import (
    Uc,
    UC_ARCH_RISCV,
    UC_MODE_RISCV32,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_PROT_READ,
    UC_PROT_WRITE,
    UC_PROT_EXEC,
)
from unicorn import riscv_const as rv

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools"))
import npu_image as img

X = [getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32)]
PC = rv.UC_RISCV_REG_PC
RAM, GP = img.SRAM, img.SRAM + 0x13A8
SLOTS, CTL, SEQ = RAM + 0x5000, RAM + 0x4780, RAM + 0x4E00
GATE = 2
SRC, TAB, STACK, END = 0x46000000, 0x46200000, 0x46400000, 0x46510000
OUT = (0x46600000, 0x46610000)
TXWI = (0x46800000, 0x46900000)
REG = (0x47A00000, 0x47A01000)
CURS = (RAM + 0x3978, RAM + 0x21F4)
POOL = 0x93000000
LOCK = 0x1EC03000
RXREG = 0x1FB50908
RX, POP, FORWARD = 0x84009DA4, 0x84004C16, 0x8400F1EA


def bucket(h):
    return ((h ^ (h >> 7)) & 127) * 4


def counter(i):
    assert 0 <= i < 512
    if i < 96:
        return RAM + 0x4800 + 16 * i
    if i < 272:
        return RAM + 0x6500 + 16 * (i - 96)
    return RAM + 0x7100 + 16 * (i - 272)


def key(h, target):
    assert 0 <= h < 32768
    return 0x100 | (h >> 7) | ((target >> 16) << 9) | ((target & 4095) << 16)


def route(wcid, group, bss):
    return wcid | group << 11 | bss << 16


class Worker:
    def __init__(self, pair):
        u = self.cpu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        code, data = [(pair / n).read_bytes() for n in ("CODE.bin", "DATA.bin")]
        img.validate(code, data, json.loads((pair / "manifest.json").read_text()))
        self.v1 = (img.sha(code), img.sha(data)) == img.CDM4_V1_PAIR
        self.active_hook = "cdm4" in json.loads((pair / "manifest.json").read_text())["components"]
        u.mem_map(img.CODE, (len(code) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_write(img.CODE, code)
        for addr, length in [
            (RAM, 0x8000),
            (SRC, 0x10000),
            (TAB, 4096),
            (STACK, 0x4000),
            (LOCK, 4096),
            (RXREG & ~4095, 4096),
            (REG[0], 8192),
            (OUT[0], 0x4000),
            (OUT[1], 0x4000),
            (TXWI[0], 0x20000),
            (TXWI[1], 0x20000),
        ]:
            u.mem_map(addr, length, UC_PROT_READ | UC_PROT_WRITE)
        u.mem_map(END, 4096, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_write(RAM, data)
        self.hart = 2
        self.interrupt = None
        self.busy = False
        self.insns = 0
        self.calls = 0
        for i in range(2):
            for offset, val in [
                ((0x21EC, 0x459C)[i], OUT[i]),
                ((0x1F38, 0x2ABC)[i], TXWI[i]),
                ((0x4700, 0x46FC)[i], REG[i]),
                ((0x1F04, 0x1F18)[i], RAM + 0x3000 + 0x200 * i),
                (0x1F28 + i * 4, SRC + 0x8000 * i),
            ]:
                self.put(RAM + offset, val)
            self.put(CURS[i], 0, 2)
            self.put(GP + 0x3D4 + 4 * i, 0)
            for j in range((512, 1024)[i]):
                self.put(OUT[i] + 16 * j + 4, 1 << 31)
        for i in range(2048):
            self.put(TAB + i * 2, i + 2048, 2)
        for a, v, n in [
            (RAM + 0x2AB8, POOL, 4),
            (RAM + 0x1BB4, 0, 2),
            (RAM + 0x1BB8, 19, 4),
            (GP - 0x7E8, 2048, 4),
            (GP + 0x7DC, TAB, 4),
            (GP + 0x7EC, 1900, 2),
            (LOCK + 19 * 4, 0x10200, 4),
            (LOCK + 0x800 + 19 * 4, 0x10200, 4),
        ]:
            self.put(a, v, n)
        for i in range(1, 32):
            u.reg_write(X[i], 0xABC00000 + i)
        u.reg_write(X[2], STACK + 0x3E00)
        u.reg_write(X[3], GP)
        self.csrs = {}
        for lo, hi in [
            (POP, POP + 4),
            (0x84004212, 0x84004216),
            (img.CDM4_ENTRY, img.CDM4_ENTRY + 4096),
        ]:
            for pc in range(lo, hi, 2):
                insn = self.read(pc)
                if insn & 0xFFFFF07F == 0xF1402073:
                    self.csrs[pc] = (insn >> 7) & 31
                    u.hook_add(UC_HOOK_CODE, self.csr, begin=pc, end=pc)
        assert (len(self.csrs) == 3) == self.active_hook
        u.hook_add(UC_HOOK_CODE, self.native, begin=FORWARD, end=FORWARD)
        u.hook_add(UC_HOOK_CODE, self.meter, begin=img.CDM4_ENTRY, end=img.CDM4_ENTRY + 4095)
        self.history = []
        for base in OUT:
            u.hook_add(
                UC_HOOK_MEM_WRITE | UC_HOOK_MEM_READ, self.dma, begin=base, end=base + 0x3FFF
            )
        self.observed = []
        u.hook_add(UC_HOOK_MEM_WRITE, self.written, begin=CTL, end=RAM + 0x7FFF)

    def read(self, a, n=4):
        return int.from_bytes(self.cpu.mem_read(a, n), "little")

    def put(self, a, v, n=4):
        self.cpu.mem_write(a, v.to_bytes(n, "little"))

    def csr(self, cpu, pc, size, data):
        cpu.reg_write(X[self.csrs[pc]], self.hart if pc >= img.CDM4_ENTRY else 2)
        cpu.reg_write(PC, pc + 4)

    def native(self, cpu, pc, size, data):
        self.calls += 1
        if self.interrupt:
            self.interrupt()

    def meter(self, cpu, pc, size, data):
        self.insns += 1

    def dma(self, cpu, kind, addr, size, v, data):
        if kind == UC_MEM_READ:
            if self.busy and (addr & 15) == 4 and self.read(addr) == 0x40800000:
                self.put(addr, 1 << 31)
        else:
            self.history.append((addr, size, v & 0xFFFFFFFF))

    def written(self, cpu, kind, addr, size, v, data):
        assert size == 4 and addr % 4 == 0
        if self.v1:
            assert RAM + 0x4800 <= addr < RAM + 0x5C28
            return
        assert (
            CTL + 20 <= addr < CTL + 40
            or RAM + 0x4800 <= addr < SLOTS
            or RAM + 0x6500 <= addr < RAM + 0x7000
            or RAM + 0x7100 <= addr < RAM + 0x8000
        ), hex(addr)
        self.observed.append((addr, v & 0xFFFFFFFF))

    def record(self, slot):
        return self.read(SLOTS + 8 * slot), *struct.unpack(
            "<4I", self.cpu.mem_read(counter(slot), 16)
        )

    def claim(self, slot, h, target, token):
        assert slot // 4 == bucket(h) // 4
        p = SLOTS + 8 * slot
        self.put(p, 0)
        assert not self.read(SEQ + (slot // 4) * 4) & 1
        self.cpu.mem_write(counter(slot), bytes(16))
        self.put(p + 4, key(h, target))
        self.put(p, token)

    def send(self, h, wcid, group, bss, length, ring=0, count=1, source=2):
        """Supply ready FE descriptors. Run the full ordinary RX service, including publish."""
        assert 0 < count <= 128 and ring in (0, 1)
        u = self.cpu
        start = self.read(GP + 0x3D4 + 4 * ring)
        first = self.read(CURS[group], 2)
        depth = (512, 1024)[group]
        for i in range(count):
            j = (start + i) % 1024
            desc = SRC + 0x8000 * ring + 32 * j
            u.mem_write(
                desc,
                struct.pack(
                    "<8I",
                    0,
                    1 << 31 | length,
                    POOL + (ring * 1024 + j) * 2048,
                    0,
                    group << 25 | wcid << 14,
                    h | (source << 21),
                    bss << 24,
                    0,
                ),
            )
            self.put(OUT[group] + 16 * ((first + i) % depth) + 4, 1 << 31)
        self.put(OUT[group] + 16 * ((first + count) % depth) + 4, 1 << 31)
        u.reg_write(X[1], END)
        u.reg_write(X[10], ring)
        u.reg_write(X[11], count)
        saved = [u.reg_read(X[n]) for n in (2, 3, 4, 8, 9, *range(18, 28))]
        before = self.calls
        self.insns = 0
        u.emu_start(RX, END, count=2000000)
        assert u.reg_read(PC) == END, hex(u.reg_read(PC))
        assert saved == [u.reg_read(X[n]) for n in (2, 3, 4, 8, 9, *range(18, 28))]
        assert self.calls - before == count
        assert self.read(RXREG + 16 * ring) == (start + count - 1) % 1024
        if not self.busy:
            assert self.read(REG[group] + 8) == (first + count) % depth
            tx = TXWI[group] + 128 * first
            assert self.read(tx + 0x28) >> 16 == (wcid if wcid != 2047 else 4095)
            assert self.read(tx + 0x24) & 127 == bss
            assert self.read(tx + 0x34) == length & 4095
        return self.insns


def verify(pair, baseline):
    p = Worker(pair)
    assert p.active_hook
    old = Worker(baseline)
    assert not old.active_hook
    assert p.read(CTL) == 0x31445741 and not p.read(CTL + 16)
    args = 170, 100, 0, 12, 1500
    disabled = p.send(*args)
    old.send(*args)
    assert disabled == 4 and not p.observed
    p.put(CTL + 16, GATE)
    crosses = []
    for h in [0, 1, 8191, 8192, 16383, 16384, 24575, 24576, 32767]:
        for ring in (0, 1):
            for band in range(3):
                g = int(band != 0)
                idx = bucket(h) + band
                slot = SLOTS + idx * 8
                wcid = 100 + band
                who = 1 + len(crosses)
                p.claim(idx, h, route(wcid, g, 12 + band), who)
                amt = 64 + 73 * band
                before = len(p.observed)
                arg = h, wcid, g, 12 + band, amt, ring
                crosses.append(p.send(*arg))
                old.send(*arg)
                rec = p.record(idx)
                assert rec == (who, 1, 0, amt, 0), rec
                seq = [v for a, v in p.observed[before:] if a == SEQ + idx // 4 * 4]
                assert len(seq) == 2 and seq[0] % 2 and not seq[1] % 2
                # Linux retires the claim before assigning a new way. Its
                # old hash may remain in an earlier (now empty) slot.
                p.put(slot, 0)
    assert p.history == old.history
    for addr, n in [
        (SRC, 0x10000),
        (TAB, 0x1000),
        (TXWI[0], 0x20000),
        (TXWI[1], 0x20000),
        (RAM, 0x4780),
        (REG[0], 8192),
        (RXREG & ~4095, 4096),
    ]:
        assert p.cpu.mem_read(addr, n) == old.cpu.mem_read(addr, n), hex(addr)
    p.claim(3, 0, route(44, 1, 5), 99)
    p.send(0, 44, 1, 5, 100, source=0)
    assert p.record(3)[1] == 0
    p.send(0, 44, 1, 5, 100)
    assert p.record(3) == (99, 1, 0, 100, 0)
    p.put(SLOTS + 3 * 8, 0)
    miss = p.send(555, 44, 1, 5, 1000)
    h = 711
    idx = bucket(h)
    slot = counter(idx)
    target = route(810, 1, 47)
    p.claim(idx, h, target, 12345)
    args = h, 810, 1, 47, 1500
    p.send(*args)
    steady = p.send(*args)
    assert p.record(idx) == (12345, 2, 0, 3000, 0)
    before = p.record(idx)
    for wrong in [
        (h ^ 1, *args[1:]),
        (h, 809, *args[2:]),
        (h, 810, 0, 47, 1500),
        (h, 810, 1, 46, 1500),
        (h, 2047, 1, 47, 1500),
        (h, 0, 1, 47, 1500),
        (h, 810, 1, 47, 4096),
        (h, 810, 1, 47, 0),
        (h | 0x8000, *args[1:]),
    ]:
        p.send(*wrong)
        assert p.record(idx) == before
    p.hart = 3
    p.send(*args)
    p.hart = 2
    assert p.record(idx) == before
    p.interrupt = lambda: p.claim(idx, h, target, 12346)
    p.send(*args)
    p.interrupt = None
    assert p.record(idx) == (12346, 0, 0, 0, 0) and p.read(CTL + 32) == 1
    p.send(*args)
    assert p.record(idx) == (12346, 1, 0, 1500, 0)
    p.put(slot, 0xFFFFFFFF)
    p.put(slot + 8, 0xFFFFFFF0)
    p.send(*args)
    assert p.record(idx) == (12346, 0, 1, 1484, 1)
    p.claim(idx, h, target, 12347)
    p.put(GP + 0x3D4 + 4, 1003)
    p.put(CURS[1], 1001, 2)
    p.send(*args, ring=1, count=128)
    assert p.record(idx) == (12347, 128, 0, 192000, 0)
    p.busy = True
    p.send(*args)
    assert p.record(idx) == (12347, 128, 0, 192000, 0) and p.read(CTL + 36) == 1
    return dict(
        physical=False,
        scale=scale(pair),
        disabled_instructions=disabled,
        steady_instructions=steady,
        miss_instructions=miss,
        empty_metadata_rejected=True,
        max_first_match=max(crosses),
        native_equivalence=len(crosses) + 1,
        wrap_batch=128,
        stale_lease_rejected=True,
        failure_excluded=True,
        rollover_64=True,
        scope="MSG1 FOE numbers and physical ownership are modeled. Counts are successful NPU handoffs.",
    )


def started_worker(cpu):
    """Resume hart 2 on a disposable copy of the actual eight-worker startup.

    The ring pointers, buffers, ID pool and release gates all come from setup.
    Model only Linux counter enrollment, FE arrivals and hardware services.
    """

    def put(a, v):
        cpu.mem_write(a, struct.pack("<I", v))

    def rd(a):
        return struct.unpack("<I", cpu.mem_read(a, 4))[0]

    assert cpu.reg_read(PC) == 0x8400EC82 and cpu.reg_read(X[3]) == GP
    assert rd(RAM + 0x4708) == 1 and rd(CTL) == 0x31445741 and not rd(CTL + 16)
    assert cpu.mem_read(SEQ, 0x1200) == bytes(0x1200)
    assert bytes(cpu.mem_read(RAM + 0x46F9, 2)) == bytes([3, 1])
    # Pin the five call parameters to the native handoff. Use nonzero
    # reason and source fields so the radio and hash bits stay independent.
    cards = [(0, 0, 12, 100, 512), (1, 1, 13, 101, 700), (1, 2, 14, 102, 1492)]
    ring_counts = [0, 0]
    observed = []
    for group, num, bss, wcid, length in cards:
        h = (1, 40, 127)[num]
        slot = SLOTS + 8 * bucket(h)
        cpu.mem_write(counter(bucket(h)), bytes(16))
        put(slot + 4, key(h, route(wcid, group, bss)))
        put(slot, 1 + num)
        desc = rd(RAM + 0x1F28 + 4 * group) + 32 * ring_counts[group]
        assert rd(desc + 4) == 0x800 and rd(desc + 8) != 0
        put(desc + 16, group << 25 | wcid << 14)
        put(desc + 20, h | ((7 if num == 2 else 2) << 21))
        put(desc + 24, bss << 24)
        put(desc + 4, 1 << 31 | length)
        ring_counts[group] += 1
    put(CTL + 16, GATE)

    def input_value(u, pc, n, data):
        if pc == 0x840048F4:
            u.reg_write(X[10], 0)
            u.reg_write(PC, u.reg_read(X[1]))
        else:
            opcode = rd(pc)
            assert opcode & 0xFFFFF07F == 0xF1402073
            u.reg_write(X[(opcode >> 7) & 31], 2)
            u.reg_write(PC, pc + 4)

    for pc in (
        0x840048F4,
        POP,
        0x84004212,
        *[
            pc
            for pc in range(img.CDM4_ENTRY, img.CDM4_ENTRY + 4096, 2)
            if rd(pc) & 0xFFFFF07F == 0xF1402073
        ],
    ):
        cpu.hook_add(UC_HOOK_CODE, input_value, begin=pc, end=pc)

    def grant(u, op, a, n, v, data):
        put(a, 0x10200)

    cpu.hook_add(UC_HOOK_MEM_READ, grant, begin=LOCK, end=LOCK + 0xFF)

    def dispatch(u, pc, n, data):
        observed.append((rd(u.reg_read(X[13]) + 4) & 0xFFFF, u.reg_read(X[11])))

    cpu.hook_add(UC_HOOK_CODE, dispatch, begin=img.CDM4_ENTRY, end=img.CDM4_ENTRY)
    cpu.emu_start(0x8400EC82, 0x8400EDDC, count=250000)
    assert cpu.reg_read(PC) == 0x8400EDDC, hex(cpu.reg_read(PC))
    assert observed == [(40, 700), (127, 1492), (1, 512)], observed
    assert rd(CTL + 20) == 3 and not any(cpu.mem_read(CTL + 24, 16))
    for group, num, bss, wcid, length in cards:
        idx = bucket((1, 40, 127)[num])
        assert (
            rd(SLOTS + 8 * idx) == num + 1
            and rd(counter(idx)) == 1
            and rd(counter(idx) + 8) == length
        )
        assert rd(GP + 0x3D4 + group * 4) == ring_counts[group]
        radio = rd(RAM + (0x4700, 0x46FC)[group])
        assert rd(radio + 8) == ring_counts[group]
        header = rd(RAM + (0x1F38, 0x2ABC)[group]) + 128 * max(0, num - 1)
        assert rd(header + 0x28) >> 16 == wcid and rd(header + 0x24) & 127 == bss
    return dict(
        entry="0x8400ec82",
        exit="0x8400eddc",
        handoffs=len(observed),
        bytes=sum(n for _, n in observed),
        rings=ring_counts,
        modeled_arrivals=True,
        physical=False,
    )


def sweep(p, previous=False):
    """Exercise every way on every set and send a fifth tag to a full set."""
    n = 128 if previous else 512
    base = RAM + 0x5C00 if previous else CTL
    gate = 0x43444D34 if previous else GATE
    assert p.read(base + 12) == n
    p.put(base + 16, gate)
    ways = [[] for _ in range(4)]
    first = []
    misses = []
    rows = []
    for i in range(n):
        way = i % 4
        shift = 5 if previous else 7
        h = (way << shift) | ((i // 4) ^ way)
        band = int(i % 3 != 0)
        target = route(i + 1, band, i % 128)
        if previous:
            addr = RAM + 0x4800 + 40 * i
            p.put(addr + 4, h)
            p.put(addr + 8, target)
            p.put(addr, i + 1)
        else:
            assert bucket(h) + way == i
            p.claim(i, h, target, i + 1)
        rows.append((h, i + 1, band, i % 128, 64 + i))
    for i, args in enumerate(rows):
        first.append(p.send(*args))
        ways[i % 4].append(p.send(*args))
        if i % 4 == 3:
            # Next tag collides in the same set, with a matching route.
            miss = (4 << shift) | ((i // 4) ^ 4)
            misses.append(p.send(miss, *args[1:]))
    for i, args in enumerate(rows):
        addr = RAM + 0x4800 + 40 * i + 20 if previous else counter(i)
        assert struct.unpack("<QQ", p.cpu.mem_read(addr, 16)) == (2, args[-1] * 2)
    assert p.read(base + 28) == n // 4
    assert p.read(base + 20) == 2 * n + n // 4
    return dict(
        slots=n,
        first_max=max(first),
        steady_min=[min(w) for w in ways],
        steady_max=[max(w) for w in ways],
        miss_max=max(misses),
        misses=len(misses),
    )


def scale(pair):
    p = Worker(pair)
    assert len({(bucket(h), key(h, route(1, 0, 0))) for h in range(32768)}) == 32768
    # These regions must survive writes to both neighboring counters.
    holes = [(RAM + 0x6000, 0x500), (RAM + 0x7000, 0x100)]
    for addr, size in holes:
        p.cpu.mem_write(addr, bytes([0x5A]) * size)
    result = sweep(p)
    for addr, size in holes:
        assert p.cpu.mem_read(addr, size) == bytes([0x5A]) * size
    assert result["miss_max"] <= 48
    assert all(x <= 111 + way * 2 for way, x in enumerate(result["steady_max"]))
    # In addition to both carries together, handle either carry alone
    # and wrap the sequence counter while using the last slot in SRAM.
    for i in (0, 95, 96, 271, 272, 511):
        h = ((i // 4) ^ (i % 4)) | ((i % 4) << 7)
        for pl, bl in [(0xFFFFFFFF, 0), (20, 0xFFFFFFF0), (0xFFFFFFFF, 0xFFFFFFF0)]:
            p.cpu.mem_write(counter(i), struct.pack("<4I", pl, 3, bl, 2))
            p.put(SEQ + (i // 4) * 4, 0xFFFFFFFE)
            p.send(h, i + 1, int(i % 3 != 0), i % 128, 1400)
            assert p.read(SEQ + (i // 4) * 4) == 0
            assert struct.unpack("<2Q", p.cpu.mem_read(counter(i), 16)) == (
                (3 << 32) + pl + 1,
                (2 << 32) + bl + 1400,
            )
    return dict(**result, unique_hashes=32768, boundary_carries=18, holes_untouched=True)
