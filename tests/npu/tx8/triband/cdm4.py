"""Exercise the checked r6 CDM4 observer at its real RV32 call site.

Use the earlier W23 service topology. Frame-engine metadata, descriptor
ownership, credits and the two MMIO windows are supplied by the harness.
Neither the PPE's MSG1 format on silicon nor RF delivery can be tested here.
"""

import ctypes
import json
import random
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
SLOTS, CTL, SEQ = RAM + 0x5000, RAM + 0x4758, RAM + 0x4E00
HINT, CACHE, INDEX = RAM + 0x4780, RAM + 0x6480, 0x44110000
GATE, INDEX_FIRST = 2, 258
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
    return ((h ^ (h >> 4) ^ (h >> 7)) & 127) * 4


def hash_for(group, quotient):
    """Invert the low seven bits with x ^ (x >> 4) in GF(2)."""
    low = group ^ ((quotient ^ (quotient << 3)) & 127)
    return (quotient << 7) | low ^ (low >> 4)


def v3_bucket(h):
    return ((h ^ (h >> 8)) & 127) * 4


def alternate(h, place):
    assert 1 <= place <= 14
    if place > 11:
        return ((h ^ (9 * (place - 11))) & 127) * 4
    return ((h ^ (h >> 8) ^ (13 * place)) & 127) * 4


def v3_alternate(h, place):
    return ((h ^ (9 * place)) & 127) * 4


def v2_bucket(h):
    return ((h ^ (h >> 7)) & 127) * 4


def workloads():
    """Same number of distinct IDs. Different pressure on both folds."""
    hashes = range(32768)
    return {
        "v2_collision": [h for h in hashes if v2_bucket(h) < 8],
        "v3_collision": [h for h in hashes if v3_bucket(h) < 8],
        "random": random.Random(7581).sample(hashes, 512),
        "concentrated": [h for h in hashes if v3_bucket(h) < 64 and h & 127 < 16],
        "v4_collision": [h for h in hashes if bucket(h) < 8],
        "v4_concentrated": [h for h in hashes if bucket(h) < 64 and h & 127 < 16],
        "joint": [h for h in hashes if bucket(h) < 64 and v3_bucket(h) < 64],
        "skew": [
            h for h in hashes if bucket(h) // 4 in (0, 1, 2, 3, 64, 65, 66, 67) and (h & 127) < 32
        ],
        "compact": random.Random(17581).sample(range(4096), 512),
    }


def counter(i):
    assert 0 <= i < 512
    if i < 96:
        return RAM + 0x4800 + 16 * i
    if i < 272:
        return RAM + 0x6500 + 16 * (i - 96)
    return RAM + 0x7100 + 16 * (i - 272)


def key(h, target, place=0):
    assert 0 <= h < 32768 and 0 <= place <= 15
    return (place << 8) | (h >> 7) | ((target >> 16) << 24) | ((target & 4095) << 12)


def route(wcid, group, bss):
    return wcid | group << 11 | bss << 16


class Worker:
    def __init__(self, pair):
        u = self.cpu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        code, data = [(pair / n).read_bytes() for n in ("CODE.bin", "DATA.bin")]
        img.validate(code, data, json.loads((pair / "manifest.json").read_text()))
        pins = img.sha(code), img.sha(data)
        self.v1 = pins == img.CDM4_V1_PAIR
        self.v2 = pins == img.CDM4_V2_PAIR
        self.v3 = pins == img.CDM4_V3_PAIR
        self.home = v3_bucket if self.v3 else bucket
        self.alternate = v3_alternate if self.v3 else alternate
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
        self.index_reads = 0
        if self.active_hook and not self.v1 and not self.v2:
            # Share only the checked zero-filled section with the ARM64
            # model. Hart 2 gets a read-only view at its uncached alias.
            initial = code[img.CDM4_INDEX - img.CODE :]
            assert initial == bytes(img.CDM4_INDEX_BYTES)
            self.index = ctypes.create_string_buffer(initial, len(initial))
            u.mem_map_ptr(INDEX, len(initial), UC_PROT_READ, ctypes.addressof(self.index))
            u.hook_add(
                UC_HOOK_MEM_READ,
                self.index_read,
                begin=INDEX,
                end=INDEX + len(initial) - 1,
            )
        self.hart = 2
        self.interrupt = None
        self.busy = False
        self.insns = self.forward_insns = 0
        self.calls = 0
        self.complete = False
        self.returned = 0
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
        self.submit = (
            img.CDM4_SUBMIT if self.active_hook and not (self.v1 or self.v2 or self.v3) else FORWARD
        )
        u.hook_add(UC_HOOK_CODE, self.native, begin=self.submit, end=self.submit)
        # Split the observer and the actual radio publication, including
        # in v4 where they share a page. The whole-service benchmark
        # independently counts all instructions from RX through return.
        u.hook_add(UC_HOOK_CODE, self.meter, begin=img.CDM4_ENTRY, end=img.CDM4_SUBMIT - 1)
        u.hook_add(
            UC_HOOK_CODE,
            self.submitted,
            begin=self.submit,
            end=img.CDM4_ENTRY + 4095 if self.submit != FORWARD else 0x8400F527,
        )
        self.history = []
        for base in OUT:
            u.hook_add(
                UC_HOOK_MEM_WRITE | UC_HOOK_MEM_READ,
                self.dma,
                begin=base,
                end=base + 0x3FFF,
            )
        self.observed = []
        u.hook_add(UC_HOOK_MEM_WRITE, self.written, begin=CTL, end=RAM + 0x7FFF)

    def read(self, a, n=4):
        return int.from_bytes(self.cpu.mem_read(a, n), "little")

    def put(self, a, v, n=4):
        self.cpu.mem_write(a, v.to_bytes(n, "little"))

    def index_read(self, cpu, kind, addr, size, v, data):
        assert size == 4 and addr % 4 == 0
        assert img.CDM4_ENTRY <= cpu.reg_read(PC) < img.CDM4_ENTRY + 4096
        # The entry contract pins s10 + 16 == a3. Once the raw words
        # have been read, v4 reuses a3 as the local slot base.
        h = self.read(cpu.reg_read(X[26]) + 20) & 0xFFFF
        assert h < 32768 and (addr - INDEX) // 8 == h
        self.index_reads += 1

    def csr(self, cpu, pc, size, data):
        cpu.reg_write(X[self.csrs[pc]], self.hart if pc >= img.CDM4_ENTRY else 2)
        cpu.reg_write(PC, pc + 4)

    def native(self, cpu, pc, size, data):
        self.calls += 1
        if self.interrupt:
            self.interrupt()

    def submitted(self, cpu, pc, size, data):
        self.forward_insns += 1

    def meter(self, cpu, pc, size, data):
        if pc == img.CDM4_ENTRY:
            assert cpu.reg_read(X[13]) == cpu.reg_read(X[26]) + 16
            assert cpu.reg_read(X[14]) == cpu.reg_read(X[2]) + 43
            assert cpu.reg_read(X[1]) == img.CDM4_SITE + 4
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
            (RAM + 0x4794 <= addr < RAM + 0x47A8 if self.v2 else CTL + 20 <= addr < CTL + 40)
            or RAM + 0x4800 <= addr < SLOTS
            or CACHE <= addr < RAM + 0x7000
            or RAM + 0x7100 <= addr < RAM + 0x8000
        ), hex(addr)
        self.observed.append((addr, v & 0xFFFFFFFF))

    def record(self, slot):
        return self.read(SLOTS + 8 * slot), *struct.unpack(
            "<4I", self.cpu.mem_read(counter(slot), 16)
        )

    def claim(self, slot, h, target, token, place=0):
        assert 0 < token < 2**32 and 0 <= h < 32768
        if self.v2:
            assert place == 0 and slot // 4 == v2_bucket(h) // 4
            tag = 0x100 | (h >> 7) | ((target >> 16) << 9) | ((target & 4095) << 16)
        else:
            tag = key(h, target, place)
            hint = HINT + (h & 127)
            prev = self.read(hint, 1)
            if not place:
                assert slot // 4 == self.home(h) // 4
            elif place == 15:
                self.put(INDEX + h * 8, (h << 16) | 0x8000 | slot)
                self.put(INDEX + h * 8 + 4, token)
                self.put(hint, prev | (16 << ((h >> 7) & (3 if self.v3 else 1))), 1)
            elif not self.v3 and place > 11:
                assert slot // 4 == alternate(h, place) // 4 and prev >> 6 in (0, place - 11)
                self.put(hint, prev | ((place - 11) << 6), 1)
            else:
                assert slot // 4 == self.alternate(h, place) // 4 and prev & 15 in (0, place)
                self.put(hint, prev | place, 1)
        p = SLOTS + 8 * slot
        self.put(p, 0)
        assert not self.read(SEQ + (slot // 4) * 4) & 1
        self.cpu.mem_write(counter(slot), bytes(16))
        self.put(p + 4, tag)
        self.put(p, token)

    def return_credit(self, address):
        """Model completion only in sustained synthetic traffic tests.
        Run the native ID put outside the observer measurement. The arrival
        uses the replacement actually published by the previous RX pass.
        """
        assert not self.busy and POOL <= address < POOL + 4096 * 2048
        assert (address - POOL) % 2048 == 0
        packet_id = (address - POOL) // 2048
        tail = self.read(GP + 0x7EC, 2)
        assert tail != self.read(RAM + 0x1BB4, 2)
        u = self.cpu
        u.reg_write(X[1], END)
        u.reg_write(X[10], packet_id)
        u.emu_start(0x84004B96, END, count=1000)
        assert u.reg_read(PC) == END
        assert self.read(GP + 0x7EC, 2) == (tail + 1) % 2048
        assert self.read(TAB + 2 * tail, 2) == packet_id
        self.returned += 1

    def send(self, h, wcid, group, bss, length, ring=0, count=1, source=2):
        """Supply ready FE descriptors. Run the full ordinary RX service, including publish."""
        assert 0 < count <= 128 and ring in (0, 1)
        u = self.cpu
        start = self.read(GP + 0x3D4 + 4 * ring)
        first = self.read(CURS[group], 2)
        depth = (512, 1024)[group]
        completed = []
        for i in range(count):
            j = (start + i) % 1024
            desc = SRC + 0x8000 * ring + 32 * j
            source_addr = POOL + (ring * 1024 + j) * 2048
            if self.complete:
                source_addr = self.read(desc + 8) or source_addr
                completed.append(source_addr)
            u.mem_write(
                desc,
                struct.pack(
                    "<8I",
                    0,
                    1 << 31 | length,
                    source_addr,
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
        self.insns = self.forward_insns = 0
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
        for address in completed:
            self.return_credit(address)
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
        (RAM, 0x4754),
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
    import cdm4_handoff

    return dict(
        physical=False,
        handoff=cdm4_handoff.verify(pair),
        scale=scale(pair),
        directory=directory_controls(pair, baseline),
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


def directory_controls(pair, baseline):
    """Challenge every lookup tier. Keep the same successful native outputs
    as the uninstrumented r5 service even when the metadata is untrustworthy.
    """
    p, old = Worker(pair), Worker(baseline)
    p.put(CTL + 16, GATE)
    target = route(100, 1, 127)

    def send(h, n=700):
        args = h, 100, 1, 127, n
        cost = p.send(*args)
        old.send(*args)
        return cost

    costs = []
    for place in range(1, 15):
        h = 0x7F00 + place
        slot = alternate(h, place) + place % 4
        p.claim(slot, h, target, 100 + place, place)
        costs.append(send(h))
        assert p.record(slot) == (100 + place, 1, 0, 700, 0)
        p.put(SLOTS + 8 * slot, 0)
    assert not p.index_reads

    # Reject a low nibble that encodes a third-set selector. Otherwise
    # a corrupted hint could confuse two different local permutations.
    for selector in range(12, 15):
        h = 65
        fake = h ^ (13 * selector & 127) ^ (9 * (selector - 11))
        slot = alternate(fake, selector)
        assert fake != h and fake >> 7 == h >> 7
        p.claim(slot, fake, target, 200 + selector, selector)
        p.put(HINT + h, selector, 1)
        send(h)
        assert p.record(slot)[1] == 0
        p.put(SLOTS + 8 * slot, 0)
        p.put(HINT + fake, 0, 1)
    p.put(HINT + h, 0, 1)

    # A nonzero quotient is not required, and the last cell cannot
    # address anything above the checked window. Only two loads per hit.
    for h, slot in [(0, 511), (32767, 0)]:
        p.claim(slot, h, target, 300 + slot, 15)
        before = p.index_reads
        send(h)
        assert p.index_reads == before + 2
        assert p.record(slot) == (300 + slot, 1, 0, 700, 0)
        send(h | 0x8000)
        assert p.index_reads == before + 2 and p.record(slot)[1] == 1

    # The two hashes below deliberately have identical routing and
    # quotient. Never attribute a stale index to the neighboring slot.
    h, slot, token = 0x3210, 21, 900
    p.claim(slot, h, target, token, 15)
    p.claim(slot + 1, h + 1, target, token + 1, 15)
    address = INDEX + 8 * h
    original = p.read(address)
    mutations = [
        (original, 0),
        (original, token + 1),
        (0, token),
        (original ^ 0x8000, token),
        (original ^ 0x10000, token),
        (original | 512, token),
        (original | 0x7FFF, token),
        ((original & ~511) | (slot + 1), token),
        (p.read(address + 8), token + 1),
    ]
    for tag, owner in mutations:
        p.put(address, tag)
        p.put(address + 4, owner)
        send(h)
    p.put(address, original)
    p.put(address + 4, token)
    hint = HINT + (h & 127)
    value = p.read(hint, 1)
    for wrong in [0, 15]:
        p.put(hint, wrong, 1)
        send(h)
    p.put(hint, value, 1)
    assert not p.record(slot)[1] and not p.record(slot + 1)[1]
    send(h)
    assert p.record(slot)[1] == 1
    p.interrupt = lambda: p.claim(slot, h, target, token + 2, 15)
    send(h)
    p.interrupt = None
    assert not p.record(slot)[1] and not p.record(slot + 1)[1]
    send(h, 1111)
    assert p.record(slot) == (token + 2, 1, 0, 1111, 0)
    # The first use after a lease change must refresh the cached owner.
    # An uninterrupted burst should then need no external reads.
    before = p.index_reads
    for _ in range(32):
        send(h, 64)
    assert p.index_reads == before and p.record(slot)[1] == 33
    p.put(SLOTS + 8 * slot, 0)
    p.claim(511, h, target, token + 3, 15)
    send(h, 912)
    assert p.index_reads == before + 2 and p.record(511) == (token + 3, 1, 0, 912, 0)
    # Even a cache line with a matching hash must pass slot bounds and
    # cookie checks. Neither a bad index nor an old cookie can redirect a store.
    cache = CACHE + 8 * ((h ^ (h >> 7)) & 15)
    p.put(cache, p.read(cache) | 512)
    send(h, 162)
    p.put(cache + 4, token)
    send(h, 163)
    assert p.index_reads == before + 6 and p.record(511) == (token + 3, 3, 0, 1237, 0)
    # The order may change while the native call is in progress. It
    # never permits another hart to account or reopens a closed gate.
    p.put(hint, value | 15, 1)
    for start, end in [(GATE, INDEX_FIRST), (INDEX_FIRST, GATE), (INDEX_FIRST, 0)]:
        p.put(CTL + 16, start)
        initial = p.record(511)[1]
        p.interrupt = lambda: p.put(CTL + 16, end)
        send(h)
        p.interrupt = None
        assert p.record(511)[1] == initial + int(bool(end))
    p.put(CTL + 16, INDEX_FIRST)
    p.hart = 3
    initial = p.record(511)
    send(h)
    p.hart = 2
    send(h | 0x8000)
    assert p.record(511) == initial
    assert p.history == old.history
    return dict(
        order_transitions=3,
        cached_handoffs=32,
        cached_directory_reads=0,
        protected_cache_refills=3,
        alternate_selectors=len(costs),
        malformed_selectors_refused=3,
        native_equivalence=p.calls,
        maximum_alternate=max(costs),
        malformed_directory=len(mutations),
        malformed_hints=2,
        high_bit_rejected=True,
        stale_spill_rejected=True,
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
    assert cpu.mem_read(img.CDM4_INDEX, img.CDM4_INDEX_BYTES) == bytes(img.CDM4_INDEX_BYTES)
    assert rd(CTL - 4) == 0
    assert cpu.mem_read(HINT, 128) == bytes(128)
    assert rd(RAM + 0x4708) == 1 and rd(CTL) == 0x31445741 and not rd(CTL + 16)
    assert cpu.mem_read(SEQ, 0x1200) == bytes(0x1200)
    assert bytes(cpu.mem_read(RAM + 0x46F9, 2)) == bytes([3, 1])
    # Pin the five call parameters to the native handoff. Use nonzero
    # reason and source fields so the radio and hash bits stay independent.
    cards = [(0, 0, 12, 100, 512), (1, 1, 13, 101, 700), (1, 2, 14, 102, 1492)]
    # The DRAM alias is a device model. Copy the exact reserved section
    # from this boot and expose only the directory to the worker.
    cpu.mem_map(INDEX, img.CDM4_INDEX_BYTES, UC_PROT_READ)
    cpu.mem_write(INDEX, bytes(cpu.mem_read(img.CDM4_INDEX, img.CDM4_INDEX_BYTES)))
    cpu.mem_write(CACHE, bytes(128))
    selected = [(bucket(1), 0), (alternate(40, 9) + 1, 9), (303, 15)]
    ring_counts = [0, 0]
    observed = []
    for group, num, bss, wcid, length in cards:
        h = (1, 40, 127)[num]
        idx, place = selected[num]
        slot = SLOTS + 8 * idx
        cpu.mem_write(counter(idx), bytes(16))
        if place == 15:
            put(INDEX + h * 8, (h << 16) | 0x8000 | idx)
            put(INDEX + h * 8 + 4, num + 1)
            cpu.mem_write(HINT + h, bytes([16]))
        elif place:
            cpu.mem_write(HINT + h, bytes([place]))
        put(slot + 4, key(h, route(wcid, group, bss), place))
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
        idx = selected[num][0]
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
        placement=["home", "alternate", "spill"],
        bytes=sum(n for _, n in observed),
        rings=ring_counts,
        modeled_arrivals=True,
        physical=False,
    )


def sweep(p, previous=False):
    """Exercise every way on every set and send a fifth tag to a full set."""
    n = 128 if previous else 512
    base = RAM + 0x5C00 if previous else HINT if p.v2 else CTL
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
        h = hash_for(i // 4, way)
        if previous or p.v2 or p.v3:
            h = (way << shift) | ((i // 4) ^ (way if previous or p.v2 else way >> 1))
        band = int(i % 3 != 0)
        target = route(i + 1, band, i % 128)
        if previous:
            addr = RAM + 0x4800 + 40 * i
            p.put(addr + 4, h)
            p.put(addr + 8, target)
            p.put(addr, i + 1)
        else:
            assert (v2_bucket(h) if p.v2 else p.home(h)) + way == i
            p.claim(i, h, target, i + 1)
        rows.append((h, i + 1, band, i % 128, 64 + i))
    for i, args in enumerate(rows):
        first.append(p.send(*args))
        ways[i % 4].append(p.send(*args))
        if i % 4 == 3:
            # Next tag collides in the same set, with a matching route.
            miss = hash_for(i // 4, 4)
            if previous or p.v2 or p.v3:
                miss = (4 << shift) | ((i // 4) ^ (4 if previous or p.v2 else 2))
            misses.append(p.send(miss, *args[1:]))
    for i, args in enumerate(rows):
        addr = RAM + 0x4800 + 40 * i + 20 if previous else counter(i)
        assert struct.unpack("<QQ", p.cpu.mem_read(addr, 16)) == (2, args[-1] * 2)
    assert p.read(base + 28) == n // 4
    assert p.read(base + 20) == 2 * n + (n // 4 if previous or p.v2 else 0)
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
    holes = [(RAM + 0x6000, 0x480), (RAM + 0x7000, 0x100)]
    for addr, size in holes:
        p.cpu.mem_write(addr, bytes([0x5A]) * size)
    result = sweep(p)
    for addr, size in holes:
        assert p.cpu.mem_read(addr, size) == bytes([0x5A]) * size
    assert result["miss_max"] <= 46 and p.index_reads == 0 and not any(p.cpu.mem_read(CACHE, 128))
    assert all(n <= limit for n, limit in zip(result["steady_max"], [89, 92, 94, 96]))
    # In addition to both carries together, handle either carry alone
    # and wrap the sequence counter while using the last slot in SRAM.
    for i in (0, 95, 96, 271, 272, 511):
        h = hash_for(i // 4, i % 4)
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
