"""Persistent two-lane RV32 replay. Host TXP input, scheduling, GDMA and radio credits are modeled."""

from collections import Counter, deque
import ctypes as C
import errno
from hashlib import sha256
import json
import struct
from unicorn import (
    Uc,
    UC_ARCH_RISCV,
    UC_MODE_RISCV32,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_MEM_READ,
)
from unicorn import riscv_const as rv
from traffic import descriptor
from wire import CODE, DATA, MMIO, RINGS, STOP, SIZE, R, put, rd, RW, RX
from peer import GDMA, STAGES, META, WFD, WIRE, REGS, WIRE_DEPTH, bus, uncached
from npu_image import validate

LENGTHS = (64, 1500, 4095, 4096, 6143, 8191)


class Session:
    def __init__(self, lib, pair, depth, pins):
        self.lib = lib
        self.depth = depth
        self.u = u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        code, data = [(pair / n).read_bytes() for n in ("CODE.bin", "DATA.bin")]
        assert [sha256(b).hexdigest() for b in (code, data)] == [pins["code"], pins["data"]]
        validate(code, data, json.loads((pair / "manifest.json").read_bytes()))
        for a, n, perms in [
            (CODE, (len(code) + 4095) & ~4095, RX),
            (DATA, 65536, RW),
            (MMIO, 4096, RW),
            (GDMA, 4096, RW),
            (STOP, 4096, RX),
            (0x42000000, 16384, RW),
        ]:
            u.mem_map(a, n, perms)
        u.mem_write(CODE, code)
        u.mem_write(DATA, data)
        self.pending = [deque(), deque()]
        self.completed = set()
        self.serial = 0
        self.served = Counter()
        self.max_queued = [0, 0]
        self.blocked = 0
        self.copies = 0
        self.moves = [0, 0]
        self.staged = [0, 0]
        self.batch_sizes = Counter()
        self.dma = {}
        self.control = {}
        self.transfer = None
        self.done = 0
        self.signals = []
        for g in (0, 1):
            for addr, n in (
                (RINGS[g], depth[g] * SIZE),
                (STAGES[g], 512 * 16),
                (META[g], 512 * 128),
                (WFD[g], WIRE_DEPTH[g] * 16),
                (WIRE[g], WIRE_DEPTH[g] * 256),
                (REGS[g], 4096),
            ):
                u.mem_map(addr, n, RW)
            put(u, MMIO + 0xA0 + 16 * g, RINGS[g] & 0x3FFFFFFF)
            put(u, MMIO + 0xA4 + 16 * g, depth[g])
            put(u, MMIO + 0x180 + 16 * g, 0x1400000 + g * 0x100000)
        u.reg_write(R[1], STOP)
        u.emu_start(CODE + 0xF832, STOP, count=100)
        assert u.reg_read(rv.UC_RISCV_REG_PC) == STOP
        assert [rd(u, DATA + i) for i in (0x4728, 0x4724)] == list(depth)
        for g in (0, 1):
            for off, val in (
                (0x2A8C if g else 0x462C, 0),
                (0x390C if g else 0x395A, 0),
                (0x21F4 if g else 0x3978, 0),
            ):
                put(u, DATA + off, val, 2)
            for off, val in (
                (0x471C + g * 4, 0),
                (0x21E8 if g else 0x2ACC, STAGES[g]),
                (0x459C if g else 0x21EC, WFD[g]),
                (0x2AB4 if g else 0x2CF8, WIRE[g]),
                (0x46FC if g else 0x4700, REGS[g]),
            ):
                put(u, DATA + off, val)
            for i in range(512):
                put(u, STAGES[g] + 16 * i, bus(META[g] + 128 * i))
            for i in range(WIRE_DEPTH[g]):
                put(u, WFD[g] + 16 * i + 4, 1 << 31)
        for off, val in ((0x1F18, 0x42000800), (0x1F04, 0x42000000), (0x1F08, 0x42001000)):
            put(u, DATA + off, val)
        put(u, DATA + 0x46E0, 0, 1)
        assert code[0x4212:0x4216] == bytes.fromhex("732540f1")
        u.hook_add(UC_HOOK_CODE, self.hartid, begin=CODE + 0x4212, end=CODE + 0x4212)
        u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.gdma, begin=GDMA, end=GDMA + 4095)
        for base in (MMIO, *REGS):
            u.hook_add(UC_HOOK_MEM_WRITE, self.doorbell, begin=base, end=base + 4095)

    def hartid(self, u, pc, size, user):
        u.reg_write(R[10], self.hart)
        u.reg_write(rv.UC_RISCV_REG_PC, pc + 4)

    def gdma(self, u, kind, addr, size, val, user):
        off = addr - GDMA
        assert size == 4 and not u.reg_read(rv.UC_RISCV_REG_MSTATUS) & 8
        if kind == UC_MEM_READ:
            if off == 0x204:
                if self.transfer:
                    ch, src, dst = self.transfer
                    self.polls += 1
                    if self.polls == 2:
                        u.mem_write(uncached(dst), bytes(u.mem_read(uncached(src), 76)))
                        self.copies += 1
                        self.done |= 1 << ch
                        self.control[ch] = 0
                        self.transfer = None
                put(u, addr, self.done)
            else:
                assert off in (8, 24)
                put(u, addr, self.control.get(off // 16, 0))
        elif off == 0x204:
            self.done &= ~val
        else:
            ch, field = divmod(off, 16)
            assert (self.hart, ch) in ((3, 0), (2, 1)) and field in (0, 4, 8)
            self.dma[ch, field] = val
            if field == 8:
                assert self.transfer is None and val == 76 << 16 | 0x23
                self.transfer = (ch, self.dma[ch, 0], self.dma[ch, 4])
                self.control[ch] = val
                self.polls = 0

    def doorbell(self, u, kind, addr, size, val, user):
        assert size == 4
        self.signals.append((self.hart, addr, val))

    def worker(self, g, hart, success):
        self.hart = hart
        u = self.u
        for reg, val in (
            (R[1], STOP),
            (R[2], 0x42003F00),
            (R[10], g),
            (rv.UC_RISCV_REG_MSTATUS, 8),
        ):
            u.reg_write(reg, val)
        u.emu_start(CODE + (0xF638 if hart == 3 else 0xE87A), STOP, count=300000)
        assert u.reg_read(rv.UC_RISCV_REG_PC) == STOP and u.reg_read(R[10]) == success, (
            g,
            hart,
            self.moves,
            hex(u.reg_read(rv.UC_RISCV_REG_PC)),
        )

    def enqueue(self, band, path, owned=False):
        g, wcid, bss = path
        assert [wcid, bss] == [100 + band, 12 + band] and g == int(band != 0)
        serial = self.serial
        length = LENGTHS[serial % len(LENGTHS)]
        desc, row = descriptor(g, length)
        tx = bytearray(desc[16:92])
        token = 8192 + serial
        struct.pack_into("<I", tx, 4, wcid)
        struct.pack_into("<H", tx, 34, token)
        tx[36] = bss
        addr = 0x88000000 + serial * 8192
        for index, n in enumerate(row["segments"]):
            struct.pack_into("<I", tx, 40 + 4 * index, addr + sum(row["segments"][:index]))
        output = C.create_string_buffer(SIZE)
        q = self.pending[g]
        i = (self.moves[g] + len(q)) % self.depth[g]
        rc = self.lib.publish(band, i, len(q), owned, length, addr, bytes(tx), output)
        if owned or len(q) >= self.depth[g] - 5:
            assert rc == -errno.ENOSPC
            self.blocked += 1
            return False
        assert rc == i
        assert struct.unpack_from("<II", output.raw) == (1 | (76 << 1) | (length << 18), addr)
        slot = RINGS[g] + SIZE * i
        self.u.mem_write(slot, output.raw)
        q.append((i, band, bytes(tx), addr, length, token))
        self.max_queued[g] = max(self.max_queued[g], len(q))
        self.serial += 1
        return True

    def service(self, g, stall=False):
        u = self.u
        k = self.moves[g]
        i, band, tx, addr, length, token = self.pending[g][0]
        stage = STAGES[g] + 16 * (k % 512)
        wd = WFD[g] + 16 * (k % WIRE_DEPTH[g])
        output = WIRE[g] + 256 * (k % WIRE_DEPTH[g])
        self.signals.clear()
        before = self.copies
        if not self.staged[g]:
            assert rd(u, DATA + 0x471C + 4 * g) == i and not rd(u, stage + 12, 1)
            if stall:
                put(u, stage + 12, 1, 1)
                self.worker(g, 3, 0)
                assert (
                    rd(u, DATA + 0x471C + 4 * g) == i and not self.signals and before == self.copies
                )
                put(u, stage + 12, 0, 1)
            self.worker(g, 3, 1)
            count = min(128, len(self.pending[g]))
            assert self.copies - before == count, (k, g, self.copies - before, count)
            self.batch_sizes[count] += 1
            self.staged[g] = count
            assert self.signals == [
                (3, MMIO + 0xAC + g * 16, (i + j + 1) % self.depth[g]) for j in range(count)
            ]
            assert rd(u, DATA + 0x471C + 4 * g) == (i + count) % self.depth[g]
            # Execute the driver cleanup only for acknowledged host slots.
            # Omitting it lets the next wrap see stale ownership bits.
            for j in range(count):
                slot = (i + j) % self.depth[g]
                word = RINGS[g] + SIZE * slot
                ctrl = rd(u, word)
                clean = self.lib.cleanup(g, slot, ctrl)
                assert clean == ctrl & ~1
                put(u, word, clean)
            self.signals.clear()
        assert (
            rd(u, stage + 8, 2) == token
            and rd(u, stage + 10, 2) == length
            and rd(u, stage + 12, 1) == 1
        )
        assert rd(u, stage + 4) == addr
        before = self.copies
        self.worker(g, 2, 1)
        assert self.signals == [(2, REGS[g] + 8, (k + 1) % WIRE_DEPTH[g])], (
            self.signals[:4],
            len(self.signals),
            k,
            g,
        )
        self.staged[g] -= 1
        assert bytes(u.mem_read(output, 76)) == tx and rd(u, stage + 12, 1) == 0
        assert struct.unpack("<IIII", u.mem_read(wd, 16)) == (bus(output), 0x004C4048, addr, 0)
        assert self.copies == before + 1 and not self.transfer and self.done == 0
        # Return modeled radio credit only after verifying the entire handoff.
        put(u, wd + 4, 1 << 31)
        assert token not in self.completed
        self.completed.add(token)
        self.pending[g].popleft()
        self.served[band] += 1
        self.moves[g] += 1
        return band


def run(lib, pair, paths, spec, revision):
    depth = (C.c_uint * 4)()
    assert lib.init_queues(revision, depth) == 0
    machine = Session(lib, pair, list(depth)[:2], spec["checked_npu_pair"])
    cases = {}
    # Compare host TX service independently of PPE eligibility. r5 also
    # sends software-forwarded frames to mt76. Its default MLO link is
    # never substituted for the station actually submitting a packet.
    lookups = paths[f"r{revision}"]["lookups"]
    routes = {str(b): lookups[f"ap-{1 << b}"][str(b)] for b in range(3)}
    for case, entries in lookups.items():
        # A non-anchor MLO WCID is deliberately ineligible for direct TX.
        # Do not synthesize a separate AP destination for that link.
        if revision == 6:
            entries = {key: path for key, path in entries.items() if path is not None}
        start = machine.served.copy()
        for tick in range(12):
            for key, path in entries.items():
                source = path if revision == 6 else routes[key]
                assert machine.enqueue(int(key), source)
            while any(machine.pending):
                for g, q in enumerate(machine.pending):
                    if q:
                        machine.service(g, stall=(tick == 0))
        cases[case] = dict(machine.served - start)
        assert len(cases[case]) == len(entries) and set(cases[case].values()) == {12}
    for band in range(3):
        assert not machine.enqueue(band, routes[str(band)], owned=True)
    # Same offered 1024+1024 burst under both revisions, with all producer
    # credits held. Retry pressure is measured separately from FIFO order.
    for i in range(1024):
        for band in (0, 1 + i % 2):
            assert machine.enqueue(band, routes[str(band)]) == (i < depth[bool(band)] - 5)
    assert machine.max_queued == [n - 5 for n in depth[:2]]
    while any(machine.pending):
        for g, q in enumerate(machine.pending):
            if q:
                machine.service(g)
    # Both lanes cross 512 and 1024; alternate which upper band is busiest.
    gaps = {}
    for heavy in (1, 2):
        last = {}
        worst = Counter()
        for tick in range(1024):
            for band in (0, heavy if tick % 8 else 3 - heavy):
                assert machine.enqueue(band, routes[str(band)])
            for g in (0, 1):
                b = machine.service(g, stall=tick % 128 == 0)
                if b in last:
                    worst[b] = max(worst[b], tick - last[b])
                last[b] = tick
        assert worst == {0: 1, heavy: 2, 3 - heavy: 8}
        gaps[str(heavy)] = dict(worst)
    assert len(machine.completed) == machine.serial == sum(machine.served.values())
    assert machine.copies == machine.serial * 2 and not any(machine.staged)
    return dict(
        cases=cases,
        pair=spec["checked_npu_pair"],
        offered_to_workers=machine.serial,
        handed_to_radio=dict(machine.served),
        high_water=machine.max_queued,
        burst_refusals=machine.blocked - 3,
        owned_slot_refusals=3,
        batch_sizes=dict(machine.batch_sizes),
        radio_handoffs=machine.moves,
        gdma_copies=machine.copies,
        max_service_gap_ticks=gaps,
        physical=False,
        limits="Compiled host publication and cleanup, injected TXP, serialized RV32 harts, modeled GDMA, offered load and radio credits. No RF or silicon timings.",
    )
