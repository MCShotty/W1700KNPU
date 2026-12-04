"""Offline primary RX probe on checked loader publications (see PRIMARY_REAL_SERVICE.md)."""
import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from primary_rx_cases import (
    BUFFER_BYTES, CASES, EMPTY, FIRST_ID, FLAGS, FLOW, FRAGMENT, HOST_BYTES,
    NORMAL_CASES, PAYLOAD_OFFSET, REASON, RECORD_BYTES, SLOTS, STAT_OFFSETS, TOTAL,
    Attempt, Plan, cleanup_stores, dma_alias, metadata, payload, record, scheduler_args,
)

PUBLIC = 0x8400a3f6
PUBLISH, NATIVE_PUBLISH_CALL = 0x8400f8be, 0x8400a570
FREE, NATIVE_FREE_CALL = 0x84004d0e, 0x8400a58c
WRITER = 0x8400f528
SUCCESS_RET = (0x8400faa2, 0x8400f9b8)
BUSY_RET = (0x8400f98e, 0x8400fa32)
LOOK_LOAD = (0x8400f958, 0x8400f9fe)
DEFER_SITE, DEFER_TAIL, EPILOGUE, EPILOGUE_RET = 0x8400a5b6, 0x840528bc, 0x8400a4fa, 0x8400a516
TAIL_BYTES = bytes.fromhex('63940c006f70bbc383270d006f703bcf')
DEFER_PATH = (DEFER_SITE, DEFER_TAIL, DEFER_TAIL + 4, *range(EPILOGUE, EPILOGUE_RET + 2, 2))
SAVED = (8, 9, *range(18, 28))  # s0..s11, in native frame order
FRAME_REGS = (1, *SAVED)
FRAME_SIZE = 80
FIFO_PTR = (0x2aa8, 0x1f48)
FIFO_CURSOR = (0x2cec, 0x2aac)
STATS_PTR = (0x1f04, 0x1f18, 0x1f08)  # +18 in free uses the shared third table
STATS_NAMES = ('lane0', 'lane1', 'shared')
RING_CACHE = (0x4710, 0x470c)
RING_REFRESH = 0x46e1
LANE0_SRAM = 0x3e8a6000  # isolated backing, not a claim about live allocation
FREE_START, FREE_SIZE = 0x3fff, 0x8000
PAGE = 4096


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def same(actual, expected, detail):
    if actual != expected:
        i = next((i for i, (a, b) in enumerate(zip(actual, expected)) if a != b), min(len(actual), len(expected)))
        raise ValueError(f'{detail} at {i}: got {actual[i:i+5]!r}; expected {expected[i:i+5]!r}')


def signed(word, bits):
    return word - ((word >> (bits - 1)) << bits)


def jal_target(pc, word, rd):
    if word & 0xfff != (rd << 7) | 0x6f:
        return None
    imm = ((word >> 31) << 20) | (word & 0xff000) | (((word >> 20) & 1) << 11)
    imm |= ((word >> 21) & 0x3ff) << 1
    return (pc + signed(imm, 21)) & 0xffffffff


def jal_ra_target(pc, word):
    return jal_target(pc, word, 1)


def call_return(read, before, site, target):
    """Return PC proven by the two most recently executed instruction addresses.

    Understand direct JAL/C.JAL and the linked AUIPC + JALR call sequence.
    Refuse a guessed link even if the register happens to contain that value.
    'read' reads little-endian integers from the mapped text.
    """
    half = read(site, 2)
    if half & 3 != 3:
        size = 2
        if half & 0xe003 == 0x2001:  # RV32 c.jal
            imm = ((half >> 1) & 0x800) | ((half >> 7) & 0x10) | ((half >> 1) & 0x300)
            imm |= ((half << 2) & 0x400) | ((half >> 1) & 0x40) | ((half << 1) & 0x80)
            imm |= ((half >> 2) & 0xe) | ((half << 3) & 0x20)
            dest = (site + signed(imm, 12)) & 0xffffffff
            return site + size if dest == target else None
        if half & 0xf07f != 0x9002:  # c.jalr
            return None
        rs, offset = (half >> 7) & 31, 0
    else:
        size = 4
        word = read(site, size)
        dest = jal_ra_target(site, word)
        if dest is not None:
            return site + size if dest == target else None
        if word & 0x7fff != 0x00e7:  # jalr ra, imm(rs)
            return None
        rs, offset = (word >> 15) & 31, signed(word >> 20, 12)
    if not rs or before != site - 4:
        return None
    upper = read(before, 4)
    if upper & 0xfff != (rs << 7) | 0x17:  # AUIPC rs, upper
        return None
    dest = (before + (upper & 0xfffff000) + offset) & 0xfffffffe
    return site + size if dest == target else None


def is_ret(read, pc):
    half = read(pc, 2)
    return half == 0x8082 or (half == 0x8067 and read(pc, 4) == 0x00008067)


def _checkpoint(name, module):
    for root in Path(__file__).resolve().parents:
        path = root / 'research/checkpoints' / name
        if (path / (module + '.py')).is_file():
            if str(path) not in sys.path:
                sys.path.insert(0, str(path))
            break


def stage_modules():
    _checkpoint('2026-12-04-npu-stage-consumer', 'stage_views')
    import stage_views
    import stage_guest
    return stage_views, stage_guest


def primary_module():
    _checkpoint('2026-12-04-primary-rx-workers', 'primary_views')
    import primary_views
    return primary_views


@dataclass(frozen=True)
class View:
    name: str
    code: bytes
    data: bytes
    text: tuple | None = None

    def in_source(self, pc):
        return self.text is not None and pc is not None and self.text[0] <= pc < self.text[1]


def _candidate_text(code, staged, meta, base):
    entry, size = meta['entry'], meta['body_bytes']
    s, o = PUBLIC - base, entry - base
    end = o + size
    require(meta['site'] == PUBLIC and 0x84055200 <= entry < entry + size <= 0x84056000 and
            len(code) == len(staged) and s + 4 <= o < end <= len(code), 'Bad primary linked text range')
    require(code[s:s+4] == bytes.fromhex(meta['hook']) and jal_target(PUBLIC, int.from_bytes(code[s:s+4], 'little'), 0) == entry and
            sha256(code[o:end]).hexdigest() == meta['body_sha256'], 'Public detour or loaded primary text differs from build')
    require(sha256(staged).hexdigest() == meta['parent_code'] and staged[o:end] == bytes(size) and
            code[:s] == staged[:s] and code[s+4:o] == staged[s+4:o] and code[end:] == staged[end:],
            'Primary CODE is not the checked staged parent plus the linked text and detour')
    # The retired stock-like build must not qualify even on an empty case.
    # Inspect the real packed helper edge at an RV32IMAC instruction boundary.
    sites = []
    i = o
    while i < end:
        require(i + 2 <= end, 'Truncated linked instruction')
        half = int.from_bytes(code[i:i+2], 'little')
        if half & 3 != 3:
            i += 2
            continue
        require(i + 4 <= end and half & 0x1f != 0x1f, 'Truncated or non-RV32IMAC linked instruction')
        if jal_target(base + i, int.from_bytes(code[i:i+4], 'little'), 0) == DEFER_SITE:
            sites.append(base + i)
        i += 4
    require(len(sites) == 1, 'No unique linked no-link edge to selected defer site')
    return entry, entry + size


def _check_native(view, base):
    def text(pc, n):
        return view.code[pc-base:pc-base+n]

    for site, helper in ((NATIVE_PUBLISH_CALL, PUBLISH), (NATIVE_FREE_CALL, FREE)):
        require(jal_ra_target(site, int.from_bytes(text(site, 4), 'little')) == helper, f'Wrong native call at {site:#x}')
    require(jal_target(DEFER_SITE, int.from_bytes(text(DEFER_SITE, 4), 'little'), 0) == DEFER_TAIL and
            text(DEFER_TAIL, len(TAIL_BYTES)) == TAIL_BYTES and
            jal_target(DEFER_TAIL + 4, int.from_bytes(text(DEFER_TAIL + 4, 4), 'little'), 0) == EPILOGUE,
            'Not the selected lane-0 defer code')
    if view.text is None:
        require(text(PUBLIC, 4) == bytes.fromhex('5d7166d2'), 'Not the native public primary entry')


def _checked_views(sv, stage, views, primary):
    checked, _ = sv.check(views)
    by_name = {name: View(name, *pair) for name, pair in zip(sv.NAMES, checked, strict=True)}
    if primary is not None:
        pv = primary_module()
        selected, (code, data) = pv.check(primary)
        parent = by_name['selected']
        require(tuple(selected) == (parent.code, parent.data), 'Primary receipt names a different selected runtime parent')
        meta = pv.get(pv.HERE / 'PRIMARY_PAIR.json')['build']
        text = _candidate_text(code, by_name['consumer'].code, meta, stage.r.CODE)
        by_name['primary'] = View('primary', code, data, text)
    for view in by_name.values():
        _check_native(view, stage.r.CODE)
    return by_name


@dataclass
class Call:
    attempt: Attempt
    site: int | None
    link: int
    sp: int
    ret: int | None = None
    word: int | None = None


def _primary_type(stage):
    from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UcError
    from unicorn.riscv_const import UC_RISCV_REG_MSTATUS

    r = stage.r
    qbase = (LANE0_SRAM, r.PRIMARY)
    qsize, hsize = SLOTS * RECORD_BYTES, SLOTS * HOST_BYTES
    pages = tuple(r.STATS + i * PAGE for i in range(3))

    # Reuse the same RAM and device model underlying the staged probe. Only
    # _checked_views supplies inputs; do not widen Consumer's admission or
    # run its secondary fixture on the primary proposal.
    class Primary(r.Guest):
        def __init__(self, view, plan):
            super().__init__(view.code, view.data)
            self.view, self.plan, self.hart = view, plan, 3
            self.source_scheduler = jal_target(PUBLISH, int.from_bytes(view.code[0xf8be:0xf8c2], 'little'), 0) == 0x8405403c
            if self.source_scheduler:
                require(sha256(view.code[0x5403c:0x54170]).hexdigest() ==
                        '4468234fbc2d87e7884b457c00adf71169e38d7b1e9b2af8c99a133c933372c0' and
                        view.code[0x54102:0x54106].hex() == '83c50400' and view.code[0x5416e:0x54170].hex() == '8280',
                        'Wrong linked scheduler owner read or return')
            self.success_pc = 0x8405416e if self.source_scheduler else SUCCESS_RET[plan.lane]
            self.busy_pc = 0x8405416e if self.source_scheduler else BUSY_RET[plan.lane]
            self.look_pc = 0x84054102 if self.source_scheduler else LOOK_LOAD[plan.lane]
            self.pending = self.free_link = self.native_link = None
            self.frame = self.cut_pc = None
            self.await_defer = self.direct = self.cut_requested = False
            self.primary_hits = self.source_hits = self.writers = self.call_limit = 0
            self.calls, self.frees, self.free_returns, self.defer_steps = [], [], [], []
            self.clear, self.cursor, self.counters = [], [], []
            self.owners, self.looks, self.free_writes = [], [], []
            self.prepare()
            self.phase = 'primary'
            u = self.u
            u.hook_add(UC_HOOK_MEM_WRITE, self.shared, begin=qbase[0], end=qbase[0] + qsize - 1)
            for base in qbase:
                u.hook_add(UC_HOOK_MEM_READ, self.owner_load, begin=base, end=base + qsize - 1)
            u.hook_add(UC_HOOK_MEM_WRITE, self.counter_store, begin=pages[0], end=pages[-1] + PAGE - 1)
            for off in FIFO_CURSOR:
                u.hook_add(UC_HOOK_MEM_WRITE, self.cursor_store, begin=r.DATA + off, end=r.DATA + off + 1)
            for base in r.RINGS:
                u.hook_add(UC_HOOK_MEM_READ, self.ring_load, begin=base, end=base + hsize - 1)

        def read(self, addr, count):
            return bytes(self.u.mem_read(addr, count))

        def word(self, addr, width=4):
            return r.rd(self.u, addr, width)

        def reg(self, x):
            return self.u.reg_read(r.R[x])

        def stage_snapshot(self):
            return (self.read(r.STAGE, 128 * RECORD_BYTES), self.word(r.DATA + 0x4594),
                    self.word(r.STAGE_IN, 2), self.word(r.STAGE_OUT, 2))

        def qslot(self, ordinal):
            return qbase[self.plan.lane] + RECORD_BYTES * self.plan.fifo_at(ordinal)

        def hslot(self, index):
            return r.RINGS[self.plan.lane] + HOST_BYTES * index

        def abi9(self):
            return [self.reg(x) for x in range(10, 18)] + [self.word(self.reg(2))]

        def prepare(self):
            p, u = self.plan, self.u
            require(r.STATIC <= qbase[0] and qbase[0] + qsize <= qbase[1] and qbase[1] + qsize <= r.STAGE,
                    'Primary SRAM backing overlaps another queue')
            self.stage_before = self.stage_snapshot()
            self.refresh = self.word(r.DATA + RING_REFRESH, 1)
            self.host_heads = [19, 19]
            self.host_heads[p.lane] = p.host_head
            for j, (addr, ring) in enumerate(zip(qbase, r.RINGS, strict=True)):
                r.put(u, r.DATA + FIFO_PTR[j], addr)
                r.put(u, r.DATA + FIFO_CURSOR[j], p.fifo_at(0) if j == p.lane else 19, 2)
                u.mem_write(addr, EMPTY * SLOTS)
                require(((ring & 0x3fffffff) | 0x40000000) == ring, 'Unexpected ring alias')
                r.put(u, r.DATA + RING_CACHE[j], ring)
                r.put(u, r.MMIO + 0x180 + 16 * j, ring & 0x3fffffff)
                r.put(u, r.MMIO + 0x188 + 16 * j, self.host_heads[j])
                u.mem_write(ring, bytes(hsize))
            self.stats_before = []
            for j, (ptr, base) in enumerate(zip(STATS_PTR, pages, strict=True)):
                r.put(u, r.DATA + ptr, base)
                seed = b''.join(struct.pack('<I', 0x10200000 + j * 0x10000 + k) for k in range(PAGE // 4))
                u.mem_write(base, seed)
                self.stats_before.append(seed)
            r.put(u, r.DATA + 0x396c, r.POOL & 0x3fffffff)
            r.put(u, r.DATA + 0x1ba8, 6)
            r.put(u, self.gp + 0x7e0, r.FREE_IDS)
            r.put(u, self.gp + 0x7d8, FREE_START, 2)
            r.put(u, self.gp + 0x7e4, 7)
            u.mem_write(r.FREE_IDS, b'\xff' * FREE_SIZE)

            # Distinct sources (including an owned sibling in the other lane)
            # and destinations, even in the 257-offer success budget case.
            slots = tuple(dict.fromkeys(a.host for a in p.attempts))
            source_end = max(0x10000, ((FIRST_ID + p.offered + 1) * BUFFER_BYTES + PAGE - 1) & -PAGE)
            extra = max(0, len(slots) - 2)
            size = source_end + extra * PAGE
            if size > 0x10000:
                require(r.POOL + size <= r.DEST, 'Expanded isolated backing would overlap the host fixture')
                u.mem_map(r.POOL + 0x10000, size - 0x10000, r.RW)
            self.sources = []
            for j in range(p.offered + 1):
                src = r.POOL + BUFFER_BYTES * (FIRST_ID + j)
                content = (struct.pack('<I', metadata(j)) + b'\x6d' * (PAYLOAD_OFFSET - 4) + payload(j)
                           + b'\x6d' * (BUFFER_BYTES - PAYLOAD_OFFSET - TOTAL))
                u.mem_write(src, content)
                self.sources.append((src, content))
                addr = self.qslot(j) if j < p.offered else qbase[1 - p.lane] + 19 * RECORD_BYTES
                u.mem_write(addr, record(j))
            host_pages = (r.DEST, r.DEST2, *(r.POOL + source_end + i * PAGE for i in range(extra)))
            self.dests = dict(zip(slots, host_pages[:len(slots)], strict=True))
            for idx, dest in self.dests.items():
                u.mem_write(dest, b'\xa5' * PAGE)
                u.mem_write(self.hslot(idx), struct.pack('<6I', 0, 0, 0, dma_alias(dest), 0x11223344, 0x55667788))
            if p.busy_look is not None:
                r.put(u, self.hslot(p.busy_look), 1, 1)
            self.rings_before = [self.read(base, hsize) for base in r.RINGS]
            self.events.clear()
            self.io.clear()
            self.sem.clear()

        def checked_link(self, before, site, helper, native_site):
            if self.view.text is None:
                require(site == native_site, f'Not the native call to {helper:#x}')
            else:
                require(self.view.in_source(site) and self.view.in_source(self.reg(1)), 'Helper link is outside verified source text')
            link = call_return(self.word, before, site, helper)
            require(link is not None and self.reg(1) == link, f'Unproved executed call/link to {helper:#x} from {site:#x}')
            return link

        def scheduler_resume(self, prev):
            c = self.pending
            require(c.ret is not None and prev == c.ret and self.reg(2) == c.sp and self.reg(10) == c.attempt.word,
                    'Scheduler did not execute its selected return and reach the caller with the real status')
            c.word = self.reg(10)
            self.pending = None
            self.await_defer = c.attempt.result == 'busy' and not c.attempt.retire
            self.events.append('scheduler-return')

        def save_frame(self):
            self.frame = (self.reg(2), tuple(self.reg(x) for x in FRAME_REGS))

        def defer_step(self, pc, prev):
            require(self.await_defer and len(self.defer_steps) < len(DEFER_PATH) and
                    pc == DEFER_PATH[len(self.defer_steps)], f'Wrong real defer path at {pc:#x}')
            self.defer_steps.append(pc)
            if pc == DEFER_SITE:
                require(self.frame is not None and self.reg(25) == 0, 'No lane-zero native frame')
                if self.view.text is not None:
                    require(self.view.in_source(prev) and jal_target(prev, self.word(prev), 0) == pc,
                            'Source helper did not execute the no-link jump to the selected site')
                else:
                    require(prev == DEFER_SITE - 4, 'Did not enter native defer from the lane selection branch')
                sp, saved = self.frame
                require(self.reg(2) == sp - FRAME_SIZE and
                        tuple(self.word(self.reg(2) + 76 - i * 4) for i in range(len(saved))) == saved,
                        'Defer branch has the wrong 80-byte frame or saved register slots')
                self.events.append('defer-site')
            elif pc == DEFER_TAIL:
                self.events.append('defer-tail')
            elif pc == EPILOGUE:
                self.events.append('native-epilogue')
            elif pc == EPILOGUE_RET:
                sp, saved = self.frame
                require(is_ret(self.word, pc) and self.reg(2) == sp and
                        tuple(self.reg(x) for x in FRAME_REGS) == saved, 'Native epilogue failed to restore its exact frame')
                self.native_link = saved[0]
                self.await_defer = False

        def native_resume(self, pc, prev):
            require(pc == self.native_link and prev == EPILOGUE_RET, 'Native epilogue did not return to its real link')
            self.native_link = None

        def step(self, u, pc, n, ctx):
            if self.phase != 'primary':
                return super().step(u, pc, n, ctx)
            before, prev = self.before, self.pc
            self.before, self.pc = prev, pc
            require(pc not in (stage.SITE, stage.ENTRY, r.BLOCK, r.PRODUCE, r.ENQUEUE, r.INIT, r.CODE + 0x48f4),
                    f'Unexpected staging, initialization or diagnostic entry at {pc:#x}')
            if self.native_link is not None:
                self.native_resume(pc, prev)
            if self.pending is not None and pc == self.pending.link:
                self.scheduler_resume(prev)
            if self.free_link is not None and pc == self.free_link[0]:
                require(prev is not None and is_ret(self.word, prev) and self.reg(1) == pc and
                        self.reg(2) == self.free_link[1], 'Free did not return to its executed call link')
                self.free_returns.append(pc)
                self.free_link = None
                self.events.append('free-return')
            if pc == DEFER_SITE or 0 < len(self.defer_steps) < len(DEFER_PATH):
                self.defer_step(pc, prev)
            elif self.view.text is not None and pc in DEFER_PATH[1:]:
                raise ValueError('Entered native tail or epilogue without selected defer site')

            if self.await_defer and self.view.in_source(pc):
                half = self.word(pc, 2)
                if half == 0x715d or (half == 0x0113 and self.word(pc) == 0xfb010113):  # sp -= 80
                    require(self.frame is None, 'Multiple proposed defer frames')
                    if self.reg(1) != r.STOP:
                        require(self.checked_link(before, prev, pc, None) == self.reg(1), 'Unproved source defer link')
                    self.save_frame()
            if pc == r.CODE + 0x4212:
                return r.Guest.step(self, u, pc, n, ctx)  # established hart-ID CSR model only
            p = self.plan
            if pc == PUBLIC:
                self.primary_hits += 1
                require(not self.direct and self.reg(10) == p.lane and self.reg(1) == r.STOP, 'Wrong public entry or caller')
                if self.view.text is None:
                    self.save_frame()
            elif self.view.text is not None and pc == self.view.text[0]:
                require(prev == PUBLIC and self.reg(1) == r.STOP, 'Did not enter the verified source through the public detour')
                self.source_hits += 1
            elif pc == PUBLISH:
                j = len(self.calls)
                require(self.pending is None and self.free_link is None and j < self.call_limit, 'Unexpected scheduler entry')
                a = p.attempts[j]
                if self.direct:
                    require(prev is None and self.reg(1) == r.STOP, 'Not a direct native calibration call')
                    link = r.STOP
                else:
                    link = self.checked_link(before, prev, PUBLISH, NATIVE_PUBLISH_CALL)
                require(self.abi9() == scheduler_args(r.POOL, p.lane, a.ordinal), 'Wrong register or ninth stack argument')
                self.pending = Call(a, prev, link, self.reg(2))
                self.calls.append(self.pending)
                self.events.append('scheduler')
            elif pc in (self.success_pc, self.busy_pc):
                c = self.pending
                require(c is not None and c.ret is None and c.attempt.result != 'held' and
                        pc == (self.busy_pc if c.attempt.result == 'busy' else self.success_pc) and
                        self.reg(1) == c.link and self.reg(2) == c.sp and is_ret(self.word, pc), 'Unexpected scheduler ret')
                c.ret = pc
            elif pc == WRITER:
                require(self.pending is not None and self.pending.attempt.result != 'busy', 'Writer on a refused path')
                a = self.pending.attempt
                args = scheduler_args(r.POOL, p.lane, a.ordinal)
                require(self.abi9() == [self.hslot(a.host), *args[:2], *args[3:]], 'Wrong writer ABI or host lane')
                self.writers += 1
                self.events.append('writer')
            elif pc in (r.FENCE + 2, r.FENCE + 8):
                require(self.pending is not None and self.word(pc) == 0x0ff0000f, 'Missing real publisher fence')
                self.events.append('fence')
            elif pc == FREE:
                c = self.calls[-1] if self.calls else None
                j, ident = len(self.frees), self.reg(10)
                require(self.pending is None and self.free_link is None and c is not None and c.ret is not None and
                        c.attempt.retire and c.attempt.ordinal == j and ident == FIRST_ID + j and
                        self.read(self.qslot(j), RECORD_BYTES) == record(j), 'Wrong source lifetime or free argument')
                self.free_link = (self.checked_link(before, prev, FREE, NATIVE_FREE_CALL), self.reg(2))
                self.frees.append(ident)
                self.events.append('free')

            if self.cut_requested and self.copies.control & 2 and self.copies.post_reads == 1:
                require(self.pending is not None and self.pending.attempt.result == 'held' and self.pending.ret is None,
                        'GDMA cut outside unreturned scheduler call')
                self.cut_pc = pc
                self.events.append('gdma-held')
                u.emu_stop()

        def shared(self, u, op, addr, n, val, ctx):
            if self.phase != 'primary':
                return super().shared(u, op, addr, n, val, ctx)
            val &= (1 << (8 * n)) - 1
            if any(base <= addr < base + qsize for base in qbase):
                self.clear.append((addr, n, val))
                self.events.append('clear')
            elif r.FREE_IDS <= addr < r.FREE_IDS + FREE_SIZE:
                require(self.free_link is not None, 'Source-ID store outside real free call')
                self.free_writes.append((addr, n, val))
                self.events.append('source-id')
            else:
                c = self.pending
                kind = None if c is None else {8: 'extra', 4: 'info', 0: 'owner'}.get(addr - self.hslot(c.attempt.host))
                require(kind is not None and c.attempt.result == 'ok' and n == 4 and self.copies.finished and
                        not self.copies.control & 2 and self.copies.copies == self.writers,
                        f'Unexpected shared store or descriptor store before GDMA idle at {addr:#x}')
                self.events.append(kind)

        def host_io(self, u, op, addr, n, val, ctx):
            if self.phase != 'primary':
                return super().host_io(u, op, addr, n, val, ctx)
            require(n == 4, 'Partial host register access')
            if op == UC_MEM_READ:
                self.io.append(('r', addr - r.MMIO, self.word(addr)))
            else:
                self.io.append(('w', addr - r.MMIO, val & 0xffffffff))
                self.events.append('producer')

        def owner_load(self, u, op, addr, n, val, ctx):
            base = qbase[0] if addr < qbase[1] else qbase[1]
            if (addr - base) % RECORD_BYTES == 10:
                self.owners.append((addr, n, self.word(addr, n)))

        def ring_load(self, u, op, addr, n, val, ctx):
            if self.pc == self.look_pc:
                self.looks.append((addr, n, self.word(addr, n)))
                self.events.append('lookahead')

        def counter_store(self, u, op, addr, n, val, ctx):
            self.counters.append((addr, n, val & 0xffffffff))
            self.events.append(f'stats+{(addr - r.STATS) % PAGE:02x}')

        def cursor_store(self, u, op, addr, n, val, ctx):
            self.cursor.append((addr, n, val & ((1 << (8 * n)) - 1)))
            self.events.append('cursor')

        def invoke(self, entry, args, *, cut=False):
            # Routine-level call fixture. Ninth argument is supplied on the
            # stack only for the independent direct scheduler calibration.
            u, sp = self.u, r.TOP + 0x4000
            self.pc = self.before = self.frame = None
            self.cut_requested = cut
            for x in range(1, 32):
                u.reg_write(r.R[x], 0x51000000 + x)
            for x, val in ((1, r.STOP), (2, sp), (3, self.gp), *enumerate(args[:8], 10)):
                u.reg_write(r.R[x], val)
            u.reg_write(UC_RISCV_REG_MSTATUS, 8)
            u.mem_write(sp - 0x400, b'\xa5' * 0x500)
            if len(args) == 9:
                r.put(u, sp, args[8])
            try:
                u.emu_start(entry, r.STOP, count=600000 if self.plan.case == 'budget' else 150000)
            except UcError as ex:
                note = '; no scheduler caller return (not returned busy)' if self.pending is not None else ''
                raise ValueError(f'Guest fault at {u.reg_read(r.PC):#x}{note}; {self.events[-8:]}') from ex
            pc = u.reg_read(r.PC)
            if cut:
                require(pc == self.cut_pc and pc != r.STOP and self.pending is not None and
                        self.pending.ret is None and self.copies.control & 2 and self.copies.post_reads == 1,
                        'Did not observe a live, unreturned scheduler at the GDMA cut')
                return
            if self.direct and pc == r.STOP and self.pending is not None:
                self.scheduler_resume(self.pc)
            if self.native_link is not None:
                self.native_resume(pc, self.pc)
            require(self.pending is None, 'No scheduler caller return (not returned busy)')
            require(pc == r.STOP and self.reg(2) == sp and self.free_link is None and not self.await_defer,
                    f'Incomplete public or direct call at {pc:#x}')
            for x in SAVED:
                require(self.reg(x) == 0x51000000 + x, f'Callee-saved x{x} changed')

        def measure_writer(self):
            # Native selected publisher called directly, without the primary
            # consumer or cleanup/free path. Identify the real writer tables;
            # writer's ABI has a descriptor pointer, not a lane argument.
            require(self.view.name == 'selected', 'Writer calibration needs the checked selected control')
            self.direct, self.call_limit = True, 1
            a = self.plan.attempts[0]
            cut = a.result == 'held'
            self.invoke(PUBLISH, scheduler_args(r.POOL, self.plan.lane, a.ordinal), cut=cut)
            offsets = tuple((addr - r.STATS) % PAGE for addr, _, _ in self.counters)
            require(offsets in (((0x8c,), (0x8c, 0x34)) if cut else ((0x8c, 0x34, 0x38),)) and
                    self.counters[0][0] == pages[self.plan.lane] + 0x8c and
                    self.writers == self.copies.launches == len(self.calls) == 1 and self.copies.copies == int(not cut),
                    f'Unexpected direct scheduler/writer effects: {self.counters!r}')
            where = {off: (addr - r.STATS) // PAGE for off, (addr, _, _) in zip(offsets[1:], self.counters[1:], strict=True)}
            tables = self.check_stats([(self.plan.lane, 0x8c), *((where[off], off) for off in offsets[1:])])
            require(sum(sum(t.values()) for t in tables.values()) == len(offsets), 'Wrong direct writer increments')
            return where

        def check_stats(self, effects):
            tables = [bytearray(b) for b in self.stats_before]
            delta = {name: {f'+0x{off:02x}': 0 for off in STAT_OFFSETS} for name in STATS_NAMES}
            stores = []
            for table, off in effects:
                val = (struct.unpack_from('<I', tables[table], off)[0] + 1) & 0xffffffff
                struct.pack_into('<I', tables[table], off, val)
                stores.append((pages[table] + off, 4, val))
                delta[STATS_NAMES[table]][f'+0x{off:02x}'] += 1
            same(self.counters, stores, 'Wrong primary/scheduler/writer/free counter stores')
            require(all(self.read(addr, PAGE) == t for addr, t in zip(pages, tables, strict=True)) and
                    all(self.word(r.DATA + ptr) == addr for ptr, addr in zip(STATS_PTR, pages, strict=True)),
                    'Stats page or pointer mismatch')
            return delta

        def check_primary(self, turns, drained):
            p = self.plan
            reads = []
            for turn in turns:
                for a in turn.attempts:
                    reads.extend([(self.qslot(a.ordinal) + 10, 1, FLAGS)] * 2)  # ownership probe, then ABI flags
                if turn.empty_probe is not None:
                    reads.append((self.qslot(turn.empty_probe) + 10, 1, 0))
            same(self.owners, reads, 'Wrong owner/flag loads, lane or slot budget')
            cursor = r.DATA + FIFO_CURSOR[p.lane]
            same(self.cursor, [(cursor, 2, p.fifo_at(j + 1)) for j in range(drained)], 'Wrong cursor store or wrap')
            same(self.clear, [s for j in range(drained) for s in cleanup_stores(self.qslot(j))], 'Wrong cleanup or owner-clear order')
            for lane, base in enumerate(qbase):
                expected = bytearray(EMPTY * SLOTS)
                for slot, j in (((p.fifo_at(j), j) for j in range(drained, p.offered)) if lane == p.lane else [(19, p.offered)]):
                    off = slot * RECORD_BYTES
                    expected[off:off + RECORD_BYTES] = record(j)
                require(self.read(base, qsize) == expected and self.word(r.DATA + FIFO_PTR[lane]) == base and
                        self.word(r.DATA + FIFO_CURSOR[lane], 2) == (p.fifo_at(drained) if lane == p.lane else 19),
                        'Retained or inactive-lane record, FIFO, or cursor changed')
            require(self.stage_snapshot() == self.stage_before, 'Secondary queue/state changed')

        def check_free(self, n):
            image = bytearray(b'\xff' * FREE_SIZE)
            stores = []
            for i in range(n):
                ident, off = FIRST_ID + i, 2 * ((FREE_START + i) & FREE_START)
                struct.pack_into('<H', image, off, ident)
                stores.append((r.FREE_IDS + off, 2, ident))
            require(self.frees == list(range(FIRST_ID, FIRST_ID + n)) and self.free_writes == stores and
                    self.read(r.FREE_IDS, FREE_SIZE) == image and self.word(self.gp + 0x7e0) == r.FREE_IDS and
                    self.word(self.gp + 0x7d8, 2) == ((FREE_START + n) & FREE_START) and self.word(self.gp + 0x7e4) == 7 + n and
                    self.sem == [['request', 3, 24], ['grant', 3, 24], ['release', 3, 24]] * n and
                    all(self.read(addr, BUFFER_BYTES) == before for addr, before in self.sources),
                    'Free-list, semaphore, or source-buffer mismatch')

        def check_host(self, attempts, head, released):
            p = self.plan
            refresh = bool(self.refresh and attempts)
            io = [('r', 0x180 + 16 * j, b & 0x3fffffff) for j, b in enumerate(r.RINGS)] if refresh else []
            producer = 0x188 + 16 * p.lane
            for a in attempts:
                io.append(('r', producer, a.host))
                io.extend(('w', producer, k) for k in a.producer_writes)
            same(self.io, io, 'Wrong producer pulse, advance or MMIO lane')
            same(self.looks, [(self.hslot(a.look), 1, int(a.result == 'busy')) for a in attempts], 'Wrong lookahead')
            heads = self.host_heads.copy()
            heads[p.lane] = head
            require(self.word(r.DATA + RING_REFRESH, 1) == (0 if refresh else self.refresh) and
                    all(self.word(r.MMIO + 0x188 + 16 * j) == h for j, h in enumerate(heads)) and
                    all(self.word(r.DATA + off) == b for off, b in zip(RING_CACHE, r.RINGS, strict=True)),
                    'Wrong producer or scheduler cache refresh at boundary')
            successful = {a.host: a.ordinal for a in attempts if a.result == 'ok'}
            held = any(a.result == 'held' for a in attempts)
            rings, dma = [bytearray(b) for b in self.rings_before], []
            if released:
                rings[p.lane][p.busy_look * HOST_BYTES] = 0  # external host-space change only
            for idx, dest in self.dests.items():
                copied = b''
                if idx in successful:
                    j = successful[idx]
                    ctrl, info, extra = struct.unpack('<3I', self.read(self.hslot(idx), 12))
                    require(ctrl & 0x3fffffff == (1 | (TOTAL << 1) | (TOTAL << 15) | (1 << 29)) and
                            info & 0xfc1fffff == (FLOW | (REASON << 16) | (FRAGMENT << 26)) and
                            extra == metadata(j), 'Published host descriptor fields disagree with the record')
                    struct.pack_into('<3I', rings[p.lane], idx * HOST_BYTES, ctrl, info, extra)
                    copied = payload(j)
                require(self.read(dest, PAGE) == copied + b'\xa5' * (PAGE - len(copied)), 'Host payload or guard changed')
            for a in attempts:
                if a.result == 'ok':
                    dma.append([scheduler_args(r.POOL, p.lane, a.ordinal)[0], dma_alias(self.dests[a.host]), TOTAL])
            require(self.copies.launches == self.writers == len(dma) + int(held) and self.copies.copies == len(dma) and
                    self.copies.completed == dma and bool(self.copies.control & 2) == held and
                    all(self.read(b, hsize) == want for b, want in zip(r.RINGS, rings, strict=True)),
                    'Unexpected GDMA, host-ring store, or inactive-lane publication')

        def run(self, writer_tables, held34):
            p, boundaries = self.plan, []
            for i, turn in enumerate(p.turns):
                if i:
                    # Verify first-call state before only releasing the host's
                    # lookahead bit. No buffer/cursor/stats reseeding on retry.
                    addr = self.hslot(p.busy_look)
                    require(self.word(addr, 1) == 1, 'Retry did not start from the blocked host descriptor')
                    r.put(self.u, addr, 0, 1)
                self.call_limit += len(turn.attempts)
                self.invoke(PUBLIC, [p.lane], cut=p.case == 'held')
                attempts = p.attempts[:self.call_limit]
                words = [a.word for a in attempts]
                same([c.word for c in self.calls], words, 'Wrong scheduler attempts or returned statuses')
                defer = any(a.result == 'busy' and not a.retire for a in attempts)
                require(self.primary_hits == i + 1 and self.defer_steps == (list(DEFER_PATH) if defer else []) and
                        (self.pending is not None) == (p.case == 'held'), 'Wrong public calls, defer trace or incomplete call')
                events = [e for a in attempts for e in a.events(held34)]
                same(self.events, events, 'Wrong primary/service effect order')
                effects = []
                for event in events:
                    if event.startswith('stats+'):
                        off = int(event[6:], 16)
                        table = 2 if off == 0x18 else writer_tables[off] if off in (0x34, 0x38) else p.lane
                        effects.append((table, off))
                stats = self.check_stats(effects)
                self.check_primary(p.turns[:i+1], turn.drained)
                self.check_free(turn.drained)
                self.check_host(attempts, turn.host, bool(i))
                boundaries.append(dict(attempts=self.call_limit, drained=turn.drained, fifo_cursor=p.fifo_at(turn.drained),
                                       host_producer=turn.host, gdma_copies=self.copies.copies, free_count=len(self.frees)))
            stats_delta = {name: sum(t[name] for t in stats.values()) for name in stats['shared']}
            return dict(lane=p.lane, case=p.case, fifo_base=hex(qbase[p.lane]), isolated_lane0=p.lane == 0,
                        offered=p.offered, drained=p.drained, fifo_cursor=[p.fifo_at(0), p.fifo_at(p.drained)],
                        scheduler_attempts=len(self.calls), scheduler_returns=sum(c.ret is not None for c in self.calls),
                        scheduler_words=[hex(w) if w is not None else None for w in words],
                        scheduler_links=[hex(c.link) for c in self.calls],
                        scheduler_native_rets=[hex(c.ret) if c.ret is not None else None for c in self.calls],
                        defer_trace=list(map(hex, self.defer_steps)), held_pc=hex(self.cut_pc) if self.cut_pc else None,
                        stats_delta=stats_delta, stats_tables=stats,
                        host_producer=[p.host_head, p.turns[-1].host],
                        host_producer_writes=[v for op, _, v in self.io if op == 'w'],
                        gdma_launches=self.copies.launches, gdma_copies=self.copies.copies, free_count=len(self.frees),
                        boundaries=boundaries)

    return Primary


def qualify(views, *, primary=None, pairs=None, lanes=(0, 1), cases=NORMAL_CASES):
    """Check stage_views.inputs() and optionally primary_views.inputs(); return per-case rows."""
    sv, stage = stage_modules()
    checked = _checked_views(sv, stage, views, primary)
    choices = tuple(checked if pairs is None else pairs)
    cases = tuple(cases)
    plans = [Plan(lane, case) for lane in lanes for case in cases]
    require(choices and plans and all(name in checked for name in choices), 'Empty or unknown case/view selection')
    cpu = _primary_type(stage)
    writer = {}
    for lane in {p.lane for p in plans}:
        results = {a.result for p in plans if p.lane == lane for a in p.attempts}
        try:
            where = cpu(checked['selected'], Plan(lane, 'ok')).measure_writer() if results & {'ok', 'held'} else {}
            cut = cpu(checked['selected'], Plan(lane, 'held')).measure_writer() if 'held' in results else {}
            require(all(where[off] == page for off, page in cut.items()), 'Writer table changed at the early GDMA cut')
        except ValueError as ex:
            raise ValueError(f'selected direct scheduler, lane {lane}: {ex}') from ex
        writer[lane] = (where, 0x34 in cut)
    rows = []
    for name in choices:
        for p in plans:
            try:
                result = cpu(checked[name], p).run(*writer[p.lane])
            except ValueError as ex:
                raise ValueError(f'{name}, lane {p.lane}, {p.case}: {ex}') from ex
            rows.append(dict(view=name, **result))
    return rows


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--views', type=Path, help='stage runtime cache: {selected,reader,consumer}/{CODE,DATA}')
    cli.add_argument('--primary-views', type=Path, help='primary runtime cache: {selected,primary}/{CODE,DATA}')
    cli.add_argument('--pair', choices=('all', 'selected', 'reader', 'consumer', 'primary'), default='all')
    cli.add_argument('--lane', choices=('all', '0', '1'), default='all')
    cases = cli.add_mutually_exclusive_group()
    cases.add_argument('--case', choices=('matrix', *CASES), help='matrix = ok, busy, empty, retry, held; budget is opt-in')
    cases.add_argument('--empty', dest='case', action='store_const', const='empty', help='run only an unowned input')
    cli.set_defaults(case='matrix')
    args = cli.parse_args(argv)
    sv, _ = stage_modules()
    views = sv.inputs(args.views)
    primary = primary_module().inputs(args.primary_views) if args.primary_views is not None or args.pair == 'primary' else None
    for row in qualify(views, primary=primary, pairs=None if args.pair == 'all' else (args.pair,),
                       lanes=(0, 1) if args.lane == 'all' else (int(args.lane),),
                       cases=NORMAL_CASES if args.case == 'matrix' else (args.case,)):
        print(json.dumps(row, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
