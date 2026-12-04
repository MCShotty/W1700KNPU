"""Native RX singleton differential on two published, offline image pairs."""
from dataclasses import asdict, dataclass
from hashlib import sha256
from struct import pack

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from reader_guest import FENCE, ORDER, Reader
import rx_native as r
from pair import SITE as ENQ_SITE, ENTRY as ENQ_BODY

D = r.DATA
READER_BODY, ALT_DETOUR = 0x84054400, 0x8400c96c
ACQUIRE, RELEASE = 0x840064b4, 0x8400651c
SEM_CELL, L = D + 0x21e0, r.LOCKPAGE
SPECIAL, STATION = 0x400, 0x0b
STATION_TABLE, ALT = 0x45200000, 0x45300000
ALT_SLOTS, PRIMARY_SLOTS, STAGE_HEAD = 2048, 512, 127
PRIMARY_HEAD, PRIMARY_PTR = D + 0x390a, D + 0x1f48
PRIMARY_INDEX = PRIMARY_SLOTS - 1
ALT_PTR, ALT_HEAD, GATE = D + 0x1f3c, D + 0x46e4, D + 0x2a78
STATION_PTR = D + 0x1fdc + (STATION >> 3) * 4
SPECIAL_PTR = D + 0x458c
REC_HEAD, ACK_COUNT = D + 0x1f40, D + 0x3908
REC_SLOT = r.RECYCLE + 2 * 8191
BLOCK, RAW = r.BANK + 3 * 128, r.BANK_NC + 3 * 128
IND_HEAD, GEN, SERIAL = 31, 3, 0x415
IND_SLOT = r.IND + 8 * IND_HEAD
ID, OLD_ID = r.IDS
SOURCE = r.POOL + 2048 * ID
LENGTH, TAG = 389, 0x53
WORD4 = (1 << 30) | (LENGTH << 16) | (1 << 14) | (TAG << 4)
WORD_C = 1 << 25
ALT_STATS, RX_STATS, BLOCK_STATS = (r.STATS + k * 0x1000 for k in range(3))
ALT_STATS_PTR, RX_STATS_PTR, BLOCK_STATS_PTR = D + 0x1f04, D + 0x1f18, D + 0x1f08
STATS_PTRS = {ALT_STATS_PTR: ALT_STATS, RX_STATS_PTR: RX_STATS, BLOCK_STATS_PTR: BLOCK_STATS}
WAIT, DIVERTED = ALT_STATS + 0x110, ALT_STATS + 0x134
ATTEMPT, ACCEPT, MARKED = RX_STATS + 0x144, RX_STATS + 0x148, RX_STATS + 0x150
DROPPED, PRIMARY_OK, PRIMARY_BUSY, SEGMENTED_OK = (RX_STATS + k for k in (0x20, 0x18, 0x1c, 0x94))
BLOCK_CREDIT, SOURCE_FREE = BLOCK_STATS + 0x40, BLOCK_STATS + 0x18
SEEDS = {WAIT: 0xfffffffe, DIVERTED: 0x1234ffff, ATTEMPT: 0x7689ffff,
         ACCEPT: 0x1000ffff, MARKED: 0xffffffff, DROPPED: 0x6200ffff,
         PRIMARY_OK: 0xffff00ff, PRIMARY_BUSY: 0xffffffff, SEGMENTED_OK: 0xaabbccdd,
         BLOCK_CREDIT: 0x2020ffff, SOURCE_FREE: 0xffffffff}
AVAILABLE, OCCUPIED = 0xfe, 4
EMPTY_PRIMARY, FULL_PRIMARY = 0x9a, 0x9b  # the primary tests distinguish bit 0, not zero/nonzero
RETRIES, HOLD_BUDGET, CALL_BUDGET = 3, 8192, 50000
STIMULUS = 'synthetic_alt_slot_availability'
ENQUEUE_ARGS = (ID, LENGTH, 0, 0, 1, 2, LENGTH)


@dataclass(frozen=True)
class Case:
    name: str
    route: int
    gate: int
    mode: str
    mark: int = 0
    alt_head: int = 19


CASES = (
    Case('special-unmarked', SPECIAL, 0, 'primary'),
    Case('station-gate-open', STATION, 1, 'primary'),
    Case('station-gate-closed', STATION, 0, 'alt'),
    Case('station-mark-1', STATION, 0, 'primary', mark=1),
    Case('station-mark-2', STATION, 0, 'primary', mark=2),
    Case('alt-available-wrap', STATION, 0, 'alt', alt_head=2047),
    Case('alt-release-wrap', STATION, 0, 'release', alt_head=2047),
    Case('alt-held', STATION, 0, 'held', alt_head=2047),
    Case('primary-busy', STATION, 1, 'primary-busy'),
)


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def image_bytes(code, pc, n):
    return code[pc-r.CODE:pc-r.CODE+n]


def jump_target(code, pc):
    raw = image_bytes(code, pc, 4)
    w = int.from_bytes(raw, 'little')
    if len(raw) != 4 or w & 0xfff != 0x6f:  # JAL x0 only
        return None
    d = (w >> 31 << 20) | ((w >> 12 & 255) << 12) | ((w >> 20 & 1) << 11) | ((w >> 21 & 1023) << 1)
    return pc + d - ((d >> 20) << 21)


def roles(selected, reader):
    for pair in (selected, reader):
        need(isinstance(pair, (tuple, list)) and len(pair) == 2 and
             all(isinstance(b, bytes) and b for b in pair), 'Expected two (CODE bytes, DATA bytes) pairs')
    a, b = selected[0], reader[0]
    need(a != b, 'Self-comparison: identical CODE')
    need(image_bytes(a, r.PRODUCE, 4) == bytes.fromhex('31716ac9') and
         image_bytes(a, ENQ_SITE, 4) == bytes.fromhex('797122d4'), 'Selected image role mismatch')
    need(jump_target(b, r.PRODUCE) == READER_BODY and jump_target(b, ENQ_SITE) == ENQ_BODY and
         all(len(image_bytes(b, pc, 4)) == 4 for pc in (READER_BODY, ENQ_BODY)), 'Reader image role mismatch')


def w(a, n, v):
    return ['w', a, n, v]


def counter(a, delta=1):
    return w(a, 4, (SEEDS[a] + delta) & 0xffffffff)


def overlap(a, n, b, m):
    return a < b + m and b < a + n


class ObservedReader(Reader):
    """Observe the existing hooks, with no additional datapath emulation."""
    trace = None

    def step(self, u, pc, n, context):
        if self.trace is None:
            return super().step(u, pc, n, context)
        cache, fences = len(self.cache_ops), len(self.indication_fences)
        super().step(u, pc, n, context)
        self.trace.step(u, pc, n, self.cache_ops[cache:], self.indication_fences[fences:])

    def lock_io(self, u, op, a, n, v, context):
        # Record the native read and the existing fixture's backing word in
        # one hook, after the checked fixture models its response.
        super().lock_io(u, op, a, n, v, context)
        if self.trace is not None:
            self.trace.lock(u, op, a, n, v)


class Trial:
    def __init__(self, pair, case, cohort):
        self.c, self.cohort = case, cohort
        self.g = g = ObservedReader(*pair)
        self.require(g.is_reader == (cohort == 'reader'), 'wrong identified reader cohort')
        g.init()
        self.u = u = g.u
        self.primary = r.PRIMARY + 12 * PRIMARY_INDEX
        self.stage = r.STAGE + 12 * STAGE_HEAD  # unrelated segmented FIFO guard
        self.alt = ALT + 16 * case.alt_head
        self.primary_route = case.mode in ('primary', 'primary-busy')
        self.full = case.mode == 'primary-busy'
        self.primary_owner = FULL_PRIMARY if self.full else EMPTY_PRIMARY
        self.alt_owner = OCCUPIED if case.mode in ('release', 'held') else AVAILABLE
        self.ticket = (SERIAL << 16) | case.route
        self.meta = (case.mark << 28) | (TAG << 17) | (LENGTH << 3) | 6
        k = SERIAL & 1023
        self.adt = (r.ADDRESS + 8 * k if case.route == SPECIAL else
                    STATION_TABLE + 8 * (((case.route & 7) << 10) | k))
        self.adt_word = ((SERIAL >> 10) << 24) | (1 << 4)
        self.fc, self.fn = g.gp + 0x7d8, g.gp + 0x7e4
        self.seed()
        self.regions = (
            ('DATA', D, 65536), ('stats', r.STATS, 0x3000), ('software FIFO RAM', r.STATIC, 0xc0000),
            ('alternate', ALT, ALT_SLOTS * 16), ('source pages', r.POOL, 65536),
            ('radio block', r.BANK, 4096), ('indications', r.IND, 0x3000),
            ('special table', r.ADDRESS, 0x2000), ('station table', STATION_TABLE, 65536),
            ('block credits', r.RECYCLE, 0x4000), ('free IDs', r.FREE_IDS, 32768),
            ('test ports', r.PORT, 4096), ('host MMIO', r.MMIO, 4096),
            ('destination 0', r.DEST, 4096), ('destination 1', r.DEST2, 4096),
            *[(f'host ring {j}', b, r.RING_BYTES) for j, b in enumerate(r.RINGS)],
        )
        self.before = [bytes(u.mem_read(a, n)) for _, a, n in self.regions]
        self.queue_reads = ((ALT, ALT_SLOTS * 16), (r.PRIMARY, PRIMARY_SLOTS * 12),
                            (r.STAGE, 128 * 12), (PRIMARY_HEAD, 2), (ALT_HEAD, 2), (GATE, 1))
        self.input_reads = ((GATE, 1), (SPECIAL_PTR, 4), (STATION_PTR, 4), (self.adt, 8),
                            (IND_SLOT, 8), (BLOCK + 0x7c, 4), (RAW, 24), (ALT_PTR, 4),
                            (PRIMARY_PTR, 4), *[(a, 4) for a in (*STATS_PTRS, *SEEDS)])
        self.tape, self.free_io, self.loads, self.entries = [], [], [], []
        self.polls, self.busy_hooks, self.fences, self.detour = [], [], [], []
        self.singleton_pc = g.symbols.get('rxr_singleton')
        self.require(not g.is_reader or (self.singleton_pc is not None and
                     READER_BODY <= self.singleton_pc < g.body_end), 'missing candidate singleton symbol')
        self.singleton_ra = self.active = self.release_hook = None
        self.steps = 0
        u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.memory)
        g.phase, g.hart, g.trace = 'indication', 0, self

    def require(self, ok, msg):
        need(ok, f'{self.c.name}/{self.cohort}: {msg}')

    def seed(self):
        u, c = self.u, self.c
        u.mem_map(STATION_TABLE, 65536, r.RW)
        u.mem_map(ALT, ALT_SLOTS * 16, r.RW)
        u.mem_write(ALT, pack('<4I', AVAILABLE, OLD_ID, (137 << 3) | 4, 0xa5a5a5a5) * ALT_SLOTS)
        u.mem_write(self.primary, pack('<IHHHBB', OLD_ID, 0xa55a, 137, 137, self.primary_owner, 0x5a))
        for a, v, n in (
            (ALT_PTR, ALT, 4), (ALT_HEAD, c.alt_head, 2), (self.alt, self.alt_owner, 4),
            (GATE, c.gate, 1),  # isolated input; ordinary native load, never overridden
            (STATION_PTR, STATION_TABLE, 4), (SPECIAL_PTR, r.ADDRESS, 4),
            (PRIMARY_HEAD, PRIMARY_INDEX, 2), (r.STAGE_IN, STAGE_HEAD, 2), (r.STAGE_OUT, STAGE_HEAD, 2),
            (r.IND_PTR, r.IND, 4), (r.IND_IDX, IND_HEAD, 4), (r.IND_GEN, GEN, 1),
            (IND_SLOT, self.ticket | (c.mark << 28), 4), (IND_SLOT+4, (GEN << 29) | 1, 4),
            (self.adt, BLOCK, 4), (self.adt+4, self.adt_word, 4),
            (BLOCK+4, WORD4, 4), (BLOCK+0xc, WORD_C, 4), (BLOCK+0x10, ID, 2),
            (D+0x396c, r.POOL & 0x3fffffff, 4), (D+0x2ce4, r.BANK, 4), (D+0x4634, r.RECYCLE, 4),
            (REC_HEAD, 8191, 2), (REC_SLOT, 0xffff, 2),
            (D+0x4610, r.PORT, 4), (D+0x2a9c, r.PORT+0x100, 4), (ACK_COUNT, 0, 1),
            (SEM_CELL, 8, 4), (D+0x21f0, 1, 2), (D+0x1ba8, 6, 4),
            (self.g.gp+0x7e0, r.FREE_IDS, 4), (self.fc, 0x3fff, 2), (self.fn, 7, 4),
            *[(a, v, 4) for a, v in STATS_PTRS.items()], *[(a, v, 4) for a, v in SEEDS.items()],
        ):
            r.put(u, a, v, n)
        # The mapped input block is already valid. Do not write block+0x7c or host READY.
        self.ready_word = r.rd(u, BLOCK+0x7c)
        self.require(not self.ready_word & 0x80000000, 'input block is not ready')
        for ident, length in ((ID, LENGTH), (OLD_ID, 137)):
            wire = (pack('<8I', (2 << 27) | length, 0, 128, 0, 0, 0, 0, 0) + r.ETH_HEADER +
                    bytes((j * 13 + ident) & 255 for j in range(length - 32 - len(r.ETH_HEADER))))
            u.mem_write(r.POOL + 2048 * ident, pack('<I', 0x00140006) + b'\xa5' * 124 + wire)
        for a in (r.DEST, r.DEST2, r.FREE_IDS):
            u.mem_write(a, b'\xff' * 32768 if a == r.FREE_IDS else b'\xa5' * 4096)

    def memory(self, u, op, a, n, v, _):
        if overlap(a, n, L, 4096):  # observed via the checked peripheral hook
            return
        if op == UC_MEM_READ:
            inp = any(overlap(a, n, b, m) for b, m in self.input_reads)
            queue = any(overlap(a, n, b, m) for b, m in self.queue_reads)
            if inp or queue:
                v = r.rd(u, a, n)
                if inp:
                    self.loads.append([len(self.tape), a, n, v])
                if queue:
                    self.tape.append(['r', a, n, v])
                    if a == self.alt:
                        self.polls.append([self.steps, n, v])
        elif overlap(a, n, r.BANK_NC, 4096) or any(overlap(a, n, b, m) for _, b, m in self.regions):
            row = w(a, n, v & ((1 << (8*n))-1))
            free = self.active and self.active[0] == 'free'
            if free and (a in (self.fc, self.fn) or overlap(a, n, r.FREE_IDS, 32768)):
                self.free_io.append(row)
            else:
                self.tape.append(row)
            if a == WAIT:
                self.busy_hooks.append(self.steps)

    def lock(self, u, op, a, n, v):
        self.require(n == 4, 'wrong native semaphore width')
        row = ['r', a, n, r.rd(u, a, n)] if op == UC_MEM_READ else w(a, n, v & 0xffffffff)
        (self.free_io if self.active and self.active[0] == 'free' else self.tape).append(row)

    def step(self, u, pc, n, cache, fences):
        self.steps += 1
        if self.c.mode == 'release' and self.release_hook is None and len(self.busy_hooks) == RETRIES:
            self.synthetic_alt_slot_availability()
        if pc in (r.PRODUCE, READER_BODY, ENQ_BODY):
            self.entries.append(pc)
        if pc == ALT_DETOUR:
            self.detour.append([self.steps, pc])
        if pc == self.singleton_ra:
            self.singleton_ra = None
        if pc == self.singleton_pc:
            self.singleton_ra = u.reg_read(r.R[1])
        if fences:
            self.require(fences == [pc] and n == 4 and r.rd(u, pc) == FENCE, 'wrong executed fence')
            self.require(not self.g.is_reader or (self.singleton_ra is not None and
                         self.singleton_pc <= pc < self.g.body_end), 'fence outside candidate singleton')
            self.fences.append([len(self.tape), self.steps, pc, n, FENCE])
            self.tape.append(['fence', FENCE])
        self.tape.extend(['discard', operand] for operand in cache)
        if self.active and pc == self.active[1]:
            name = self.active[0]
            self.tape.append(['ret', name, u.reg_read(r.R[10])] if name == 'enqueue' else ['ret', name])
            self.active = None
        if pc in (r.ENQUEUE, r.FREE):
            self.require(self.active is None, 'unexpected nested enqueue/free')
            name, argc = ('enqueue', 7) if pc == r.ENQUEUE else ('free', 1)
            self.tape.append(['call', name, [u.reg_read(k) for k in r.R[10:10+argc]]])
            self.active = (name, u.reg_read(r.R[1]))
        if pc in (ACQUIRE, RELEASE):
            row = ['helper', 'acquire' if pc == ACQUIRE else 'release', pc, u.reg_read(r.R[10])]
            (self.free_io if self.active and self.active[0] == 'free' else self.tape).append(row)

    def prefix(self):
        return [counter(ATTEMPT), counter(ACCEPT), ['discard', RAW],
                *([counter(MARKED)] if self.c.mark else []), w(SOURCE, 4, self.meta),
                ['r', GATE, 1, self.c.gate],
                *([] if self.primary_route else [['r', ALT_HEAD, 2, self.c.alt_head]])]

    def owner_read(self, v):
        return ['r', self.alt, 4, v]

    def spins(self, n):
        return [row for i in range(1, n+1) for row in (self.owner_read(OCCUPIED), counter(WAIT, i))]

    def check_tape(self, want):
        if self.tape != want:
            i = next((i for i, (x, y) in enumerate(zip(self.tape, want)) if x != y),
                     min(len(self.tape), len(want)))
            self.require(False, f'tape[{i}] got {self.tape[i:i+1]}, want {want[i:i+1]}')

    def check_memory(self, tape):
        stores = []
        for row in tape:
            if row[0] == 'w':
                stores.append(row)
            elif row[0] == STIMULUS:
                stores.append(w(row[1], row[2], row[4]))
            elif row == ['ret', 'free']:
                stores.extend(e for e in self.free_io if e[0] == 'w')
        for (name, a, n), before in zip(self.regions, self.before):
            want = bytearray(before)
            for _, b, size, v in stores:
                if a <= b and b+size <= a+n:
                    want[b-a:b-a+size] = v.to_bytes(size, 'little')
            self.require(self.u.mem_read(a, n) == want, f'{name} bytes differ from ordered stores')

    def no_downstream(self):
        g = self.g
        self.require(not (g.io or g.publications or g.slots or g.copies.launches or g.diagnostics),
                     'unexpected host/GDMA/diagnostic activity')

    def held_prefix(self, at_release):
        n = len(self.busy_hooks)
        want = self.prefix() + self.spins(n)
        self.require(n >= RETRIES and (not at_release or n == RETRIES), 'no completed busy-wait witness')
        if not at_release and len(self.tape) == len(want) + 1:
            want += [self.owner_read(OCCUPIED)]
        self.check_tape(want)  # ALL events in the busy interval, not just the common prefix
        g = self.g
        self.no_downstream()
        self.require(not (g.chip or g.sem or g.in_calls or g.returned or self.active or self.free_io or
                          self.fences or self.detour), 'transfer/helper/ACK while held')
        self.require(r.rd(self.u, WAIT) == counter(WAIT, n)[3], 'busy increment has not committed')
        self.check_memory(want)
        return self.prefix() + self.spins(RETRIES)

    def synthetic_alt_slot_availability(self):
        # Only on the next instruction after the third native busy increment.
        # Never edit the PC, registers, owner-read result, or native delay.
        self.require(self.c.mode == 'release' and self.release_hook is None, 'invalid test release')
        self.held_prefix(at_release=True)
        before = r.rd(self.u, self.alt)
        self.require(before == OCCUPIED, 'missing occupied owner before test stimulus')
        r.put(self.u, self.alt, AVAILABLE, 4)
        after = r.rd(self.u, self.alt)
        self.require(after == AVAILABLE, 'missing isolated owner transition')
        self.tape.append([STIMULUS, self.alt, 4, before, after])
        self.release_hook = self.steps

    def completed_tape(self):
        p = self.prefix()
        if self.primary_route:
            a = self.primary
            p += [['call', 'enqueue', list(ENQUEUE_ARGS)], ['helper', 'acquire', ACQUIRE, SEM_CELL],
                  w(L+0x1a0, 4, 0x40), ['r', L+0x20, 4, 0x10000],
                  ['r', PRIMARY_HEAD, 2, PRIMARY_INDEX], ['r', a+10, 1, self.primary_owner]]
            release = [['helper', 'release', RELEASE, SEM_CELL], w(L+0x220, 4, 0)]
            if self.full:
                p += release + [counter(PRIMARY_BUSY), ['ret', 'enqueue', 1],
                                ['call', 'free', [ID]], counter(SOURCE_FREE), ['ret', 'free'], counter(DROPPED)]
            else:
                p += [w(a+6, 2, LENGTH), w(a+8, 2, LENGTH), w(a, 4, ID), w(a+4, 2, 0),
                      w(a+11, 1, 0), w(a+10, 1, 3), counter(PRIMARY_OK), w(PRIMARY_HEAD, 2, 0)]
                p += release + [['ret', 'enqueue', 0]]
        else:
            if self.c.mode == 'release':
                p += self.spins(RETRIES) + [[STIMULUS, self.alt, 4, OCCUPIED, AVAILABLE]]
            p += [self.owner_read(AVAILABLE), ['fence', FENCE], w(self.alt+4, 4, ID),
                  w(self.alt+8, 4, self.meta), ['fence', FENCE], w(self.alt, 4, OCCUPIED),
                  counter(DIVERTED), w(ALT_HEAD, 2, (self.c.alt_head+1) % ALT_SLOTS)]
        return p + [w(self.adt+7, 1, 255), w(REC_SLOT, 2, 3), w(REC_HEAD, 2, 0), counter(BLOCK_CREDIT),
                    w(r.PORT, 4, self.ticket), w(r.IND_IDX, 4, IND_HEAD+1), w(ACK_COUNT, 1, 1)]

    def check_counters(self, held):
        for a, seed in SEEDS.items():
            stores = [i for i, row in enumerate(self.tape) if row[:2] == ['w', a]]
            loads = [(i, n, v) for i, b, n, v in self.loads if b == a]
            pending = held and a == WAIT and len(self.polls) > len(stores)
            self.require(len(stores) <= len(loads) <= len(stores) + int(pending), f'counter load count at {a:#x}')
            for k, (i, n, v) in enumerate(loads):
                prev = stores[k-1] if k else -1
                stop = stores[k] if k < len(stores) else len(self.tape)
                self.require(prev < i <= stop and n == 4 and v == (seed+k) & 0xffffffff,
                             f'counter load width/value/order at {a:#x}')

    def check_helpers_and_inputs(self, held):
        g, u, c = self.g, self.u, self.c
        entries = [r.PRODUCE] + ([READER_BODY] if g.is_reader else [])
        self.require(g.reader_hits == entries and self.entries == entries +
                     ([ENQ_BODY] if g.is_reader and self.primary_route else []) and self.active is None,
                     'missing native entry/return')
        abi = [list(ENQUEUE_ARGS)] if self.primary_route else []
        self.require(g.cache_ops == [RAW] and g.abi_inputs == abi and [args for _, args in g.in_calls] == abi and
                     g.returned == ([ID] if self.full else []), 'wrong cache/enqueue/free ABI')
        sem = [[op, 0, 32] for op in ('request', 'grant', 'release')] if self.primary_route else []
        self.require(g.sem[:len(sem)] == sem, 'missing primary semaphore-32 protocol')
        tail = g.sem[len(sem):]
        if self.full:
            ops = ('request', 'grant', 'release')
            self.require(len(tail) == 3 and tail == [[op, 0, tail[0][2]] for op in ops], 'wrong native free lock protocol')
            bit = tail[0][2]
            lock = [e for e in self.free_io if e[0] in ('r', 'w') and L <= e[1] < L+4096]
            self.require(lock == [w(L+0x180+bit, 4, 0x40), ['r', L+bit, 4, 0x10000], w(L+0x200+bit, 4, 0)],
                         'wrong observed free semaphore I/O')
            ids = [e for e in self.free_io if e[0] == 'w' and r.FREE_IDS <= e[1] < r.FREE_IDS+32768]
            self.require(ids == [w(r.FREE_IDS + 2*0x3fff, 2, ID)] and r.rd(u, self.fc, 2) == 0 and
                         r.rd(u, self.fn) == 8, 'wrong native free credit')
        else:
            self.require(not (tail or self.free_io), 'unexpected semaphore/free activity')
        self.no_downstream()
        self.require([[a, v] for _, a, v in g.chip] == ([] if held else [[0, self.ticket]]), 'wrong native ticket ACK')
        ptr, base = (SPECIAL_PTR, r.ADDRESS) if c.route == SPECIAL else (STATION_PTR, STATION_TABLE)
        samples = [row[1:] for row in self.loads]
        for row in ([ptr, 4, base], [self.adt, 4, BLOCK], [self.adt+4, 4, self.adt_word],
                    [BLOCK+0x7c, 4, self.ready_word], [RAW+4, 4, WORD4], [RAW+0xc, 4, WORD_C],
                    [RAW+0x10, 2, ID], [RX_STATS_PTR, 4, RX_STATS], [GATE, 1, c.gate],
                    *([[BLOCK_STATS_PTR, 4, BLOCK_STATS]] if not held else []),
                    *([[PRIMARY_PTR, 4, r.PRIMARY]] if self.primary_route else [[ALT_STATS_PTR, 4, ALT_STATS]])):
            self.require(row in samples, f'absent native input load {row}')
        self.require(r.rd(u, GATE, 1) == c.gate, 'native gate was modified')
        self.check_counters(held)

    def check_alternate(self, held):
        c = self.c
        published = not held and not self.primary_route
        self.require(len(self.fences) == 2 * int(published), 'missing or extra executed alternate fences')
        if published and not self.g.is_reader:
            self.require([row[2] for row in self.fences] == [ORDER, ORDER+0x0c] and
                         len(self.detour) == 1 and self.detour[0][0] < self.fences[0][1],
                         'missing selected c96c fence detour')
        else:
            self.require(not self.detour, 'unexpected selected detour')
        self.require((self.release_hook is not None) == (c.mode == 'release'), 'unexpected test stimulus schedule')
        if c.mode == 'release':
            self.require(len(self.busy_hooks) == RETRIES and self.busy_hooks[-1] < self.release_hook < self.polls[-1][0],
                         'release not between native occupied and available loads')
        # One base load per observed poll, with an optional in-flight load at the budget cut.
        owners = [i for i, row in enumerate(self.tape) if row[:2] == ['r', self.alt]]
        bases = [[i, n, v] for i, a, n, v in self.loads if a == ALT_PTR]
        want = [[i, 4, ALT] for i in owners]
        self.require(bases == want or (held and bases == want + [[len(self.tape), 4, ALT]]),
                     'incorrect alternate base reloads')
        for i, step in enumerate(self.busy_hooks):
            if i+1 < len(self.polls):
                self.require(self.polls[i+1][0] - step >= 100, 'native countdown was not executed between polls')

    def execute(self):
        held = self.c.mode == 'held'
        budget = HOLD_BUDGET if held else CALL_BUDGET
        try:
            ret = self.g.call(r.PRODUCE, count=budget)
        except ValueError as exc:
            pc = self.u.reg_read(r.PC)
            in_loop = (self.singleton_ra is not None and self.singleton_pc <= pc < self.g.body_end
                       if self.g.is_reader else 0x8400c776 <= pc <= 0x8400c79e)
            if not held or str(exc) != f'Incomplete indication at {pc:#x}' or not in_loop:
                raise
            ret, comparable = None, self.held_prefix(at_release=False)
        else:
            self.require(not held and ret == 0, 'held slice returned, or incorrect public result')
            self.check_tape(self.completed_tape())
            self.check_memory(self.tape)
            comparable = self.tape
        self.check_helpers_and_inputs(held)
        self.check_alternate(held)
        u = self.u
        common = dict(ret=ret, tape=comparable, free_io=self.free_io, sem=self.g.sem, cache_discard=self.g.cache_ops,
                      source_meta=r.rd(u, SOURCE), primary_slot=bytes(u.mem_read(self.primary, 12)).hex(),
                      alt_slot=bytes(u.mem_read(self.alt, 16)).hex(), stage_slot=bytes(u.mem_read(self.stage, 12)).hex(),
                      primary_cursor=r.rd(u, PRIMARY_HEAD, 2), alt_cursor=r.rd(u, ALT_HEAD, 2),
                      stage_cursor=r.rd(u, r.STAGE_IN, 2))
        obs = dict(entries=self.entries, loads=self.loads, pc=u.reg_read(r.PC), budget=budget, code_hooks=self.steps,
                   fences=self.fences, detour=self.detour, singleton_pc=self.singleton_pc, alt_owner_loads=self.polls,
                   busy_stores=len(self.busy_hooks), busy_store_hooks=self.busy_hooks, busy_counter=r.rd(u, WAIT),
                   synthetic_release_hook=self.release_hook)
        return common, obs


def run(selected_pair, reader_pair):
    """Check identified loader publications; return JSON-compatible evidence or raise."""
    roles(selected_pair, reader_pair)
    pairs = {'selected': selected_pair, 'reader': reader_pair}
    result = dict(schema='rx-singleton-schedules/2', physical=False, primary_index=PRIMARY_INDEX,
                  images={name: dict(code_sha256=sha256(code).hexdigest(), data_sha256=sha256(data).hexdigest())
                          for name, (code, data) in pairs.items()}, cases={})
    for case in CASES:
        left, a = Trial(selected_pair, case, 'selected').execute()
        right, b = Trial(reader_pair, case, 'reader').execute()
        need(left == right, f'{case.name}: selected/reader differential mismatch')
        result['cases'][case.name] = dict(input=asdict(case), common=left, selected=a, reader=b)
    return result
