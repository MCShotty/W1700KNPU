"""Offline RV32 transaction capture for the original W22 9da4 service."""
import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


PIN = 'e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54'
BASE, U32, PAGE = 0x84000000, 0xffffffff, 0x1000
BODY, BODY_END, BODY_RET = 0x84009da4, 0x84009fc8, 0x84009f12
POP, POP_END = 0x84004c16, 0x84004ccc
HANDOFF, HANDOFF_END, PUBLISH = 0x8400f1ea, 0x8400f528, 0x8400f1b4
POP_SITE, FWD_SITE = 0x84009e74, 0x84009eb6
EIGHT_SITE, TAIL_SITE = 0x84009f58, 0x84009f9e
EDGES = {POP_SITE: POP, FWD_SITE: HANDOFF, EIGHT_SITE: PUBLISH, TAIL_SITE: PUBLISH}
POP_RETS = (0x84004cb2, 0x84004cca)
FWD_RET, PUB_RETS = 0x8400f45e, (0x8400f1ca, 0x8400f1e8)
HART_CSR = 0xf14

RAM, GP = 0x3e900000, 0x3e9013a8
CURSOR, RX_PTR, RX_PUB = GP + 0x3d4, 0x3e901f28, 0x1fb50908
STAT_PTR = (0x3e901f04, 0x3e901f18, 0x3e901f08)
STAT = (RAM + 0x3000, RAM + 0x3200, RAM + 0x3400)
POOL_PTR, MISS, DIAG, WAIT_OVERRIDE = 0x3e902ab8, 0x3e9046d4, 0x3e904640, 0x3e9046f5
ID_RD, ID_SEL, ID_LIMIT = 0x3e901bb4, 0x3e901bb8, GP - 0x7e8
ID_PTR, ID_BOUND, ID_COUNT = GP + 0x7dc, GP + 0x7ec, GP + 0x7f0
TX_PTR = (0x3e9021ec, 0x3e90459c)
CMD_PTR = (0x3e901f38, 0x3e902abc)
TX_NEXT = (0x3e903978, 0x3e9021f4)  # RAM producer indices, uint16
CTRL_PTR = (0x3e904700, 0x3e9046fc)

RX_N, TX_N, ID_N, BLOCK = 1024, (512, 1024), 256, 0x800
RX = (0x46000000, 0x46008000)
IDS, STACK, END = 0x46200000, 0x46400000, 0x46510000
SP = STACK + 0xfc0
BAND_OUT = SP - 0x70 + 0x2b
TX = (0x46600000, 0x46610000)
CMD = (0x46800000, 0x46820000)
CTRL = (0x46b00000, 0x46b00020)  # inert synthetic control-word sinks
POOL = 0x93000000
POOL_SIZE = (2 * RX_N + ID_N + sum(TX_N)) * BLOCK
PORT, SELECTOR, HART, READBACK = 0x1ec03000, 0xb3, 2, 0x10000
SEM_RD = PORT + ((SELECTOR & 31) << 2)
SEM_ACQ, SEM_REL = SEM_RD + 0x180, SEM_RD + 0x200
TX_FREE, TX_OUTSTANDING = 0x80000000, 0x40800000
CREDIT0, RX_MISS0 = (11, 23), (31, 41)
MISS0, POP_COUNT0, POP_OK0, POP_EMPTY0 = 37, 7, 59, 61

AREAS = ((RAM, 0x5000), (RX[0], 2 * RX_N * 32), (IDS, PAGE), (STACK, PAGE),
         (TX[0], TX_N[0] * 16), (TX[1], TX_N[1] * 16),
         (CMD[0], TX_N[0] * 128), (CMD[1], TX_N[1] * 128),
         (PORT, PAGE), (RX_PUB & -PAGE, PAGE), (CTRL[0], PAGE))
SNAPSHOT = tuple((a, n) for a, n in AREAS if a != STACK) + ((BAND_OUT, 1),)
ABI = (2, 3, 4, 8, 9, *range(18, 28))


def require(ok, message):
    if not ok:
        raise ValueError(message)


@dataclass(frozen=True)
class Code:
    data: bytes = field(repr=False)
    digest: str = field(init=False)

    def __post_init__(self):
        require(isinstance(self.data, bytes), 'CODE must be immutable bytes')
        digest = hashlib.sha256(self.data).hexdigest()
        require(digest == PIN, f'not the pinned full W22 CODE (W23_PARENT): {digest}')
        object.__setattr__(self, 'digest', digest)
        for lo, hi, pin in (
            (BODY, BODY_END, 'efa6050378dcba45d1eadd91b63a65f3de449177ce9d20c164c691688e5d0670'),
            (POP, POP_END, '09ee685408d9d21cdadfcfe40d7c7c6555f9e79c2489004a051761ae2953773b'),
        ):
            require(hashlib.sha256(self.region(lo, hi)).hexdigest() == pin,
                    f'original window mismatch at {lo:#x}')
        for site, target in EDGES.items():
            word = int.from_bytes(self.region(site, site + 4), 'little')
            delta = (((word >> 31) << 20) | (word & 0xff000) |
                     ((word >> 9) & 0x800) | ((word >> 20) & 0x7fe))
            if delta & (1 << 20):
                delta -= 1 << 21
            require((word & 0xfff) == 0xef and ((site + delta) & U32) == target,
                    f'not the native JAL ra at {site:#x}')
        csr = (HART_CSR << 20) | (2 << 12) | (12 << 7) | 0x73
        require(self.region(POP, POP + 4) == csr.to_bytes(4, 'little'), 'unexpected hart-ID opcode')
        for pc in (BODY_RET, *POP_RETS, *PUB_RETS, FWD_RET):
            require(self.region(pc, pc + 2) == b'\x82\x80', f'unexpected return at {pc:#x}')

    def region(self, lo, hi):
        require(BASE <= lo < hi <= BASE + len(self.data), 'window outside CODE')
        return self.data[lo - BASE:hi - BASE]


def load_code(path=None):
    path = os.environ.get('W23_PARENT') if path is None else path
    require(path, 'set W23_PARENT to the local full experimental W22 CODE file')
    return Code(Path(path).read_bytes())


@dataclass(frozen=True)
class Case:
    name: str
    ring: int
    band: int
    budget: int
    ready: int
    free_ids: int
    rx_start: int
    tx_start: int
    room: tuple = TX_N  # contiguous sign-negative entries, including the spare

    def __post_init__(self):
        require(self.ring in (0, 1) and self.band in (0, 1), 'ordinary RX rings / TX bands only')
        require(0 < self.budget <= U32 and 0 <= self.ready <= RX_N and
                0 <= self.free_ids <= ID_N - 1, 'unsupported service fixture')
        require(0 <= self.rx_start < RX_N and 0 <= self.tx_start < TX_N[self.band], 'bad cursor')
        require(len(self.room) == 2 and all(1 <= n <= cap for n, cap in zip(self.room, TX_N)),
                'each synthetic band must retain a spare slot')


def cases():
    fixtures = []
    for r in (0, 1):
        for n, b, rx, tx in ((1, r, 1023, TX_N[r] - 1), (7, 1-r, 241, TX_N[1-r] - 4),
                             (8, r, 1016, TX_N[r] - 8), (9, r, 1016, TX_N[r] - 8)):
            fixtures.append(Case(f'r{r}-{n}', r, b, n, n + 1, n + 2, rx, tx))
        fixtures.extend((Case(f'r{r}-none', r, r, 9, 0, 12, 49, 57),
                         Case(f'r{r}-empty', r, r, 9, 2, 0, 1023, 57)))
    fixtures.extend((
        Case('r0-127', 0, 1, 127, 132, 132, 1002, 1001),
        Case('r1-128', 1, 0, 128, 134, 132, 993, 491),
        Case('r1-cap129', 1, 0, 129, 134, 132, 993, 491),
        Case('r1-cap-u32', 1, 0, U32, 134, 132, 993, 491),
        Case('short-input', 1, 0, 40, 3, 32, 1020, 506),
        Case('empty-on-four', 0, 1, 12, 12, 3, 1020, 1021),
        Case('empty-on-eight', 0, 1, 12, 12, 7, 1016, 1017),
        Case('empty-on-nine', 1, 0, 12, 12, 8, 1016, 504),
        Case('all-busy-first', 1, 1, 9, 9, 12, 1023, 1023, (1, 1)),
        Case('all-busy-after-nine', 0, 0, 12, 12, 16, 1016, 509, (10, 1)),
    ))
    return {case.name: case for case in fixtures}


def positions(case):
    rx, tx = [67, 86], [41, 113]
    rx[case.ring], tx[case.band] = case.rx_start, case.tx_start
    return tuple(rx), tuple(tx)


def id_start(case):
    return ID_N - (1 if case.ring else 3)


def id_at(index):
    return 2 * RX_N + (37 * index + 11) % ID_N


def fields(ordinal):
    """Decoded fixture fields: byte length, tag, route, flag, hint."""
    route = 0x7ff if ordinal % 7 == 0 else 0x12 + ordinal % 31
    return (96 + (17 * ordinal) % 1300, 1 + ordinal % 4, route,
            ordinal % 2, (7 + ordinal) % 128)


def slot(memory, addr, size):
    for base, data in memory.items():
        off = addr - base
        if 0 <= off and off + size <= len(data):
            return data, off
    raise ValueError(f'address {addr:#x}/{size} outside fixture')


def put(memory, addr, size, value):
    data, off = slot(memory, addr, size)
    data[off:off + size] = value.to_bytes(size, 'little')


def seed(case):
    """Build the initial snapshot; no setup writes enter the transaction trace."""
    m = {a: bytearray(n) for a, n in AREAS}
    w = lambda a, v, n=4: put(m, a, n, v)
    rx_starts, tx_starts = positions(case)
    for r in (0, 1):
        start = rx_starts[r]
        w(CURSOR + 4*r, start)
        w(RX_PTR + 4*r, RX[r])
        w(RX_PUB + 16*r, (start - 1) % RX_N)
        w(STAT[r] + 0x104, CREDIT0[r])
        w(STAT[r] + 0x54, RX_MISS0[r])
        for j in range(RX_N):
            rx_index = (start + j) % RX_N
            at = RX[r] + 32*rx_index
            active = j < (case.ready if r == case.ring else 1)
            length, tag, route, flag, hint = fields(j)
            band = case.band if r == case.ring else r
            w(at + 4, TX_FREE | length if active else BLOCK)
            w(at + 8, POOL + (r * RX_N + rx_index)*BLOCK)
            w(at + 16, ((2*tag + band) << 25) | (route << 14))
            w(at + 24, (flag << 31) | (hint << 24))
    for b in (0, 1):
        start, n = tx_starts[b], TX_N[b]
        w(TX_PTR[b], TX[b])
        w(CMD_PTR[b], CMD[b])
        w(TX_NEXT[b], start, 2)
        w(CTRL_PTR[b], CTRL[b])
        w(CTRL[b] + 8, start)
        for j in range(n):
            at, cmd = TX[b] + 16*j, CMD[b] + 128*j
            available = (j - start) % n < case.room[b]
            w(at + 4, TX_FREE if available else TX_OUTSTANDING)
            if not available:
                # Prior outstanding entries: unique owners, distinct from RX and free IDs.
                old_id = 2*RX_N + ID_N + sum(TX_N[:b]) + j
                w(at, cmd & 0x1fffffff)
                w(cmd + 0x20, (old_id << 16) | 0x180)
                w(cmd + 0x24, 0x21010b)
                w(cmd + 0x28, 8)
                w(cmd + 0x30, POOL + old_id*BLOCK)
                w(cmd + 0x34, 96)
    for at, addr in zip(STAT_PTR, STAT):
        w(at, addr)
    w(STAT[2] + 0x50, POP_OK0)
    w(STAT[2] + 0x54, POP_EMPTY0)
    w(MISS, MISS0)
    w(POOL_PTR, POOL)
    w(DIAG, 0)
    w(WAIT_OVERRIDE, 0, 1)
    w(ID_RD, id_start(case), 2)
    w(ID_LIMIT, ID_N)
    w(ID_SEL, SELECTOR)
    w(ID_PTR, IDS)
    w(ID_COUNT, POP_COUNT0)
    w(ID_BOUND, (id_start(case) + case.free_ids + 1) % ID_N, 2)
    for i in range(ID_N):
        w(IDS + 2*i, id_at(i), 2)
    w(SEM_RD, READBACK)
    w(BAND_OUT, 0xa5, 1)
    return m


@dataclass(frozen=True)
class Event:
    kind: str
    origin: str
    pc: int
    words: tuple


@dataclass(frozen=True)
class Trace:
    code_sha256: str
    case: Case
    helpers: str
    stop: str
    pc: int
    ra: int
    result: Optional[int]
    events: tuple
    memory: dict = field(repr=False)

    def read(self, addr, size=4):
        data, off = slot(self.memory, addr, size)
        return int.from_bytes(data[off:off + size], 'little')


@dataclass(frozen=True)
class Frame:
    entry: int
    link: int
    abi: tuple
    origin: str
    rets: tuple


# Selected reads; all non-stack stores and the stack band byte are observed.
READ_PCS = frozenset((0x84009e2e, 0x84009e6e, 0x84009f4c, 0x84009f96,
                      0x84004c44, 0x84004c4a, 0x84004c52, 0x84004c72, 0x84004c9a,
                      0x8400f278, 0x8400f2f0, 0x8400f28c, 0x8400f304,
                      0x8400f34e, 0x8400f380, 0x8400f3f0, 0x8400f4c8, 0x8400f4ea,
                      0x8400f1c4, 0x8400f1e2))
FWD_FAST = ((HANDOFF, 0x8400f28e), (0x8400f2e6, 0x8400f350),
            (0x8400f37c, 0x8400f3f4), (0x8400f442, FWD_RET), (0x8400f4c2, 0x8400f526))


def run(code, case, helpers='native'):
    """Execute pinned 9da4+4c16; only the admitted handoff/publisher may be modeled."""
    require(isinstance(code, Code) and isinstance(case, Case), 'expected pinned Code and Case')
    require(helpers in ('native', 'fixed'), 'helpers must be native or fixed')
    import unicorn as u
    from unicorn import riscv_const as rv

    cpu = u.Uc(u.UC_ARCH_RISCV, u.UC_MODE_RISCV32)
    regs = tuple(getattr(rv, f'UC_RISCV_REG_X{i}') for i in range(32))
    pc_reg = rv.UC_RISCV_REG_PC
    cpu.mem_map(BASE, (len(code.data) + PAGE - 1) & -PAGE, u.UC_PROT_READ | u.UC_PROT_EXEC)
    cpu.mem_write(BASE, code.data)
    require(bytes(cpu.mem_read(BASE, len(code.data))) == code.data, 'CODE map differs from pinned input')
    for base, data in seed(case).items():
        cpu.mem_map(base, len(data), u.UC_PROT_READ | u.UC_PROT_WRITE)
        cpu.mem_write(base, bytes(data))
    cpu.mem_map(POOL, POOL_SIZE, u.UC_PROT_READ)  # only addresses, never read as packet data
    cpu.mem_map(END, PAGE, u.UC_PROT_READ | u.UC_PROT_EXEC)
    for i in range(1, 32):
        cpu.reg_write(regs[i], 0x1beb0010 + 17*i)
    for i, val in ((1, END), (2, SP), (3, GP), (10, case.ring), (11, case.budget)):
        cpu.reg_write(regs[i], val)

    def get(a, n=4):
        return int.from_bytes(cpu.mem_read(a, n), 'little')

    def r(i):
        return cpu.reg_read(regs[i]) & U32

    def abi():
        return tuple(r(i) for i in ABI)

    saved = abi()
    events, stores = [], []
    last, frame, stopped, failure = None, None, None, None

    def emit(kind, origin, pc, *words):
        events.append(Event(kind, origin, pc, words))

    def flush():
        # Unicorn's write hook is pre-store. Verify visibility before claiming this
        # guest store was applied; flush before handling the next boundary as well.
        for event in stores:
            a, n, value = event.words
            require(get(a, n) == value, f'store not visible after {event.pc:#x}')
            events.append(event)
        stores.clear()

    def modeled_write(entry, origin, addr, size, value):
        cpu.mem_write(addr, value.to_bytes(size, 'little'))
        require(get(addr, size) == value, 'fixed helper write not visible')
        emit('write', origin, entry, addr, size, value)

    def entry(previous, target):
        require(EDGES.get(previous) == target and r(1) == previous + 4 and frame is None,
                f'{target:#x} missing authentic caller edge/link')

    def on_code(_, pc, size, _arg):
        nonlocal last, frame, stopped
        flush()
        if pc == END:
            cpu.emu_stop()
            return
        previous, last = last, pc
        if frame and pc == frame.link:
            require(previous in frame.rets and r(1) == pc and abi() == frame.abi,
                    f'wrong return or ABI from {frame.entry:#x}')
            if frame.entry == POP:
                emit('pop-return', frame.origin, pc, previous, r(10))
            elif frame.entry == HANDOFF:
                require(r(10) == 0, 'non-ordinary handoff return')
                emit('handoff-return', frame.origin, pc, r(10), get(BAND_OUT, 1))
            else:
                emit('publish-return', frame.origin, pc)
            frame = None
        if pc == POP:
            entry(previous, POP)
            require(size == 4, 'unexpected hart-ID instruction size')
            emit('pop-enter', 'edge', pc, previous, r(1))
            frame = Frame(pc, r(1), abi(), 'original-pop', POP_RETS)
            # The original body makes the allocation decision. Only read-only mhartid is supplied.
            emit('csr', 'hart-model', pc, HART_CSR, HART)
            cpu.reg_write(regs[12], HART)
            cpu.reg_write(pc_reg, pc + 4)
            return
        if pc == HANDOFF:
            entry(previous, HANDOFF)
            args = tuple(r(i) for i in range(10, 15))
            pkt, length, source, meta, out = args
            local = r(27)  # s11, distinct from the still-unwritten gp cursor
            require(local < RX_N and meta == RX[case.ring] + local*32 + 16 and out == BAND_OUT and
                    0 < length <= BLOCK and source < 2*RX_N and pkt == POOL + source*BLOCK,
                    'out-of-fixture handoff operands')
            word, aux = get(meta), get(meta + 8)
            b = (word >> 25) & 1
            pos = get(TX_NEXT[b], 2)
            require(pos < TX_N[b] and get(TX_PTR[b]) == TX[b] and get(CMD_PTR[b]) == CMD[b],
                    'unqualified TX layout')
            nxt = (pos + 1) & (TX_N[b] - 1)
            desc = TX[b] + 16*pos
            now, next_word = get(desc + 4), get(TX[b] + 16*nxt + 4)
            emit('handoff-enter', 'edge', pc, previous, r(1), *args, b, pos, now, next_word,
                 get(out, 1))
            if not (now & next_word & 0x80000000):
                # Stop *at entry*, even in fixed mode. No first helper instruction and no return.
                emit('pending', 'boundary', pc, local, get(CURSOR + 4*case.ring))
                stopped = 'pending-next-handoff'
                cpu.emu_stop()
                return
            origin = f'{helpers}-handoff'
            frame = Frame(pc, r(1), abi(), origin, (FWD_RET,) if helpers == 'native' else (pc,))
            if helpers == 'fixed':
                cmd = CMD[b] + pos*128
                route = (word >> 14) & 0x7ff
                writes = ((out, 1, b),
                          (cmd + 0x24, 4, 0x210000 | (((word >> 26) & 15) << 8) | ((aux >> 24) & 127)),
                          (cmd + 0x20, 4, 0x180 | ((source & 0xffff) << 16) | ((aux >> 31) << 2)),
                          (cmd + 0x28, 4, 0xfff0008 if route == 0x7ff else (route << 16) | 8),
                          (cmd + 0x30, 4, pkt), (cmd + 0x34, 4, length & 0xfff),
                          (desc, 4, cmd & 0x1fffffff), (desc + 8, 4, 0),
                          (desc + 4, 4, TX_OUTSTANDING), (TX_NEXT[b], 2, nxt))
                for a, n, v in writes:
                    modeled_write(pc, origin, a, n, v)
                cpu.reg_write(regs[10], 0)
                cpu.reg_write(pc_reg, frame.link)
            return
        if pc == PUBLISH:
            entry(previous, PUBLISH)
            b, count = r(10), r(11)
            require(b in (0, 1) and 1 <= count <= 8 and get(CTRL_PTR[b]) == CTRL[b],
                    'unqualified band publish operands')
            pos = get(TX_NEXT[b], 2)
            require(pos < TX_N[b], 'bad publish index')
            emit('publish-enter', 'edge', pc, previous, r(1), b, count, pos)
            origin = f'{helpers}-publish'
            frame = Frame(pc, r(1), abi(), origin, (PUB_RETS[b],) if helpers == 'native' else (pc,))
            if helpers == 'fixed':
                # Count is a caller observation, not an operand used by original f1b4.
                modeled_write(pc, origin, CTRL[b] + 8, 4, pos)
                cpu.reg_write(pc_reg, frame.link)
            return
        if frame is None:
            allowed = BODY <= pc < BODY_END
        elif frame.entry == POP:
            allowed = POP < pc < POP_END
        elif frame.origin == 'native-handoff':
            allowed = any(lo <= pc <= hi for lo, hi in FWD_FAST)
        else:
            allowed = frame.origin == 'native-publish' and PUBLISH < pc < HANDOFF
        require(allowed, f'out-of-scope execution at {pc:#x}')

    def on_mem(_, access, addr, size, value, _arg):
        read = access == u.UC_MEM_READ
        require(not POOL <= addr < POOL + POOL_SIZE, 'unexpected packet-memory access')
        if PORT <= addr < PORT + PAGE:
            allowed = (last, addr, size, read) in (
                (0x84004c44, SEM_RD, 4, True), (0x84004c40, SEM_ACQ, 4, False),
                (0x84004cb0, SEM_REL, 4, False), (0x84004cc6, SEM_REL, 4, False))
            require(allowed, 'non-fixture semaphore access')
        if addr & -PAGE == RX_PUB & -PAGE:
            require(not read and addr == RX_PUB + 16*case.ring and size == 4 and
                    last in (0x84009f54, 0x84009f8c, 0x84009fc2), 'unexpected RX sink access')
        if CTRL[0] <= addr < CTRL[0] + PAGE:
            require(not read and size == 4 and (last, addr) in
                    ((0x8400f1c8, CTRL[0]+8), (0x8400f1e6, CTRL[1]+8)), 'unexpected TX sink access')
        origin = frame.origin if frame else 'body'
        if read:
            if last in READ_PCS:
                emit('read', origin, last, addr, size, get(addr, size))
        elif not STACK <= addr < STACK + PAGE or addr <= BAND_OUT < addr + size:
            stores.append(Event('write', origin, last, (addr, size, value & ((1 << (8*size)) - 1))))

    def on_intr(_, number, _arg):
        raise ValueError(f'unexpected CPU interrupt/trap {number}')

    def guarded(hook):
        def callback(*args):
            nonlocal failure
            if failure is None:
                try:
                    hook(*args)
                except Exception as exc:
                    failure = exc
                    cpu.emu_stop()
        return callback

    cpu.hook_add(u.UC_HOOK_CODE, guarded(on_code))
    cpu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, guarded(on_mem))
    cpu.hook_add(u.UC_HOOK_INTR, guarded(on_intr))
    try:
        cpu.emu_start(BODY, END, count=100_000)
    except u.UcError as exc:
        raise ValueError(f'CPU error at {cpu.reg_read(pc_reg):#x}') from (failure or exc)
    if failure is not None:
        raise failure
    flush()
    pc = cpu.reg_read(pc_reg)
    result = None
    if stopped is None:
        require(pc == END and last == BODY_RET and r(1) == END and abi() == saved and frame is None,
                f'no authentic service return (PC {pc:#x}, last {last!r})')
        stopped, result = 'returned', r(10)
        emit('return', 'body', pc, result)
    else:
        require(pc == HANDOFF and last == HANDOFF and r(1) == FWD_SITE + 4,
                'pending boundary did not retain its native PC/link')
    memory = {a: bytes(cpu.mem_read(a, n)) for a, n in SNAPSHOT}
    return Trace(code.digest, case, helpers, stopped, pc, r(1), result, tuple(events), memory)
