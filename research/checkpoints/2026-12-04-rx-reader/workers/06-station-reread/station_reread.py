"""Offline station aperture tests. run(selected_pair, reader_pair) returns a JSON-ready dict.

For native use, put the rx-reader and prior fixture checkpoints on PYTHONPATH
and pass the selected_live and reader_live pairs from reader_build.published.
Importing this module (and running its input-oracle tests) needs no Unicorn or
images. All entries have zero record count: no FIFO init, READY manipulation,
record consumption, or consumer call is needed for this decoder-only trial.
"""
from dataclasses import dataclass
from hashlib import sha256
from typing import Optional

# Selected ABI (s2/s3); existing guest mappings (s4).
DATA = 0x3e900000
ROOTS, SPECIAL = DATA + 0x1fdc, DATA + 0x458c
STATS_PTR, CREDIT_STATS_PTR = DATA + 0x1f18, DATA + 0x1f08
IND_PTR, IND_IDX, IND_PHASE = DATA + 0x2aa0, DATA + 0x1fd4, DATA + 0x4590
TICKET_PORT, PRIMARY_PORT, ACK_COUNT = DATA + 0x4610, DATA + 0x2a9c, DATA + 0x3908
CREDIT_IDX, CREDIT_ORIGIN, CREDIT_PTR = DATA + 0x1f40, DATA + 0x2ce4, DATA + 0x4634
IND, ADDRESS, BANK, RECYCLE, PORT = 0x45000000, 0x45100000, 0x47400000, 0x47500000, 0x47600000
PRIMARY = IND + 8 * 1535
BLOCK = BANK + 3 * 128  # mapped word0 even when count is zero

# New RAM mappings in each private guest. A station aperture is eight lanes
# of 1024 eight-byte entries. No address here purports to be a board aperture.
ALT, OLD, NEW, GUARD = 0x45110000, 0x45200000, 0x45210000, 0x45220000
EXTRA_MAPS = ((ALT, 0x2000), (OLD, 0x10000), (NEW, 0x10000), (GUARD, 0x10000))
WATCH = ((ROOTS, 4 * 512), (SPECIAL, 4), (ADDRESS, 0x2000), *EXTRA_MAPS)
SELECTOR, ROOT = 0x40d, 0x3e9021e0  # group 0x81, lane 5; not special 0x400
FF = 0xff000000


@dataclass(frozen=True)
class Reaction:
    trigger: tuple  # ('load', address, width, value)
    writes: tuple   # (address, width, value) cells


class Once:
    def __init__(self, reaction):
        self.reaction = reaction
        self.fired = False

    def observe(self, event):
        if not self.fired and self.reaction and tuple(event) == self.reaction.trigger:
            self.fired = True
            return self.reaction.writes
        return ()


@dataclass(frozen=True)
class Case:
    name: str
    seed: tuple  # (address, width, value) cells
    reaction: Optional[Reaction] = None


def cases(stats):
    common = (
        (STATS_PTR, 4, stats), (stats + 0x144, 4, 10),
        (stats + 0x148, 4, 20), (stats + 0x14c, 4, 30),
        (IND_PTR, 4, IND), (IND_IDX, 4, 1535), (IND_PHASE, 1, 7),
        (TICKET_PORT, 4, PORT), (PRIMARY_PORT, 4, PORT + 0x100), (ACK_COUNT, 1, 127),
        (PORT, 4, 0xaaaaaaaa), (PORT + 0x108, 4, 0xbbbbbbbb),
        (CREDIT_IDX, 2, 8191), (CREDIT_ORIGIN, 4, BANK), (CREDIT_PTR, 4, RECYCLE),
        (RECYCLE + 2 * 8191, 2, 0xffff), (CREDIT_STATS_PTR, 4, stats + 0x1000),
        (stats + 0x1040, 4, 40), (SPECIAL, 4, ADDRESS), (ROOT, 4, OLD),
        # Wrong group/truncated group/0x400 group still select mapped RAM.
        *((ROOTS + 4 * g, 4, GUARD) for g in (0, 1, 0x80, 0x82)),
    )

    def make(name, selector, first, count, rows, reaction=None):
        words = ((PRIMARY, 4, (first << 16) | selector), (PRIMARY + 4, 4, (7 << 29) | count))
        slots = tuple(cell for a, g in rows for cell in ((a, 4, BLOCK), (a + 4, 4, g << 24)))
        return Case(name, common + words + slots, reaction)

    def station_rows(off, g):
        # Decoys for missing lane, wrong group and erroneous special routing.
        return [(OLD + off, g), (OLD + off - 0xa000, g), (GUARD + off, g), (ADDRESS + off - 0xa000, g)]

    rows = [row for off in (0xbfe0, 0xbfe8, 0xbff0, 0xbff8, 0xa000)
            for row in station_rows(off, 0 if off == 0xa000 else 3)]
    yield make('station_wrap', SELECTOR, 4092, 5, rows)  # ACK 4095, then ACK 0
    off = 0xa0a8  # lane 5, low row 0x15 of ticket 0x815 (generation 2)
    move = Reaction(('load', OLD + off + 4, 4, FF), ((ROOT, 4, NEW),))
    for name, old, new in (('station_ff_match', 255, 2), ('station_ff_wrong_gen', 255, 3),
                           ('station_ff_still_ff', 255, 255), ('station_non_ff', 1, 2)):
        yield make(name, SELECTOR, 0x815, 1, station_rows(off, old) + [(NEW + off, new)], move)

    # During ticket 0x815's FF read, publish to its original slot while replacing
    # the base cell. The replacement is wrong for 0x815 but valid for 0x816.
    rows = [(ADDRESS + 0xa8, 255), (ALT + 0xa8, 3), (ADDRESS + 0xb0, 3),
            (ALT + 0xb0, 2), (GUARD + 0xa8, 2), (GUARD + 0xb0, 2)]
    move = Reaction(('load', ADDRESS + 0xac, 4, FF), ((SPECIAL, 4, ALT), (ADDRESS + 0xac, 4, 2 << 24)))
    yield make('special_ff_retains_base', 0x400, 0x815, 2, rows, move)


def oracle(case):
    """Pure projection from packed inputs, not a substitute for either execution."""
    mem, trace = {}, []
    latch = Once(case.reaction)

    def put(a, n, v):
        for i, b in enumerate(v.to_bytes(n, 'little')):
            mem[a + i] = b

    def get(a, n=4):
        return int.from_bytes(bytes(mem[a + i] for i in range(n)), 'little')

    def write(kind, a, n, v):
        put(a, n, v)
        trace.append([kind, a, n, v])

    def store(a, n, v):
        write('store', a, n, v)

    def load(a):
        row = ['load', a, 4, get(a)]
        trace.append(row)
        for cell in latch.observe(row):
            write('external', *cell)
        return row[3]

    for cell in case.seed:
        put(*cell)
    idx, stats = get(IND_IDX), get(STATS_PTR)
    primary = get(IND_PTR) + 8 * idx
    w0, w1 = get(primary), get(primary + 4)
    phase, count = w1 >> 29, w1 & 0x1fff
    if phase != get(IND_PHASE, 1) or not count:
        raise ValueError('not an admitted, nonempty primary stimulus')
    selector, first = w0 & 0xfff, (w0 >> 16) & 0xfff
    store(stats + 0x144, 4, get(stats + 0x144) + 1)
    store(stats + 0x148, 4, get(stats + 0x148) + 1)
    if idx == 1535:
        store(IND_PHASE, 1, (phase + 1) & 7)
    for i in range(count):
        ticket = (first + i) & 0xfff
        row = ticket & 0x3ff
        base = load(SPECIAL)  # selected loads this even on station tickets
        root = None if selector == 0x400 else ROOTS + 4 * (selector >> 3)
        if root is not None:
            row |= (selector & 7) << 10
            base = load(root)
        a = base + 8 * row
        hi = load(a + 4)
        if hi >> 24 == 255:
            if root is not None:
                a = load(root) + 8 * row
            hi = load(a + 4)
        if hi >> 24 == ticket >> 10:
            if (hi >> 4) & 0x7ff:
                raise ValueError('test oracle only supports zero-count slots')
            load(a)  # selected word0 LOAD precedes its count-zero branch
        else:
            store(stats + 0x14c, 4, get(stats + 0x14c) + 1)
        store(a + 7, 1, 255)
        if (i + 1) % 4 == 0 or i + 1 == count:
            store(get(TICKET_PORT), 4, (ticket << 16) | selector)
    store(IND_IDX, 4, (idx + 1) % 1536)
    ack = (get(ACK_COUNT, 1) + 1) & 255
    store(ACK_COUNT, 1, ack)
    if ack & 128:
        store(get(PRIMARY_PORT) + 8, 4, idx)
        store(ACK_COUNT, 1, 0)
    return dict(trace=trace, returned=True, rc=0, fired=latch.fired, helpers={},
                before=[list(c) for c in case.seed], after=[[a, n, get(a, n)] for a, n, _ in case.seed])


def _native(Reader, r, uc, pair, case):
    latch = Once(case.reaction)
    trace, pending, unverified, faults, errors = [], [], [], [], []
    out = dict(trace=trace, pending_stores=pending, unverified=unverified, faults=faults, errors=errors,
               returned=False, rc=None, before=None, after=None, helpers={})
    loads = []

    def get(vm, a, n):
        return int.from_bytes(vm.mem_read(a, n), 'little')

    def put(vm, a, n, v):
        vm.mem_write(a, v.to_bytes(n, 'little'))

    def read_before(vm, op, a, n, v, _):
        if not any(a < b + size and a + n > b for b, size in WATCH):
            return
        pc = vm.reg_read(r.PC)
        h = get(vm, pc, 2)
        if h & 3 == 3 and get(vm, pc, 4) & 0x707f == 0x2003:
            size, dest = 4, (h >> 7) & 31
        elif h & 0xe003 == 0x4000:
            size, dest = 2, 8 + ((h >> 2) & 7)
        elif h & 0xe003 == 0x4002:
            size, dest = 2, (h >> 7) & 31
        else:
            raise ValueError(f'Unsupported observed load at {pc:#x}')
        if n != 4 or not dest or loads:
            raise ValueError('Unbound load destination')
        loads.append((pc + size, dest, ['load', a, n, get(vm, a, n)]))

    def retire_load(vm, event):
        trace.append(event)
        # Only a completed guest memory LOAD can fire this latch. In particular,
        # the first FF value was fetched before we update even the same word.
        for addr, width, value in latch.observe(event):
            put(vm, addr, width, value)
            got = get(vm, addr, width)
            trace.append(['external', addr, width, got])
            if got != value:
                unverified.append([['external', addr, width, value], got])

    def store_attempt(vm, op, a, n, v, _):
        if not (r.STACK <= a and a + n <= r.STACK + 0x8000):
            pending.append(['store', a, n, v & ((1 << (8 * n)) - 1)])

    def boundary(vm, *_):
        # A generic next-instruction boundary, not a selected or candidate PC.
        # The pre-write hook alone is not evidence that the store has retired.
        if loads:
            following, dest, event = loads.pop()
            if vm.reg_read(r.PC) != following or vm.reg_read(r.R[dest]) != event[3]:
                raise ValueError('Load did not retire with the sampled value')
            retire_load(vm, event)
        while pending:
            event = pending[0]
            _, a, n, v = event
            got = get(vm, a, n)
            pending.pop(0)
            if got == v:
                trace.append(event)
            else:
                unverified.append([event, got])

    def invalid(vm, op, a, n, v, _):
        faults.append([op, a, n, v])
        return False  # observe only, never map or service an unexpected access

    u, d, hooks = None, None, []
    phase = 'setup'
    try:
        d = Reader(*pair)
        u = d.u
        for a, n in EXTRA_MAPS:
            if any(a <= end and a + n > start for start, end, _ in u.mem_regions()):
                raise ValueError(f'test mapping at {a:#x} overlaps Reader RAM')
            u.mem_map(a, n, r.RW)
        for cell in case.seed:
            put(u, *cell)
        out['before'] = [[a, n, get(u, a, n)] for a, n, _ in case.seed]
        d.phase, d.hart = 'indication', 0
        phase = 'hooks'
        for kind, fn in ((uc.UC_HOOK_MEM_READ, read_before), (uc.UC_HOOK_MEM_WRITE, store_attempt),
                         (uc.UC_HOOK_CODE, boundary), (uc.UC_HOOK_MEM_INVALID, invalid)):
            hooks.append(u.hook_add(kind, fn))
        phase = 'call'
        out['rc'] = d.call(r.PRODUCE)
        out['returned'] = True
        boundary(u)  # Guest.call checked the return boundary; don't flush on errors
    except Exception as exc:
        errors.append([phase, type(exc).__name__, str(exc)])
    finally:
        for hook in reversed(hooks):
            u.hook_del(hook)
        if out['before'] is not None:
            try:
                out['after'] = [[a, n, get(u, a, n)] for a, n, _ in case.seed]
            except Exception as exc:
                errors.append(['snapshot', type(exc).__name__, str(exc)])
        if d is not None:
            for name in ('cache_ops', 'in_calls', 'returned', 'publications', 'io', 'sem', 'writes'):
                if getattr(d, name):
                    out['helpers'][name] = len(getattr(d, name))
            if d.copies.launches:
                out['helpers']['copy_launches'] = len(d.copies.launches)
    out['fired'] = latch.fired
    return out


def compare(a, b):
    different = [k for k in ('returned', 'rc', 'fired', 'trace', 'before', 'after', 'helpers') if a[k] != b[k]]
    complete = all(rep['returned'] and not any(rep.get(k) for k in ('faults', 'errors', 'unverified', 'pending_stores'))
                   for rep in (a, b))
    delta = None
    if 'trace' in different:
        x, y = a['trace'], b['trace']
        i = next((i for i, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
        delta = [i, x[i] if i < len(x) else None, y[i] if i < len(y) else None]
    return dict(match=complete and not different, different=different, first_trace_difference=delta)


def run(selected_pair, reader_pair):
    """Run both supplied pairs unchanged at PRODUCE; no builds, file writes or hardware access."""
    pairs = dict(selected=selected_pair, reader=reader_pair)
    for pair in pairs.values():
        if len(pair) != 2 or not all(isinstance(blob, bytes) and blob for blob in pair):
            raise ValueError('each pair must contain nonempty CODE and DATA bytes')
    from reader_guest import Reader
    import rx_native as r
    import unicorn as uc

    if (r.PRODUCE, r.DATA, r.IND, r.ADDRESS, r.BANK, r.RECYCLE, r.PORT) != (
            0x8400c284, DATA, IND, ADDRESS, BANK, RECYCLE, PORT):
        raise ValueError('unexpected Reader fixture layout')
    trials = []
    for case in cases(r.STATS):
        want = oracle(case)
        selected = _native(Reader, r, uc, selected_pair, case)
        reader = _native(Reader, r, uc, reader_pair, case)
        checks = dict(selected_vs_oracle=compare(want, selected), reader_vs_oracle=compare(want, reader),
                      reader_vs_selected=compare(selected, reader))
        reaction = case.reaction
        trials.append(dict(name=case.name, oracle=want, selected=selected, reader=reader, checks=checks,
                           reaction=None if reaction is None else dict(trigger=reaction.trigger, writes=reaction.writes)))
    return dict(entry=r.PRODUCE, physical=False, scope='offline RV32 decoder, modeled RAM and ACK ports',
                trace_format=['kind', 'address', 'width_bytes', 'value'],
                trace_scope='aperture/selector cell loads, readback-checked non-stack stores, and external writes',
                sha256={name: dict(zip(('code', 'data'), (sha256(b).hexdigest() for b in pair)))
                        for name, pair in pairs.items()}, trials=trials,
                ok=all(c['match'] for t in trials for c in t['checks'].values()))
