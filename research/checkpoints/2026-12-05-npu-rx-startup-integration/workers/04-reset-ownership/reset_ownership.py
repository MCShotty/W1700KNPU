"""Ordered, read-only RX ownership checks for one coordinator reset capture."""
from bisect import bisect_left
from collections.abc import Mapping
from dataclasses import dataclass

U32 = 0xffffffff
SLOTS, STRIDE, BANK_BYTES = 1024, 32, 0x8000
PACKET_MASK, PACKET_BYTES = 0x3fffffff, 0x800
POOL, ANCHORS = 0x3e902ab8, 0x3e901f28
FAIL, OK = 0x3e9046d4, 0x3e9046dc
RING, CONFIG, ENABLE = 0x1fb50900, 0x1fb54710, 0x1fb50a04
GET, RESET, WRAPPER = 0x84005200, 0x8400420a, 0x8400e330
GATE_CALL, GATE, AFTER_GATE, START_STORE = 0x8400e37a, 0x84047000, 0x8400e37e, 0x8400e38a


def _word(x):
    return type(x) is int and 0 <= x <= U32


@dataclass(frozen=True)
class Sites:
    """Actual entry PCs from the checked image and its natural gate wait PC."""
    id_ctor: int
    lookup: int
    rx: int
    allocator_body: int
    wait: int
    packet_entries: tuple = ()  # optional installed guest entry probes, all harts

    def __post_init__(self):
        entries = tuple(self.packet_entries)
        pcs = (self.id_ctor, self.lookup, self.rx, self.allocator_body, self.wait,
               GET, RESET, WRAPPER, GATE_CALL, GATE, AFTER_GATE, START_STORE) + entries
        if not all(_word(p) and p and p % 2 == 0 for p in pcs) or len(set(pcs)) != len(pcs):
            raise ValueError('Sites must name distinct, nonzero, halfword-aligned PCs')
        object.__setattr__(self, 'packet_entries', entries)


class TraceError(ValueError):
    """The supplied observations contradict the reset projection."""


class _Short(Exception):
    pass


class _Rows:
    def __init__(self, events, sites):
        self.it, self.sites = iter(events), sites
        self.i, self.row = 0, None
        self.started = self.lookup_open = False
        self.lookups = {3: [], 4: []}
        self.packet_hits = {}

    def fail(self, why, *, previous=False):
        raise TraceError(f'row {self.i - int(previous)}: {why}')

    def raw(self, wanted):
        if self.row is None:
            try:
                row = next(self.it)
            except StopIteration:
                raise _Short(f'row {self.i}: expected {wanted}') from None
            if not isinstance(row, Mapping) or type(row.get('phase')) is not str:
                self.fail('expected an observation with a phase')
            phase = row['phase']
            if phase != 'sample':
                hart = row.get('hart')
                if type(hart) is not int or not 0 <= hart < 8 or (phase != 'packet' and hart != 0):
                    self.fail('non-coordinator or invalid hart in reset projection')
                if phase not in ('read', 'write') and row.get('address') in (AFTER_GATE, START_STORE):
                    self.fail('gate returned or worker start site executed')
            self.row = row
        return self.row

    def pop(self):
        row, self.row = self.row, None
        self.i += 1
        return row

    def regs(self, row, required):
        for reg in ('a0', 'sp', 'ra'):
            if (required or reg in row) and not _word(row.get(reg)):
                self.fail(f'{reg} must be a guest u32')

    def peek(self, wanted, scan=True):
        while True:
            row = self.raw(wanted)
            if row['phase'] == 'packet':
                pc = row.get('address')
                if (not self.started or not _word(pc) or pc not in self.sites.packet_entries
                        or not _word(row.get('function')) or row['function'] != pc):
                    self.fail('packet observation did not come from a configured entry probe')
                self.regs(row, True)
                self.packet_hits[pc] = self.packet_hits.get(pc, 0) + 1
                self.pop()
            elif (scan and self.lookup_open and row['phase'] == 'enter'
                  and row.get('function') == self.sites.lookup):
                fn = self.sites.lookup
                call = self.edge('enter', fn, scan=False)
                ret = self.ret(fn, call, scan=False)
                if call['a0'] in self.lookups:
                    self.lookups[call['a0']].append(ret['a0'])
            else:
                return row

    def expect(self, phase, fn, at, ring, slot, scan):
        where = '' if ring is None else f' ring {ring}'
        if slot is not None:
            where += f' slot {slot}'
        wanted = f'{phase} {at:#010x} (function {fn:#010x}){where}'
        row = self.peek(wanted, scan)
        if (row['phase'] != phase or not _word(row.get('function')) or row['function'] != fn
                or not _word(row.get('address')) or row['address'] != at):
            self.fail(f'expected {wanted}, got {row["phase"]} {row.get("address")!r}')
        for field, expected in (('ring', ring), ('slot', slot)):
            got = row.get(field)
            if got is not None and (type(got) is not int or got != expected):
                self.fail(f'{field} tag disagrees with ordered observation ({wanted})')
        return row

    def edge(self, phase, fn, at=None, *, a0=None, link=None, ring=None, slot=None, scan=True):
        row = self.expect(phase, fn, fn if at is None else at, ring, slot, scan)
        self.regs(row, True)
        if phase == 'enter' and (not row['sp'] or row['sp'] % 4 or not row['ra'] or row['ra'] % 2):
            self.fail('invalid call frame sp/ra')
        if link is not None and (row['sp'], row['ra']) != (link['sp'], link['ra']):
            self.fail('return did not restore the entry sp/ra')
        if a0 is not None and row['a0'] != a0:
            self.fail(f'{phase} of {fn:#x}: expected a0={a0:#x}, got {row["a0"]:#x}')
        return self.pop()

    def ret(self, fn, call, **kw):
        return self.edge('return', fn, call['ra'], link=call, **kw)

    def mem(self, phase, at, value=None, *, ring=None, slot=None):
        row = self.expect(phase, self.sites.rx, at, ring, slot, True)
        self.regs(row, False)
        if type(row.get('width')) is not int or row['width'] != 4 or not _word(row.get('value')):
            self.fail(f'expected a four-byte {phase} at {at:#x}')
        if value is not None and row['value'] != value:
            self.fail(f'{phase} {at:#x}: expected {value:#010x}, got {row["value"]:#010x}')
        return self.pop()['value']


class _Reset:
    def __init__(self, r):
        self.r, self.s = r, r.sites
        self.id_end = self.base = self.current = None
        self.returns, self.refusals = 0, []
        self.installed, self.publication = [0, 0], ['none', 'none']
        self.ids, self.offsets = set(), []
        self.enabled = self.rx_returned = self.gate_entered = self.wait_seen = False
        self.parked_closed, self.samples = False, 0

    def bind(self, raw, start):
        # Cyclic 2 KiB windows in the encoded 30-bit space, not a physical map.
        offsets = self.offsets
        j = bisect_left(offsets, start)
        if offsets and (min((start - offsets[j - 1]) & PACKET_MASK,
                            (offsets[j % len(offsets)] - start) & PACKET_MASK) < PACKET_BYTES):
            self.r.fail(f'overlapping encoded packet windows (ID {raw:#x})', previous=True)
        offsets.insert(j, start)

    def slot(self, ring, slot, arena):
        r, fn = self.r, self.s.allocator_body
        where = dict(ring=ring, slot=slot)
        if slot:
            r.mem('read', ANCHORS + 4 * ring, arena, **where)
        call = r.edge('enter', fn, **where)
        self.current = dict(**where, stage='awaiting-allocator-return')
        raw = r.ret(fn, call, **where)['a0']
        self.returns += 1
        self.current.update(a0=raw, stage='allocator-returned')
        if raw == U32:
            self.refusals.append(ring * SLOTS + slot)
            count = r.mem('read', FAIL, **where)
            r.mem('write', FAIL, (count + 1) & U32, **where)
        else:
            if raw in self.ids:
                r.fail(f'duplicate live allocator ID {raw:#x}', previous=True)
            self.ids.add(raw)
            pool = r.mem('read', POOL, **where)
            start = (pool + (raw << 11)) & PACKET_MASK
            self.bind(raw, start)
            desc = arena + STRIDE * slot
            ctl = r.mem('read', desc + 4, **where)
            count = r.mem('read', OK, **where)
            r.mem('write', desc + 8, start | 0x80000000, **where)
            self.current['stage'] = 'pointer-written'
            r.mem('write', OK, (count + 1) & U32, **where)
            r.mem('write', desc + 4, (ctl & 0x7fff0000) | PACKET_BYTES, **where)
            self.installed[ring] += 1
        self.current = None

    def rx(self):
        r, fn = self.r, self.s.rx
        call = r.edge('enter', fn)
        old = r.mem('read', CONFIG)
        r.mem('write', CONFIG, old | 0x80000000)
        get = r.edge('enter', GET, a0=0x182)
        base = r.ret(GET, get)['a0']
        if base % 4 or base + 2 * BANK_BYTES > U32 + 1:
            r.fail('unaligned or wrapping descriptor arena from getter', previous=True)
        self.base = base
        for bank in range(2):
            reg = RING + 16 * bank
            r.mem('write', reg, (base + BANK_BYTES * bank) & 0x1fffffff, ring=bank)
            old = r.mem('read', reg + 4, ring=bank)
            r.mem('write', reg + 4, (old & 0xffffe000) | SLOTS, ring=bank)
        while r.mem('read', POOL) == 0:
            pass  # real readiness samples; delay calls need not be projected
        for bank in range(2):
            arena, reg = base + BANK_BYTES * bank, RING + 16 * bank
            r.mem('write', ANCHORS + 4 * bank, arena, ring=bank)
            for slot in range(SLOTS):
                self.slot(bank, slot, arena)
            r.mem('write', reg + 8, SLOTS - 1, ring=bank)
            self.publication[bank] = 'count-written'
            r.mem('write', reg + 12, 0, ring=bank)
            self.publication[bank] = 'paired'
        old = r.mem('read', ENABLE)
        r.mem('write', ENABLE, old | 4)
        self.enabled = True
        r.ret(fn, call, a0=0)
        self.rx_returned = True

    def check(self):
        r, s = self.r, self.s
        r.edge('reset', RESET)
        r.started = True
        r.edge('enter', WRAPPER)
        r.lookup_open = True
        ctor = r.edge('enter', s.id_ctor)
        end = r.ret(s.id_ctor, ctor)
        self.id_end = {**{k: end[k] for k in ('a0', 'sp', 'ra')}, 'row': r.i - 1}
        self.rx()
        call = r.edge('gate_call', WRAPPER, GATE_CALL)
        if not all(r.lookups.values()):
            r.fail('both lookup selectors 3 and 4 must have returned before the gate', previous=True)
        r.lookup_open = False
        gate = r.edge('enter', GATE, a0=call['a0'])
        if (gate['ra'], gate['sp']) != (AFTER_GATE, call['sp']):
            r.fail('gate entry is not linked to the natural wrapper JAL', previous=True)
        self.gate_entered = True
        r.edge('wait', GATE, s.wait)
        self.wait_seen = True
        while True:
            try:
                row = r.peek('closed all-hart park sample')
            except _Short:
                if self.parked_closed:
                    return
                raise
            if row['phase'] == 'wait':
                r.edge('wait', GATE, s.wait)
                continue
            if row['phase'] != 'sample':
                r.fail('unexpected event after the natural gate wait')
            p, admission = row.get('parked'), row.get('admission')
            if (not isinstance(p, (list, tuple)) or len(p) != 8
                    or any(type(x) is not int or x not in (0, 1) for x in p)
                    or type(admission) is not int or admission != 0):
                r.fail('expected eight observed park bits and admission=0')
            closed = all(p)
            if self.parked_closed and not closed:
                r.fail('park state regressed after all harts parked')
            self.parked_closed = closed
            self.samples += 1
            r.pop()


def verify(events, sites):
    """Check one chronological projection; EOF is a cut, contradictions raise TraceError."""
    r = _Rows(events, sites)
    reset = _Reset(r)
    cut = None
    try:
        reset.check()
    except _Short as exc:
        cut = str(exc)
    posted = [n if p == 'paired' else None for n, p in zip(reset.installed, reset.publication)]
    return dict(status='partial' if cut else ('refused' if reset.refusals else 'healthy'),
                next_expected=cut, id_end=reset.id_end, lookup_returns=r.lookups,
                ring_base=reset.base, allocator_returns=reset.returns, refused_ordinals=reset.refusals,
                current_slot=reset.current, installed=reset.installed, publication=reset.publication,
                posted=posted, all_slots_posted=posted == [SLOTS, SLOTS],
                rx_enabled=reset.enabled, rx_returned=reset.rx_returned,
                gate_entered=reset.gate_entered, gate_wait_seen=reset.wait_seen,
                closed_park=reset.parked_closed, park_samples=reset.samples,
                packet_entries_watched=sites.packet_entries, packet_hits=r.packet_hits,
                packet_execution=('observed' if r.packet_hits else
                                  'no-watched-entry-hit' if sites.packet_entries else 'not-monitored'))


def watched_memory(address, width, ring_base):
    """Select relevant RX-body bus ranges, including unexpected accesses within them."""
    ranges = ((POOL, 4), (ANCHORS, 8), (FAIL, 4), (OK, 4), (RING, 32), (CONFIG, 4), (ENABLE, 4))
    if ring_base is not None:
        ranges += ((ring_base, 2 * BANK_BYTES),)
    return any(address < base + size and base < address + width for base, size in ranges)


class Capture:
    """Thin per-reset recorder. Feed actual PC callbacks and projected bus hooks in order."""
    def __init__(self, sites):
        self.sites = sites
        self.ring_base = None  # getter observation for selecting the arena bus watch
        self._rows, self._frames = [], []
        self._finished = False

    def _open(self):
        if self._finished:
            raise RuntimeError('this reset capture is sealed')

    def _edge(self, phase, hart, function, pc, a0, sp, ra):
        self._rows.append(dict(phase=phase, hart=hart, function=function, address=pc, a0=a0, sp=sp, ra=ra))

    def reset(self, hart, pc, a0, sp, ra):
        self._open()
        self._edge('reset', hart, RESET, pc, a0, sp, ra)

    def code(self, hart, pc, a0, sp, ra):
        self._open()
        s = self.sites
        # Observe the *caller PC*, copying the live regs, not the entry values.
        while self._frames and (hart, pc) == self._frames[-1][:2]:
            _, _, fn = self._frames.pop()
            self._edge('return', hart, fn, pc, a0, sp, ra)
            if fn == GET:
                self.ring_base = a0
        if pc in s.packet_entries:
            self._edge('packet', hart, pc, pc, a0, sp, ra)
        elif pc in (AFTER_GATE, START_STORE):
            self._edge('pc', hart, WRAPPER, pc, a0, sp, ra)
        elif pc == GATE_CALL:
            self._edge('gate_call', hart, WRAPPER, pc, a0, sp, ra)
        elif pc == s.wait:
            self._edge('wait', hart, GATE, pc, a0, sp, ra)
        elif pc in (WRAPPER, GATE):
            self._edge('enter', hart, pc, pc, a0, sp, ra)
        elif (pc in (s.id_ctor, s.lookup, s.rx) or
              (pc in (GET, s.allocator_body) and any(f == s.rx for _, _, f in self._frames))):
            self._edge('enter', hart, pc, pc, a0, sp, ra)
            self._frames.append((hart, ra, pc))

    def memory(self, hart, function, phase, address, width, value, **optional):
        self._open()
        self._rows.append(dict(phase=phase, hart=hart, function=function,
                               address=address, width=width, value=value, **optional))

    def park_sample(self, sample):
        self._open()
        p = sample.get('parked')
        self._rows.append(dict(phase='sample', parked=tuple(p) if isinstance(p, (list, tuple)) else p,
                               admission=sample.get('admission')))

    def finish(self):
        self._open()
        self._finished = True
        return verify(self._rows, self.sites)
