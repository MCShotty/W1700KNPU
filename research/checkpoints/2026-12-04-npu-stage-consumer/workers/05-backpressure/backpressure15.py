#!/usr/bin/env python3
"""Selected vs consumer runtime-pair tests. CLI: use stage_build.published(tmp)."""
import struct
from dataclasses import dataclass, field
from hashlib import sha256
from typing import NamedTuple

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ

from stage_guest import Consumer, indicate, iterate
from many_fifo import IDS, flags, r

BAD, OK = 0xffffffff, 0
BUDGET, INDEX, ENTRY = r.DATA + 0x21f0, r.MMIO + 0x188, 0x84054b00
COUNTDOWN = 8000
SEM = [[op, 3, 24] for op in ('request', 'grant', 'release')]
PULSE = ['index', 'index']
PUBLISH = ['writer', 'extra', 'info', 'fence', 'owner', 'fence', 'index']
RETIRE = ['free', 'id', 'stage-clear']
EFFECTS = ('publish-call', 'stage-owner', *PUBLISH, *RETIRE)


class Case(NamedTuple):
    name: str
    head: int
    cap: int
    busy: tuple       # descriptor offsets from the initial host producer
    rows: tuple       # expected *returned* scheduler results, per fragment
    actions: tuple = ()  # (edge, fragment, attempt [0=initial], action, value)


CASES = (
    Case('initial-refusal', 0, 0, (2,), ((BAD,), (BAD,))),
    Case('immediate-retry', 511, 1, (2,), ((BAD, OK), (OK,)),
         (('return', 0, 0, 'open', 2),)),
    Case('retry-after-two-delays', 511, 3, (2,), ((BAD, BAD, BAD, OK),) + ((OK,),)*6,
         (('delay', 0, 2, 'open', 2),)),
    Case('held-to-exhaustion', 19, 2, (2,), ((BAD, BAD, BAD),)*2),
    Case('sibling-budget', 23, 1, (2,), ((BAD, BAD), (BAD, BAD, OK), (OK,)),
         (('delay', 0, 1, 'budget', 2), ('delay', 1, 1, 'open', 2))),
    Case('late-release', 511, 1, (3,), ((OK,), (BAD, BAD), (OK,)),
         (('delay', 1, 1, 'open', 3),)),
)


def slot(h):
    return r.RINGS[0] + 24*h


def dma(a):
    return (a & 0x3fffffff) | 0x80000000


@dataclass
class Call:
    ra: int
    head: int
    look: int
    byte: int
    words: list
    bus: list = field(default_factory=list)


class Probe:
    def __init__(self, d, c, selected):
        self.d, self.u, self.c, self.selected = d, d.u, c, selected
        self.n, self.j, self.k = len(c.rows), 0, 0
        self.tail = (d.stage_head + self.n) % 128
        self.call = self.free_ra = self.timer = None
        self.owed = False
        self.cap, self.hits, self.prev = c.cap, 0, None
        self.calls, self.pcs, self.delays, self.pubs, self.cursors = [], [], [], [], []
        self.budget_reads, self.events, self.stimuli = [], [], []
        self.want_reads = [(0, 0, c.cap)]*(self.n - 1)
        self.actions = {(edge, j, k): (kind, v) for edge, j, k, kind, v in c.actions}
        self.stats = self.rd(r.PTR[1])
        self.delta = {0x88: sum(row[0] == BAD for row in c.rows), 0x98: 0,
                      0x9c: self.n, 0xa0: self.n, 0xa4: 1, 0xa8: 1, 0xac: 0,
                      0xb0: 0, 0xb4: 0, 0xb8: 0,
                      0xbc: sum(row[-1] == OK for row in c.rows), 0xc0: self.n}
        self.before_stats = [self.rd(self.stats + a) for a in self.delta]
        self.gp_ix = self.rd(d.gp + 0x7d8, 2)
        self.credits = self.rd(d.gp + 0x7e4)
        self.queued, self.words, self.writes = [], [], []
        for j, a in enumerate(d.bufs):
            f, seg = flags(self.n, j), d.split[j]
            meta = ((r.TOTAL << 3) | 1) if j == 0 else 0x00140006 + j
            self.check(self.rd(a) == meta, 'reader source metadata')
            self.words.append([dma(a)+128, r.TOTAL, 0, 0, 0, f >> 2, seg, int(j == self.n-1), meta])
            self.queued.append(struct.pack('<IHHB3s', IDS[j], r.TOTAL, seg, f|1, b'\xa5'*3))
            s = r.STAGE + 12*d.sidx[j]
            self.writes.extend([(self.free_cell(j), 2, IDS[j]), (s, 4, BAD), (s+4, 4, 0), (s+8, 1, 0)])
        self.empty = [b'\xff'*4 + bytes(5) + q[9:] for q in self.queued]
        self.desc0 = [self.mem(slot(h), 24) for h in d.slidx]
        self.busy = {(c.head+off) % 512 for off in c.busy}
        self.check(not (d.io or d.slots or d.copies.launches or d.returned), 'reader touched delivery path')
        self.sources(0, 0)
        r.put(self.u, BUDGET, self.cap, 2)
        for h in self.busy:
            a = slot(h)
            self.check(not self.rd(a, 1)&1, 'lookahead already owned before setup')
            r.put(self.u, a, self.rd(a, 1)|1, 1)

    def check(self, ok, why):
        if not ok:
            side = 'selected' if self.selected else 'new'
            raise AssertionError(f'{self.c.name}/{side} fragment={self.j} attempts={self.k}: {why}')

    def reg(self, k):
        return self.u.reg_read(r.R[k])

    def rd(self, a, n=4):
        return r.rd(self.u, a, n)

    def mem(self, a, n):
        return bytes(self.u.mem_read(a, n))

    def free_cell(self, j):
        return r.FREE_IDS + 2*((self.gp_ix+j) % 0x4000)

    def stage_writes(self):
        return [tuple(w[2:]) for w in self.d.writes if w[0] == 'staging']

    def sources(self, cleared, freed, final=False):
        d = self.d
        self.check(d.snapshot_empty_stage() == self.empty[:cleared]+self.queued[cleared:], 'staging bytes')
        self.check(self.rd(r.STAGE_IN, 2) == self.tail and
                   self.rd(r.STAGE_OUT, 2) == (self.tail if final else d.stage_head), 'staging cursors')
        self.check(d.sem == SEM*freed and self.rd(d.gp+0x7e4) == self.credits+freed and
                   self.rd(d.gp+0x7d8, 2) == (self.gp_ix+freed) % 0x4000, 'semaphore/free accounting')
        self.check([self.rd(self.free_cell(j), 2) for j in range(self.n)] ==
                   list(IDS[:freed])+[0xffff]*(self.n-freed), 'retired free-list IDs')
        self.check(self.stage_writes() == self.writes[:3*cleared+freed], 'free/clear store widths, values or order')

    def host(self):
        """Check retired bytes, including earlier siblings and every unused destination."""
        d, expected_dma = self.d, []
        for p, (h, dst, before) in enumerate(zip(d.slidx, d.hosts, self.desc0)):
            desc, part = self.mem(slot(h), 24), b''
            if p < len(self.pubs):
                j = self.pubs[p]
                src, total, _, _, _, frag, seg, last, meta = self.words[j]
                part = d.parts[j]
                ctrl, info, extra = struct.unpack_from('<3I', desc)
                self.check(ctrl & 0x3fffffff == (1 | seg<<1 | total<<15 | last<<29) and
                           info & 0xfc1fffff == frag<<26 and extra == meta and desc[12:] == before[12:],
                           'wrong host descriptor for published fragment')
                expected_dma.append([src, dma(dst), seg])
            else:
                self.check(desc == bytes([before[0] | int(h in self.busy)])+before[1:], 'unused slot changed')
            self.check(self.mem(dst, 4096) == part+b'\xa5'*(4096-len(part)), 'payload or destination canary')
        launches = d.copies.launches
        if not isinstance(launches, int):
            launches = len(launches)
        self.check(d.copies.completed == expected_dma and launches == len(expected_dma), 'GDMA launch/completion mismatch')

    def apply(self, edge, k):
        key = (edge, self.j, k)
        if key not in self.actions:
            return
        kind, v = self.actions.pop(key)
        if kind == 'open':
            h = (self.c.head+v) % 512
            a = slot(h)
            self.check(h in self.busy and self.rd(a, 1)&1, 'release of non-held lookahead')
            r.put(self.u, a, self.rd(a, 1)&0xfe, 1)
            self.busy.remove(h)
        else:
            r.put(self.u, BUDGET, v, 2)
            self.cap = v
        self.stimuli.append((*key, kind, v))

    def start_call(self, prev):
        j, k = self.j, self.k
        self.check(self.call is None and self.free_ra is None and not self.owed and
                   j < self.n and k < len(self.c.rows[j]), 'unexpected/overlapping scheduler call')
        self.sources(j, j)
        words = [self.reg(i) for i in range(10, 18)] + [self.rd(self.reg(2))]
        ra = self.reg(1)
        self.check(words == self.words[j], f'nine-word scheduler ABI: {words}')
        if self.selected:
            site = r.CODE + (0xe7da if k else 0xe6fa)
            self.check((prev, ra) == (site, site+4), 'wrong native callsite')
        h = (self.c.head + len(self.pubs)) % 512
        look = slot((h+2) % 512)
        self.check(self.rd(INDEX) == h, 'unexpected producer on call entry')
        self.call = Call(ra, h, look, self.rd(look, 1), words)
        self.pcs.append((prev, ra))

    def return_call(self):
        o, j, k = self.call, self.j, self.k
        ret = self.reg(10) & BAD
        self.check(ret == self.c.rows[j][k] == (BAD if o.byte&1 else OK), 'scheduler return')
        indexes = [(o.head-1) % 512, o.head] if ret == BAD else [(o.head+1) % 512]
        bus = [('read', INDEX, o.head), ('look', o.look, o.byte)] + [('write', INDEX, v) for v in indexes]
        self.check(o.bus == bus and self.rd(INDEX) == indexes[-1], f'lookahead/index trace: {o.bus}')
        stores = self.d.slots[3*len(self.pubs):]
        want = [] if ret == BAD else [(o.head, 8), (o.head, 4), (o.head, 0)]
        self.check([tuple(s[:2]) for s in stores] == want and
                   all(self.rd(slot(h)+off) == val for h, off, val in stores), 'host stores not retired as expected')
        if ret == OK:
            self.pubs.append(j)
        elif k == 0:
            self.want_reads.append((j, 1, self.cap))
        self.host()
        self.sources(j, j)
        self.events.extend(['publish-call'] + (PULSE if ret == BAD else PUBLISH))
        self.calls.append(dict(fragment=j, phase='retry' if k else 'initial', attempt=k, words=o.words,
                               result=ret, effect='pulse' if ret == BAD else 'publication', bus=o.bus))
        self.call, self.k, self.owed = None, k+1, bool(k and ret == BAD)
        self.apply('return', k)

    def step(self, _u, pc, _size, _data):
        prev, self.prev = self.prev, pc
        if self.timer is not None and self.timer[1] == -1:
            self.check(self.rd(self.timer[0]) == 0, 'terminal countdown store did not retire')
            self.sources(self.j, self.j)
            self.timer, self.owed = None, False
            self.delays.append((self.j, self.k-1, COUNTDOWN))
            self.apply('delay', self.k-1)
        if self.call is not None and pc == self.call.ra:
            self.return_call()
        if pc == self.free_ra:
            self.sources(self.j, self.j+1)
            self.free_ra, self.j, self.k = None, self.j+1, 0
            self.events.extend(RETIRE)
        if pc == r.SITE:
            self.start_call(prev)
        elif pc == r.FREE:
            self.check(self.call is None and self.free_ra is None and not self.owed and
                       self.j < self.n and self.k == len(self.c.rows[self.j]) and self.reg(10) == IDS[self.j],
                       'source freed before its last attempt/delay, or wrong ID')
            self.sources(self.j, self.j)
            self.free_ra = self.reg(1)
        elif pc == ENTRY:
            self.hits += 1

    def stack_store(self, _u, _op, a, n, v, _data):
        # No PC rewrite or delay stub. Recognize the real word-store countdown,
        # allowing an initializer before the first decrement on the replacement.
        if self.timer is None:
            if n != 4 or v not in (COUNTDOWN-1, 9999):
                return
            self.check(self.owed and v == COUNTDOWN-1, 'unexpected countdown')
            self.timer = (a, COUNTDOWN-1)
        addr, left = self.timer
        if a == addr:
            self.check(n == 4 and v == left and (not self.selected or self.prev == r.CODE+0xe78e),
                       'missing/reordered decrement store')
            self.timer = (addr, left-1)

    def look_read(self, _u, _op, a, n, _v, _data):
        if self.call is not None and a == self.call.look:
            self.check(n == 1, 'lookahead was not a byte load')
            self.call.bus.append(('look', a, self.rd(a, 1)))

    def mmio(self, _u, op, a, n, v, _data):
        self.check(self.call is not None and (a, n) == (INDEX, 4), 'unexpected host MMIO')
        if op == UC_MEM_READ:
            self.call.bus.append(('read', a, self.rd(a)))
        else:
            if not self.call.byte&1:
                self.check(self.rd(slot(self.call.head))&1, 'producer advanced before owner retired')
            self.call.bus.append(('write', a, v & BAD))

    def budget_load(self, _u, _op, a, n, _v, _data):
        self.check((a, n) == (BUDGET, 2), 'budget load width')
        self.budget_reads.append((self.j, self.k, self.rd(a, 2)))

    def cursor_store(self, _u, _op, a, n, v, _data):
        self.check((self.j, a, n, v) == (self.n, r.STAGE_OUT, 2, self.tail), 'early/wrong cursor store')
        self.sources(self.n, self.n)  # cursor store itself has not retired yet
        self.cursors.append((a, n, v))

    def run(self):
        self.u.hook_add(UC_HOOK_CODE, self.step)
        for mode, fn, a, size in (
            (UC_HOOK_MEM_WRITE, self.stack_store, r.STACK, 0x8000),
            (UC_HOOK_MEM_READ, self.look_read, r.RINGS[0], 24*512),
            (UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.mmio, r.MMIO, 4096),
            (UC_HOOK_MEM_READ, self.budget_load, BUDGET, 2),
            (UC_HOOK_MEM_WRITE, self.cursor_store, r.STAGE_IN, 2),
            (UC_HOOK_MEM_WRITE, self.cursor_store, r.STAGE_OUT, 2),
        ):
            self.u.hook_add(mode, fn, begin=a, end=a+size-1)
        iterate(self.d, hart=3, work=1, limit=2_000_000)
        d = self.d
        self.check(self.u.reg_read(r.PC) == r.LOOP and self.j == self.n and not self.actions and
                   self.call is None and self.free_ra is None and self.timer is None and not self.owed,
                   'incomplete iteration (not refusal evidence)')
        self.check(self.hits == int(not self.selected), 'wrong selected/new consumer entry path')
        events = [e for e in d.events if e in EFFECTS]
        # If retained by iterate, the reader's owner stores form a prefix.
        if events[:self.n] == ['stage-owner']*self.n:
            events = events[self.n:]
        self.check(events == self.events, f'writer/fence/index/free/clear order: {events}')
        stats = {a: (self.rd(self.stats+a)-b) & BAD for a, b in zip(self.delta, self.before_stats)}
        self.check(stats == self.delta and self.budget_reads == self.want_reads, 'stats or budget sample trace')
        self.check(d.returned == list(IDS[:self.n]) and self.cursors == [(r.STAGE_OUT, 2, self.tail)],
                   'source count or cursor store count')
        self.sources(self.n, self.n, final=True)
        self.host()
        report = dict(calls=self.calls, delays=self.delays, stimuli=self.stimuli, budget_reads=self.budget_reads,
                      publication_fragments=self.pubs, producer=self.rd(INDEX), slot_stores=d.slots,
                      dma=d.copies.completed, pages=[sha256(self.mem(a, 4096)).hexdigest() for a in d.hosts],
                      events=events, sem=d.sem, reclaimed=d.returned, free_clear_stores=self.stage_writes(),
                      cursor_stores=self.cursors, stats=stats)
        return report, self.pcs


def run(selected_pair, new_pair):
    """Compare live (CODE, DATA) pairs; return checked traces with PCs kept separate."""
    report = {}
    for i, c in enumerate(CASES):
        rows, pcs = [], []
        for selected, pair in ((True, selected_pair), (False, new_pair)):
            d = Consumer(*pair)
            d.prepare(c.head, len(c.rows), i % 2)
            if indicate(d) != 0:
                raise AssertionError(f'{c.name}: reader did not publish the well-formed frame')
            trace, edges = Probe(d, c, selected).run()
            rows.append(trace)
            pcs.append(edges)
        if rows[0] != rows[1]:
            raise AssertionError(f'{c.name}: selected/new semantic traces differ')
        report[c.name] = dict(trace=rows[0], selected_edges=pcs[0], new_edges=pcs[1])
    return report


if __name__ == '__main__':
    import json
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from stage_build import published

    with TemporaryDirectory(prefix='stage-backpressure-') as tmp:
        (selected, _reader, new), _proof = published(Path(tmp))
        print(json.dumps(run(selected, new)))
