"""Replay caller-local RX events, not snapshots or inferred allocation outcomes.

A *trusted collector* seals a tape only at its declared observation boundary.
Ordinals are in this filtered stream, not instruction counts. Helper bodies and
private stack traffic are outside the stream; helper entries and resumes are not.
"""
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json

SCHEMA = 'rx-caller-tape/v1'
U32 = 0xffffffff
BASE = 0x84000000
NATIVE, NATIVE_END = 0x84009fc8, 0x8400a15a
GET, WAIT, FREE, DIAG = 0x84005200, 0x8400420a, 0x84004c16, 0x840048f4
ARGC = {GET: 1, WAIT: 1, FREE: 0, DIAG: 3}
FMT = 0x8401bc24
PRE, ENABLE = 0x1fb54710, 0x1fb50a04
REGS, SAVED_BASE, POOL_WORD = 0x1fb50900, 0x3e901f28, 0x3e902ab8
FAILED, FILLED = 0x3e9046d4, 0x3e9046dc
STRIDE, SLOTS, RING_BYTES, TOTAL = 32, 1024, 0x8000, 2048
RING, POOL = 0xa5812000, 0x93000000
PRESET = {PRE: 0x1234, ENABLE: 0x210, REGS+4: 0xabc54ace, REGS+20: 0xcef226bb}
DIAG_RET, WAIT_RET = 0x51500bad, 0x71a17eed


@dataclass(frozen=True)
class Case:
    refused: tuple
    failed: int = 0
    filled: int = 0
    delays: int = 0
    w19: bool = False


W19 = {
    'all-issued': Case((), w19=True),
    'first': Case((0,), w19=True),
    'end-of-first': Case((1023,), w19=True),
    'start-of-second': Case((1024,), w19=True),
    'last': Case((2047,), w19=True),
    'three-refusals-and-wrap': Case((0, 1028, 2047), U32-1, U32-1, w19=True),
}
CASES = {**W19,
    'dirty-boundaries': Case((1023, 1024), 0x80000010, 0x12345678),
    'delayed-pool-and-wrap': Case((0, 1023, 1024, 1028, 2047), U32-1, U32, 3),
    'second-ring-refused': Case(tuple(range(SLOTS, TOTAL)), 0x3e1, 0xa123bc00),
    'all-refused': Case(tuple(range(TOTAL)), 0xfffffc00, 0x1234feed),
}


def ticket(k):
    return (0x3701 + 7*k) & 0xffff


def packet(pool, id_):
    return ((pool + (id_ << 11)) & 0x3fffffff) | 0x80000000


def header(word):
    return (word & 0x7fff0000) | 0x800


def digest(data):
    return sha256(data).hexdigest()


def effect_id(effects):
    return digest(json.dumps(effects, separators=(',', ':')).encode('ascii'))


class EvidenceError(ValueError):
    def __init__(self, kind, why):
        super().__init__(f'{kind}: {why}')
        self.kind = kind


def require(ok, why, kind='mismatch'):
    if not ok:
        raise EvidenceError(kind, why)


def word(x):
    return type(x) is int and 0 <= x <= U32


@dataclass(frozen=True)
class Route:
    entry: int
    end: int                  # exclusive executable symbol bound
    link: int                 # return-to-caller PC, or standalone sentinel
    site: int | None = None   # actual linking instruction PC on reset


def new_tape(mode, route):
    return dict(schema=SCHEMA, mode=mode, closed=False, route=vars(route).copy(), events=[])


@dataclass(frozen=True)
class Slot:
    ordinal: int
    desc: int
    id: int
    allocation_seq: int
    writes: tuple       # seqs: failure counter only, or packet / filled / header
    diagnostic_seq: int | None

    @property
    def ring_index(self):
        return divmod(self.ordinal, SLOTS)


@dataclass
class Replay:
    summary: dict
    effects: list       # s4-compatible call+result and bus projection, in order
    slots: list         # causal map, including ring-local index for each refusal


class Cursor:
    def __init__(self, rows, route):
        self.rows, self.route = rows, route
        self.pos = 0
        self.effects = []

    def peek(self):
        return self.rows[self.pos][2] if self.pos < len(self.rows) else None

    def take(self, tag, argc):
        next_tag = self.peek()
        seq = self.pos
        require(next_tag is not None, f'event {seq}: need {tag}, got end of tape', 'absent')
        if tag == 'helper-out' and next_tag != tag:
            kind = 'ambiguous' if next_tag == 'helper-in' else 'absent'
            raise EvidenceError(kind, f'event {seq}: no unique helper resume before {next_tag}')
        require(next_tag == tag, f'event {seq}: expected {tag}, found {next_tag}')
        args = self.rows[seq][3:]
        require(len(args) == argc, f'event {seq}: {tag} needs {argc} fields', 'absent')
        self.pos += 1
        return seq, args

    def mem(self, op, addr, value=None):
        seq, (a, size, v) = self.take(op, 3)
        require(all(map(word, (a, size, v))), f'event {seq}: invalid bus fields', 'unsupported')
        require(a == addr and size == 4,
                f'event {seq}: expected {op}32 at {addr:#x}; got {op}{8*size} at {a:#x}')
        require(value is None or v == value, f'event {seq}: wrong {op} value at {addr:#x}')
        self.effects.append([op, a, size, v])
        return seq, v

    def read(self, addr, value=None):
        return self.mem('r', addr, value)[1]

    def write(self, addr, value):
        return self.mem('w', addr, value)[0]

    def call(self, pc, args, *, provide=False, expect=None):
        seq, (target, link, observed) = self.take('helper-in', 3)
        require(word(link) and not link % 2 and self.route.entry < link < self.route.end,
                f'event {seq}: helper link is not in the caller', 'ambiguous')
        require(isinstance(observed, list) and all(map(word, observed)),
                f'event {seq}: missing or invalid helper args', 'absent')
        require(target == pc and observed == args, f'event {seq}: wrong helper or args for {pc:#x}')
        if provide:
            require(self.peek() == 'provide', f'event {self.pos}: no pool-provision sample', 'absent')
            n, change = self.take('provide', 2)
            require(change == [POOL_WORD, POOL], f'event {n}: wrong controlled pool provision')
        n, (from_pc, resume, a0) = self.take('helper-out', 3)
        require((from_pc, resume) == (pc, link), f'event {n}: crossed helper resume', 'ambiguous')
        require(word(a0), f'event {n}: no RV32 helper a0', 'absent')
        require(expect is None or a0 == expect, f'event {n}: wrong controlled return from {pc:#x}')
        self.effects.append(['call', pc, args, a0])
        return seq, a0


def validate(tape, case):
    require(isinstance(tape, dict) and 'events' in tape, 'need ordered caller events', 'absent')
    require(tape.get('schema') == SCHEMA, 'unknown tape schema', 'unsupported')
    require(tape.get('closed') is True, 'capture has no accepted end boundary', 'absent')
    mode = tape.get('mode')
    require(mode in ('standalone', 'reset'), 'unknown capture mode', 'unsupported')
    require((mode == 'standalone') == (isinstance(case, Case)),
            'standalone replay needs its explicit case; reset takes no script', 'unsupported')
    try:
        route = Route(**tape['route'])
    except (KeyError, TypeError) as exc:
        raise EvidenceError('absent', 'need entry, extent and link binding') from exc
    require(all(map(word, (route.entry, route.end, route.link))) and route.entry < route.end
            and route.entry % 2 == route.link % 2 == 0 and not route.entry <= route.link < route.end,
            'invalid routine span or link', 'unsupported')
    require((mode == 'standalone' and route.site is None) or
            (mode == 'reset' and word(route.site) and not route.site % 2
             and not route.entry <= route.site < route.end), 'need one proven reset edge', 'unsupported')
    rows = tape['events']
    require(isinstance(rows, list), 'need an ordered event list', 'absent')
    for e in rows:
        require(isinstance(e, list) and len(e) >= 3 and word(e[0]) and isinstance(e[2], str),
                'unframed or truncated event', 'absent')
        require(type(e[1]) is int and e[1] == 0, 'event not attributable to hart 0', 'ambiguous')
    seqs = [e[0] for e in rows]
    require(all(a < b for a, b in zip(seqs, seqs[1:])), 'duplicate or reordered ordinals', 'ambiguous')
    require(all(i == n for i, n in enumerate(seqs)), 'gap in event ordinals', 'absent')
    counts = Counter(e[2] for e in rows)
    require(all(counts[k] <= 1 for k in ('site', 'rx-in', 'rx-out')),
            'multiple candidate RX invocations or boundaries', 'ambiguous')
    if mode == 'reset' and not rows:
        return route, rows
    require(counts['rx-in'] == counts['rx-out'] == 1, 'need matched RX entry and return', 'absent')
    require(counts['site'] == int(mode == 'reset'), 'missing or unexpected startup call edge', 'absent')
    return route, rows


def replay(tape, case=None):
    """Return Replay or raise EvidenceError(kind, reason).

    For reset, a sealed empty tape is *not-reached in this window*, never an
    all-issued call. For a complete invocation, use actual helper a0's and check
    every ordered caller access. No successes/refusals are deduced from a0=0 at
    RX return, counts, indices, or the appearance of descriptor bytes.
    """
    route, rows = validate(tape, case)
    if not rows:
        return Replay({'status': 'not-reached'}, [], [])
    c = Cursor(rows, route)
    if route.site is not None:
        n, edge = c.take('site', 3)
        require(edge == [route.site, route.entry, route.link], f'event {n}: wrong startup edge')
    n, (pc, link, sp) = c.take('rx-in', 3)
    require([pc, link] == [route.entry, route.link] and word(sp), f'event {n}: wrong RX entry/link')

    def old_mmio(addr):
        return c.read(addr, PRESET[addr] if case else None)

    c.write(PRE, old_mmio(PRE) | 0x80000000)
    _, base = c.call(GET, [0x182], expect=RING if case else None)
    require(base % 4 == 0 and base + 2*RING_BYTES <= U32+1,
            'unmapped model: wrapping or unaligned descriptor arena', 'unsupported')
    for r in range(2):
        reg = REGS + r*16
        c.write(reg, (base + r*RING_BYTES) & 0x1fffffff)
        c.write(reg+4, (old_mmio(reg+4) & 0xffffe000) | 0x400)

    waits = []
    while True:
        expected = None if case is None else (0 if len(waits) < case.delays else POOL)
        ready = c.read(POOL_WORD, expected)
        if ready:
            break
        seq, _ = c.call(WAIT, [100], provide=case is not None and len(waits)+1 == case.delays,
                        expect=WAIT_RET if case else None)
        waits.append(seq)
    require(case is None or len(waits) == case.delays, 'wrong number of pool delays')

    slots, missed, publications = [], [], []
    counters = {a: dict(first_read=None, last_write=None, wraps=0) for a in (FAILED, FILLED)}
    current = {FAILED: case.failed, FILLED: case.filled} if case else {}
    refusals = set(case.refused) if case else set()

    def next_count(addr):
        old = c.read(addr, current.get(addr))
        row = counters[addr]
        if row['first_read'] is None:
            row['first_read'] = old
        nxt = (old + 1) & U32
        if case:  # Natural helpers are outside this observation scope.
            current[addr] = nxt
        row['last_write'] = nxt
        row['wraps'] += (nxt == 0)
        return nxt

    for r in range(2):
        rb, saved = base + r*RING_BYTES, SAVED_BASE + 4*r
        c.write(saved, rb)
        for idx in range(SLOTS):
            if idx:
                c.read(saved, rb)
            k = r*SLOTS + idx
            desc = rb + idx*STRIDE  # latch before FREE
            expect = (U32 if k in refusals else ticket(k)) if case else None
            alloc, id_ = c.call(FREE, [], expect=expect)
            diag = None
            if id_ == U32:
                missed.append(k)
                writes = (c.write(FAILED, next_count(FAILED)),)
                diag, _ = c.call(DIAG, [FMT, U32, idx], expect=DIAG_RET if case else None)
            else:
                pool = c.read(POOL_WORD, POOL if case else None)
                old = c.read(desc+4)
                filled = next_count(FILLED)
                writes = (c.write(desc+8, packet(pool, id_)), c.write(FILLED, filled),
                          c.write(desc+4, header(old)))
            slots.append(Slot(k, desc, id_, alloc, writes, diag))
        reg = REGS + r*16
        publications.append([c.write(reg+8, 0x3ff), c.write(reg+12, 0)])
    enabled = c.write(ENABLE, old_mmio(ENABLE) | 4)
    n, exit_ = c.take('rx-out', 3)
    require(exit_ == [route.link, 0, sp], f'event {n}: wrong RX return PC, a0 or sp')
    require(c.peek() is None, f'event {c.pos}: trailing events after RX return', 'ambiguous')
    summary = dict(status='observed', base=base, pool_after_poll=ready, wait_calls=waits,
                   allocation_calls=len(slots), refused=missed, issued=len(slots)-len(missed),
                   counters={'failed': counters[FAILED], 'filled': counters[FILLED]},
                   ring_publish_seq=publications, enable_seq=enabled, native_a0=0,
                   event_digest=effect_id(c.effects), events=len(c.effects),
                   counts=dict(Counter(e[0] for e in c.effects)))
    return Replay(summary, c.effects, slots)


def same_effects(left, right, label):
    for i, (a, b) in enumerate(zip(left.effects, right.effects)):
        require(a == b, f'{label}: first caller-effect divergence at {i} ({a[0]} vs {b[0]})')
    require(len(left.effects) == len(right.effects), f'{label}: different effect lengths')


def reset_verdict(left, right):
    l, r = left.summary, right.summary
    require(l['status'] == r['status'], 'reset reached RX on only one side')
    result = dict(controlled_failures_tested=False, physical_retirement=False, release=False)
    if l['status'] == 'not-reached':
        return dict(result, status='not-reached-in-either-window', caller_effects_match=None,
                    interpretation='No RX caller path was exercised in the sampled boot windows.')
    require(l['status'] == 'observed', 'unrecognized reset window result', 'unsupported')
    same_effects(left, right, 'natural reset')
    return dict(result, status='matched-natural-invocation', caller_effects_match=True,
                refusal_slots_observed=l['refused'], pool_delays_observed=len(l['wait_calls']),
                unobserved_branches=[name for name, hits in (('FREE refused', l['refused']),
                    ('FREE issued', l['issued']), ('pool wait', l['wait_calls'])) if not hits],
                interpretation='Only naturally traversed branches with these inputs were compared.')
