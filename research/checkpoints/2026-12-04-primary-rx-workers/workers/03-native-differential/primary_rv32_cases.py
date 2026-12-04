"""Synthetic SRAM and an external-transaction oracle for selected primary RX."""
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import zip_longest
from struct import pack

PAGE = 0x1000
U32 = 0xFFFFFFFF
HEAD = (0x3E902CEC, 0x3E902AAC)
RING_ROOT = (0x3E902AA8, 0x3E901F48)
STATS_ROOT = (0x3E901F04, 0x3E901F18)
POOL = 0x3E90396C
# Native root addresses, but synthetic pointees, not TX mappings.
RING = (0x42000000, 0x42002000)
STATS = (0x42004100, 0x42004500)
RING_COUNT, STRIDE = 512, 12
DONE, VISIT, EMPTY_ID, NULL_LEN, ACCEPT, REFUSE = 0x14, 0x24, 0x28, 0x2C, 0x30, 0x6C
COUNTERS = (DONE, VISIT, EMPTY_ID, NULL_LEN, ACCEPT, REFUSE)


class HarnessError(RuntimeError):
    pass


def need(ok, message):
    if not ok:
        raise HarnessError(message)


@dataclass(frozen=True)
class Slot:
    ident: int
    word4: int
    length: int
    word8: int
    flags: int
    tail: int
    metadata: int | None = None

    def wire(self):
        return pack('<IHHHBB', self.ident, self.word4, self.length, self.word8,
                    self.flags, self.tail)


@dataclass(frozen=True)
class Reply:
    service: str
    result: int | None = 0  # None stops at leaf entry; 0 for a returning void leaf


@dataclass(frozen=True)
class Case:
    name: str
    lane: int
    heads: tuple[int, int] = (37, 233)
    slots: tuple[tuple[int, int, Slot], ...] = ()
    replies: tuple[Reply, ...] = ()
    pool: int = 0xBFFFF800


@dataclass(frozen=True)
class Region:
    base: int
    data: bytes

    def covers(self, address, width):
        return self.base <= address and address + width <= self.base + len(self.data)


@dataclass(frozen=True)
class Fixture:
    case: Case
    ram: tuple[Region, ...]


@dataclass(frozen=True)
class Call:
    service: str
    args: tuple[int, ...]
    returned: bool
    result: int | None = None  # None for void and for unreturned calls


@dataclass(frozen=True)
class ABI:
    sp: int
    ra: int
    saved: tuple[tuple[int, int], ...]  # (register number, value), including gp/tp


@dataclass(frozen=True)
class Edge:
    label: str
    source: int
    target: int
    abi: ABI  # observed before executing the instruction at target


@dataclass(frozen=True)
class Trace:
    outcome: str
    events: tuple[tuple, ...]
    ram: tuple[Region, ...]
    # Only the guest runner fills in control observations; these are not normalized
    # across two implementations whose call sites and frames may differ.
    edges: tuple[Edge, ...] = ()
    entry_abi: ABI | None = None
    terminal_abi: ABI | None = None
    terminal_pc: int | None = None

    @property
    def calls(self):
        calls = []
        for op, *fields in self.events:
            if op == 'enter':
                calls.append(Call(fields[0], tuple(fields[1:]), False))
            elif op == 'return':
                call = calls[-1]
                calls[-1] = Call(call.service, call.args, True,
                                 fields[1] if len(fields) == 2 else None)
        return tuple(calls)


class Tape:
    def __init__(self, replies):
        self.replies = replies
        self.used = 0

    def take(self, service):
        need(self.used < len(self.replies), f'unexpected {service} entry')
        reply = self.replies[self.used]
        need(reply.service == service, f'expected {reply.service} entry, got {service}')
        self.used += 1
        return reply.result

    def finish(self):
        need(self.used == len(self.replies), 'run ended with unused leaf replies')


def return_event(service, result):
    return ('return', service, result) if service == 'publish' else ('return', service)


def slot_at(lane, index):
    return RING[lane] + STRIDE * index


def metadata_at(pool, ident):
    return (((pool & 0x3FFFFFFF) | 0x40000000) + (ident << 11)) & U32


def sram_sha256(ram):
    h = sha256()
    for region in ram:
        h.update(pack('<II', region.base, len(region.data)))
        h.update(region.data)
    return h.hexdigest()


def read_sram(ram, address, width):
    for region in ram:
        if region.covers(address, width):
            off = address - region.base
            return int.from_bytes(region.data[off:off + width], 'little')
    raise HarnessError(f'outside fixture SRAM: {address:#010x}/{width}')


UNOWNED = Slot(0x10203040, 0xFEED, 0x1234, 0xFAC1, 0xB6, 0xE9)
A = Slot(0x00018003, 0xF123, 0x8123, 0x8ACE, 0xAD, 0xE7, 0xDEED1001)
B = Slot(0x00020004, 0x8120, 0xF00D, 0xF234, 0xD7, 0xB8, 0xFEED2002)
NULL = Slot(0x1234, 0xB124, 0, 0xF125, 0xCF, 0xE2)
SIGNED_EMPTY = Slot(0x80008003, 0xF134, 0xF135, 0xF136, 0xB3, 0x91)


def validate_case(case):
    need(case.lane in (0, 1) and len(case.heads) == 2 and
         all(0 <= h < RING_COUNT for h in case.heads), 'fixture is for lanes 0/1 and 512 slots')
    need(0 <= case.pool <= U32, 'pool must be a u32')
    for i, r in enumerate(case.replies):
        need(r.service in ('publish', 'free'), f'invalid leaf {r.service}')
        need(r.result is not None or i == len(case.replies) - 1,
             'a pending call must be the final reply')
        if r.result is not None:
            need(0 <= r.result <= U32 and (r.service == 'publish' or r.result == 0),
                 'publish returns a u32; use 0 to return from void free')


def make_fixture(case):
    """Freeze the initialized SRAM; each invocation maps a fresh copy."""
    validate_case(case)
    banks = {0x3E901000: bytearray(b'\xA5' * (3 * PAGE)),
             0x42004000: bytearray(b'\x96' * PAGE)}
    for base in RING:
        banks[base] = bytearray(UNOWNED.wire() * RING_COUNT + b'\x5A' * 0x800)

    def put(address, width, value):
        for base, blob in banks.items():
            off = address - base
            if 0 <= off and off + width <= len(blob):
                blob[off:off + width] = value.to_bytes(width, 'little')
                return
        raise HarnessError(f'initializer outside fixture SRAM: {address:#010x}/{width}')

    for lane in (0, 1):
        put(HEAD[lane], 2, case.heads[lane])
        put(RING_ROOT[lane], 4, RING[lane])
        put(STATS_ROOT[lane], 4, STATS[lane])
        for offset in COUNTERS:
            seed = U32 if (lane, offset) in ((0, VISIT), (1, REFUSE)) else (
                0x6A000000 | (lane << 20) | offset)
            put(STATS[lane] + offset, 4, seed)
    put(POOL, 4, case.pool)

    used, meta, meta_pages = set(), {}, set()
    for lane, index, slot in case.slots:
        need(lane in (0, 1) and 0 <= index < RING_COUNT and (lane, index) not in used,
             'invalid or duplicate descriptor placement')
        used.add((lane, index))
        off = STRIDE * index
        banks[RING[lane]][off:off + STRIDE] = slot.wire()
        if slot.flags & 1 and slot.ident < 0x80000000 and slot.length:
            need(slot.metadata is not None and 0 <= slot.metadata <= U32,
                 'a publishable descriptor needs a u32 metadata word')
            addr = metadata_at(case.pool, slot.ident)
            base = addr & -PAGE
            need(addr % 4 == 0, 'metadata must be word-aligned')
            if base not in meta_pages:
                need(not any(b <= base < b + len(data) for b, data in banks.items()),
                     'metadata overlaps roots, ring, or stats')
                meta_pages.add(base)
                banks[base] = bytearray(b'\xC3' * PAGE)
            need(meta.setdefault(addr, slot.metadata) == slot.metadata,
                 'different metadata values at one address')
            put(addr, 4, slot.metadata)
    return Fixture(case, tuple(Region(b, bytes(data)) for b, data in sorted(banks.items())))


def after_return(fixture, trace, name, replies):
    """A new invocation on the prior terminal SRAM, not a freshly seeded FIFO."""
    need(trace.outcome == 'returned', 'cannot reoffer after an unreturned invocation')
    heads = tuple(read_sram(trace.ram, addr, 2) for addr in HEAD)
    case = replace(fixture.case, name=name, heads=heads, slots=(), replies=replies)
    validate_case(case)
    return Fixture(case, trace.ram)


def expected(fixture):
    """Golden caller timeline from the RV32 listing (s8) and selected return (s1).

    Private stack and machine control edges are separate. The controlled leaves
    do not mutate SRAM. The firmware scheduler/free have additional side effects
    which are deliberately outside this fixture.
    """
    lane = fixture.case.lane
    ram = [(r.base, bytearray(r.data)) for r in fixture.ram]
    events = []
    tape = Tape(fixture.case.replies)

    def location(a, n):
        for b, data in ram:
            off = a - b
            if 0 <= off and off + n <= len(data):
                return data, off
        raise HarnessError(f'oracle read/write outside SRAM: {a:#010x}/{n}')

    def r(a, n):
        data, off = location(a, n)
        v = int.from_bytes(data[off:off + n], 'little')
        events.append(('r', a, n, v))
        return v

    def w(a, n, v):
        data, off = location(a, n)
        data[off:off + n] = v.to_bytes(n, 'little')
        events.append(('w', a, n, v))

    def bump(a):
        w(a, 4, (r(a, 4) + 1) & U32)

    def call(service, *args):
        events.append(('enter', service, *args))
        rc = tape.take(service)
        if rc is not None:
            events.append(return_event(service, rc))
        return rc

    def finish(service=None):
        tape.finish()
        events.append(('exit',) if service is None else ('pending', service))
        outcome = 'returned' if service is None else f'pending-{service}'
        return Trace(outcome, tuple(events), tuple(Region(b, bytes(d)) for b, d in ram))

    head = r(HEAD[lane], 2)
    for _ in range(256 if lane == 0 else 1):
        s = r(RING_ROOT[lane], 4) + STRIDE * head
        if not r(s + 10, 1) & 1:
            break
        stats = r(STATS_ROOT[lane], 4)
        ident = r(s, 4)
        bump(stats + VISIT)
        if ident & 0x80000000:                         # blt, before length lhu
            bump(r(STATS_ROOT[lane], 4) + EMPTY_ID)
        elif (length := r(s + 6, 2)) == 0:
            bump(r(STATS_ROOT[lane], 4) + NULL_LEN)
        else:
            pool = r(POOL, 4)
            flags = r(s + 10, 1)
            meta = r(metadata_at(pool, ident), 4)
            a6 = r(s + 8, 2)
            a4 = r(s + 11, 1)
            a3 = r(s + 4, 2)
            src = ((((pool + (ident << 11)) & 0x3FFFFFFF) | 0x80000000) + 0x80) & U32
            rc = call('publish', src, length, lane, a3, a4, flags >> 2, a6,
                      (flags >> 1) & 1, meta)
            if rc is None:
                return finish('publish')
            if lane == 0 and rc != 0:                 # selected a5b6, not stock drop
                return finish()                        # before the next stats-root load
            a = r(STATS_ROOT[lane], 4) + (ACCEPT if rc == 0 else REFUSE)
            old = r(a, 4)
            free_id = r(s, 2)                          # between counter load and store
            w(a, 4, (old + 1) & U32)
            if call('free', free_id) is None:
                return finish('free')
        for off, width, value in ((0, 4, U32), (4, 4, 0), (8, 2, 0), (11, 1, 0), (10, 1, 0)):
            w(s + off, width, value)
        head = (head + 1) & 0xFFFF
        if head == RING_COUNT:
            head = 0
        stats = r(STATS_ROOT[lane], 4)
        w(HEAD[lane], 2, head)
        bump(stats + DONE)
    return finish()


def assert_same(want, got, context):
    for i, (a, b) in enumerate(zip_longest(want.events, got.events)):
        need(a == b, f'{context}: event {i}: expected {a!r}, observed {b!r}')
    need(want.outcome == got.outcome,
         f'{context}: expected {want.outcome}, observed {got.outcome}')
    for a, b in zip_longest(want.ram, got.ram):
        need(a is not None and b is not None and a.base == b.base and len(a.data) == len(b.data),
             f'{context}: different SRAM maps')
        if a.data != b.data:
            off = next(i for i, (x, y) in enumerate(zip(a.data, b.data)) if x != y)
            raise HarnessError(f'{context}: SRAM at {a.base + off:#010x}: '
                               f'expected {a.data[off]:#04x}, observed {b.data[off]:#04x}')


def normal_cases():
    cases = []
    for lane, head in enumerate((37, 233)):
        prefix = f'lane{lane}-'
        refused = (Reply('publish', U32),) if lane == 0 else (Reply('publish', 7), Reply('free'))
        cases.append(Case(prefix + 'empty', lane))
        for suffix, slot, replies in (
            ('accepted', A, (Reply('publish'), Reply('free'))),
            ('refused', B, refused),
            ('null-length', NULL, ()),
            ('signed-empty', SIGNED_EMPTY, ()),
            ('publish-pending', A, (Reply('publish', None),)),
            ('free-pending', B, (Reply('publish', 0 if lane == 0 else U32), Reply('free', None))),
        ):
            cases.append(Case(prefix + suffix, lane, slots=((lane, head, slot),), replies=replies))
    cases.append(Case('lane0-wrap', 0, (511, 233), ((0, 511, B), (0, 0, A)),
                      (Reply('publish'), Reply('free')) * 2))
    cases.append(Case('lane1-wrap', 1, (37, 511), ((1, 511, A), (1, 0, B)),
                      (Reply('publish'), Reply('free'))))
    cases.append(Case('lane0-budget', 0, (400, 233),
                      tuple((0, (400 + i) % RING_COUNT, NULL) for i in range(257))))
    return tuple(cases)


REOFFER = 'lane0-retained-then-reoffer'
REOFFER_FOLLOWUPS = ((REOFFER + '/retry', (Reply('publish'), Reply('free'))),
                     (REOFFER + '/idle', ()))


def reoffer_case():
    """Retire a sibling through wrap, then refuse the next owned record."""
    return Case(REOFFER, 0, (511, 233), ((0, 511, A), (0, 0, B)),
                (Reply('publish'), Reply('free'), Reply('publish', 1)))
