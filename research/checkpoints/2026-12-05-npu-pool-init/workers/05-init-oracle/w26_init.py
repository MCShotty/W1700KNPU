"""Streaming data-effect oracle for the resident branch of W26's public builder.

Guest addresses are integers, not host pointers. This module does not collect
traces, emulate a CPU, open a binary, or run or substitute for any helper.
"""

from dataclasses import dataclass
from hashlib import sha256
from itertools import islice
from struct import Struct, pack
from typing import Iterable, Iterator

ENTRY, RET_PC = 0x84004E76, 0x84004F48
GETTER = 0x84005200
RESIDENT_SLOT = 0x3E90469C
DEFAULT_GP = 0x3E9013A8  # synthetic placement used by s3, not a physical binding
GUARD = 16
MAX_REGIONS, MAX_SNAPSHOT_BYTES = 64, 16 * 1024 * 1024
_TOP, _FRAME, _CHUNK = 1 << 32, 16, 4096
_ZERO_CHUNK = bytes(_CHUNK)

# Builder setup stores, in order. The halfword cursor slots are NOT words.
_SETUP = (
    (0x3E901B9C, 0x1C), (0x3E901BA0, 0),
    (0x3E901BA8, 0x1D), (0x3E901BAC, 0),
    (0x3E901BB8, 0x13), (0x3E901BBC, 0),
    (0x3E901BC4, 0x14), (0x3E901BC8, 0),
)

Event = tuple[str | int, ...]
# Tag, then the indicated number of unsigned 32-bit little-endian fields.
_CODEC = {
    kind: (tag, arity, Struct('<B' + 'I' * arity))
    for tag, (kind, arity) in enumerate((
        ('entry', 4), ('w', 3), ('r', 3), ('get', 6), ('got', 4), ('return', 5),
    ), 1)
}


class CheckError(ValueError):
    """Invalid fixture, trace, or readback, with a bounded diagnostic."""


def _need(ok, why):
    if not ok:
        raise CheckError(why)


def _u32(x):
    return type(x) is int and 0 <= x < _TOP


@dataclass(frozen=True, slots=True)
class Layout:
    table_8a: int
    table_12: int
    resident: int
    pointee_1d: int
    gp: int = DEFAULT_GP
    pointee_1d_size: int = 4  # captured opaque extent, not a native size claim


@dataclass(frozen=True, slots=True)
class Region:
    name: str
    base: int
    data: bytes

    @property
    def end(self):
        return self.base + len(self.data)


def _regions(regions, when):
    try:
        stream = iter(regions)
    except TypeError as exc:
        raise CheckError(f'{when}: expected an iterable of regions') from exc
    items, names, size = [], set(), 0
    for r in islice(stream, MAX_REGIONS + 1):
        _need(len(items) < MAX_REGIONS, f'{when}: invalid region count')
        _need(type(r) is Region, f'{when}: expected a Region')
        _need(type(r.name) is str and 0 < len(r.name) <= 64 and
              all(c.isascii() and (c.isalnum() or c in '._-') for c in r.name),
              f'{when}: invalid region name')
        _need(r.name not in names, f'{when}: duplicate region {r.name}')
        names.add(r.name)
        _need(type(r.data) is bytes and bool(r.data) and _u32(r.base) and r.end <= _TOP,
              f'{when}: {r.name}: invalid immutable bytes or address extent')
        size += len(r.data)
        _need(size <= MAX_SNAPSHOT_BYTES, f'{when}: snapshot byte budget exceeded')
        items.append(r)
    _need(bool(items), f'{when}: invalid region count')
    items.sort(key=lambda r: r.base)
    for left, right in zip(items, items[1:]):
        _need(left.end <= right.base, f'{when}: regions {left.name}/{right.name} overlap')
    return tuple(items)


@dataclass(frozen=True, slots=True)
class Fixture:
    layout: Layout
    sp: int                 # caller's SP at public entry
    link: int               # caller's original RA at public entry
    before: tuple[Region, ...]

    def __post_init__(self):
        object.__setattr__(self, 'before', _regions(self.before, 'before'))
        _validate_fixture(self)


@dataclass(frozen=True, slots=True)
class _Fill:
    base: int
    count: int
    indexed: bool

    @property
    def end(self):
        return self.base + 2 * self.count


def _getter(f, caller, selector, result):
    # All three original call instructions are two-byte c.jal (s2).
    link, sp, gp = caller + 2, f.sp - _FRAME, f.layout.gp
    yield f'selector {selector:#04x} entry', ('get', caller, GETTER, selector, link, sp, gp)
    yield f'selector {selector:#04x} resume', ('got', link, result, sp, gp)


def _plan(f: Fixture) -> Iterator[tuple[str, Event | _Fill]]:
    """Small declarative plan from s2; no observed registers or events as inputs."""
    d = f.layout
    yield 'public entry', ('entry', ENTRY, f.link, f.sp, d.gp)
    for address, value in _SETUP:
        yield 'selector setup', ('w', address, 4, value)
    yield from _getter(f, 0x84004EC8, 0x8A, d.table_8a)
    yield 'publish table_8a', ('w', d.gp + 0x7E0, 4, d.table_8a)
    yield 'table_8a', _Fill(d.table_8a, 0x4000, True)
    yield 'secondary absolute cursor', ('w', 0x3E901BA4, 2, 0)
    yield 'secondary GP cursor', ('w', d.gp + 0x7D8, 2, 0)
    yield from _getter(f, 0x84004EEC, 0x12, d.table_12)
    yield 'publish table_12', ('w', d.gp + 0x7DC, 4, d.table_12)
    yield 'table_12', _Fill(d.table_12, 0x7000, True)
    yield 'resident pointer', ('r', RESIDENT_SLOT, 4, d.resident)
    yield 'resident zero fill', _Fill(d.resident, 0x7000, False)
    yield from _getter(f, 0x84004F2A, 0x1D, d.pointee_1d)
    yield 'publish selector_1d', ('w', 0x3E901BC0, 4, d.pointee_1d)
    yield 'regular absolute cursor', ('w', 0x3E901BB4, 2, 0)
    yield 'regular GP cursor', ('w', d.gp + 0x7EC, 2, 0)
    yield 'public return', ('return', RET_PC, f.link, 0, f.sp, d.gp)


def _validate_fixture(f):
    d = f.layout
    _need(type(d) is Layout, 'expected a Layout')
    for name, address, align in (
        ('table_8a', d.table_8a, 2), ('table_12', d.table_12, 2),
        ('resident', d.resident, 2), ('pointee_1d', d.pointee_1d, 4),
        ('gp', d.gp, 4), ('public sp', f.sp, 16), ('public link', f.link, 2),
    ):
        _need(_u32(address) and address != 0 and address % align == 0,
              f'{name}: expected nonzero aligned RV32 address')
    _need(not ENTRY <= f.link < RET_PC + 2 and f.link not in (GETTER, 0x8400420A),
          'public link points into the builder or to a helper entry')
    _need(type(d.pointee_1d_size) is int and 4 <= d.pointee_1d_size <= MAX_SNAPSHOT_BYTES,
          'invalid captured extent for pointee_1d')
    _need(all(r.end <= f.sp - _FRAME or f.sp <= r.base for r in f.before),
          'data snapshot overlaps public ABI frame')

    spans = [(d.pointee_1d, d.pointee_1d + d.pointee_1d_size, 'pointee_1d')]
    for label, op in _plan(f):
        if isinstance(op, _Fill):
            spans.append((op.base - GUARD, op.end + GUARD, label))
        elif op[0] in ('w', 'r'):
            spans.append((op[1], op[1] + op[2], label))
    spans.sort()
    for lo, hi, label in spans:
        _need(0 <= lo < hi <= _TOP, f'{label}: extent outside RV32 address space')
    for left, right in zip(spans, spans[1:]):
        _need(left[1] <= right[0], f'fixture spans overlap: {left[2]}/{right[2]}')
    for lo, hi, label in spans:
        _need(any(r.base <= lo and hi <= r.end for r in f.before),
              f'{label}: no complete span in snapshot (including any canaries)')

    slot = next(r for r in f.before if r.base <= RESIDENT_SLOT and RESIDENT_SLOT + 4 <= r.end)
    off = RESIDENT_SLOT - slot.base
    _need(int.from_bytes(slot.data[off:off + 4], 'little') == d.resident,
          'resident slot must already contain the provisioned nonzero pointer')


def _steps(f):
    for label, op in _plan(f):
        if isinstance(op, _Fill):
            for i in range(op.count):
                yield label, ('w', op.base + 2 * i, 2, i if op.indexed else 0)
        else:
            yield label, op


def expected_events(fixture: Fixture) -> Iterator[Event]:
    """Generate expected events lazily. Do not use as an observed producer."""
    _need(type(fixture) is Fixture, 'expected a validated Fixture')
    for _, event in _steps(fixture):
        yield event


def _codec(event):
    if (type(event) is tuple and 4 <= len(event) <= 7 and
            type(event[0]) is str and len(event[0]) <= 6):
        form = _CODEC.get(event[0])
        if form is not None and len(event) == form[1] + 1 and all(_u32(x) for x in event[1:]):
            return form
    return None


def _show(event):
    return event[0] + '(' + ', '.join(f'{v:#x}' for v in event[1:]) + ')'


def _compare_range(old, new, lo, hi, label, patch, canaries):
    before, after = memoryview(old.data), memoryview(new.data)
    for at in range(lo, hi, _CHUNK):
        end = min(at + _CHUNK, hi)
        a, b = at - old.base, end - old.base
        got = after[a:b]
        if patch is None:
            want = before[a:b]
        elif isinstance(patch, _Fill):
            first, size = (at - lo) // 2, end - at
            want = (pack(f'<{size // 2}H', *range(first, first + size // 2))
                    if patch.indexed else _ZERO_CHUNK[:size])
        else:
            want = patch[at - lo:end - lo]
        if got != want:
            i = next(i for i, (x, y) in enumerate(zip(got, want)) if x != y)
            address = at + i
            where = next((name for start, stop, name in canaries if start <= address < stop), label)
            raise CheckError(f'{old.name}: {where} byte at {address:#010x}: '
                             f'expected {want[i]:#04x}, got {got[i]:#04x}')


def _compare_post(f, after):
    post = _regions(after, 'after')
    _need(len(post) == len(f.before), 'after: region set differs from before')
    for old, new in zip(f.before, post):
        _need((old.name, old.base, old.end) == (new.name, new.base, new.end),
              f'after: region identity/base/extent differs for {old.name}')

    # Build a fixed number of spans, not an expected trace replay or full RAM
    # copy. The bytes of every gap and both guards come from the entry snapshot.
    patches, canaries = [], []
    for label, op in _plan(f):
        if isinstance(op, _Fill):
            patches.append((op.base, op.end, label, op))
            canaries.extend(((op.base - GUARD, op.base, label + ' left canary'),
                             (op.end, op.end + GUARD, label + ' right canary')))
        elif op[0] == 'w':
            _, address, size, value = op
            patches.append((address, address + size, label, value.to_bytes(size, 'little')))
    patches.sort(key=lambda p: p[0])
    digest = sha256(b'w26-init-data-v1\0')
    total = 0
    for old, new in zip(f.before, post):
        cursor = old.base
        for lo, hi, label, patch in patches:
            if old.base <= lo < old.end:
                _compare_range(old, new, cursor, lo, 'untouched', None, canaries)
                _compare_range(old, new, lo, hi, label, patch, canaries)
                cursor = hi
        _compare_range(old, new, cursor, old.end, 'untouched', None, canaries)
        name = new.name.encode('ascii')
        digest.update(pack('<III', new.base, len(new.data), len(name)))
        digest.update(name)
        digest.update(new.data)
        total += len(new.data)
    return total, total - sum(hi - lo for lo, hi, _, _ in patches), digest.hexdigest()


@dataclass(frozen=True, slots=True)
class Summary:
    events: int
    writes: int
    reads: int
    selectors: int
    compared_bytes: int
    untouched_bytes: int
    trace_sha256: str
    data_sha256: str


class Checker:
    """Single-use push verifier. Feed the entire frame, then finish at EOF."""

    def __init__(self, fixture: Fixture):
        _need(type(fixture) is Fixture, 'expected a validated Fixture')
        self._fixture = fixture
        self._steps = _steps(fixture)
        self._trace = sha256(b'w26-init-trace-v1\0')
        self._events = self._writes = self._reads = self._selectors = 0
        self._closed = False

    def feed(self, event: Event) -> None:
        _need(not self._closed, 'checker is closed')
        step = next(self._steps, None)
        if step is None:
            self._closed = True
            raise CheckError(f'effect #{self._events}: extra event after public return')
        label, want = step
        form = _codec(event)
        if form is None or event != want:
            self._closed = True
            got = _show(event) if form is not None else '<malformed event>'
            raise CheckError(f'effect #{self._events} ({label}): expected {_show(want)}, got {got}')
        tag, _, encoding = form
        self._trace.update(encoding.pack(tag, *event[1:]))
        self._events += 1
        self._writes += event[0] == 'w'
        self._reads += event[0] == 'r'
        self._selectors += event[0] == 'get'

    def finish(self, after: Iterable[Region]) -> Summary:
        _need(not self._closed, 'checker is closed')
        self._closed = True
        step = next(self._steps, None)
        if step is not None:
            label, want = step
            raise CheckError(f'effect #{self._events} ({label}): missing {_show(want)} at EOF')
        total, untouched, data_hash = _compare_post(self._fixture, after)
        return Summary(self._events, self._writes, self._reads, self._selectors,
                       total, untouched, self._trace.hexdigest(), data_hash)


def verify(fixture: Fixture, observed: Iterable[Event], after: Iterable[Region]) -> Summary:
    """Pull interface. Reads at most one event past the expected frame."""
    check = Checker(fixture)
    for event in observed:
        check.feed(event)
    return check.finish(after)
