"""Offline body-effect oracle for the pre-use 0x84004e1c reinitializer.

Predictions are not observations. This module neither runs code nor models a
lock, an endpoint, or a way of establishing ownership on a real system.
"""

from dataclasses import dataclass
from enum import Enum
from struct import Struct
from typing import Iterable, Iterator

ENTRY, BODY_END = 0x84004E1C, 0x84004E76
ACQUIRE, RELEASE = 0x840064B4, 0x8400651C
A, B = 0x3E901BA8, 0x3E901B9C
GLOBAL_CURSOR = 0x3E901BA4
GP_CURSOR_OFF, REGULAR_PTR_OFF, TABLE_PTR_OFF = 0x7D8, 0x7DC, 0x7E0
TABLE_COUNT, REGULAR_COUNT = 0x4000, 0x7000
GUARD = 32  # synthetic; on each side of each table
ADAPTER_LO, ADAPTER_HI = 0x84059000, 0x84059800

_U32_END = 1 << 32
_H = Struct('<H')
_I = Struct('<I')
Event = tuple[str, int, int, int]
# ('r' or 'w', byte address, width in bytes, unsigned value)
# ('call', helper entry PC, descriptor, link); also used for the tail transfer.


def _u32(value):
    return type(value) is int and 0 <= value < _U32_END


class Mismatch(ValueError):
    """An observation is not the specified prefix of this fixture's effects."""


@dataclass(frozen=True, slots=True)
class Ownership:
    initialized: bool
    pre_use: bool
    cpu_owned: bool
    healthy: bool
    outstanding: int

    def __post_init__(self):
        if not all(flag is True for flag in
                   (self.initialized, self.pre_use, self.cpu_owned, self.healthy)):
            raise ValueError('requires initialized, pre-use, healthy CPU ownership')
        if type(self.outstanding) is not int or self.outstanding != 0:
            raise ValueError('requires explicit zero outstanding ownership')


@dataclass(frozen=True, slots=True)
class Layout:
    # Defaults are from the offline s3 scene, not physical bindings.
    gp: int = 0x3E9013A8
    table: int = 0x46301000
    regular: int = 0x46201000
    caller_link: int = 0x46510000

    @property
    def gp_cursor(self):
        return self.gp + GP_CURSOR_OFF

    @property
    def regular_ptr(self):
        return self.gp + REGULAR_PTR_OFF

    @property
    def table_ptr(self):
        return self.gp + TABLE_PTR_OFF

    def __post_init__(self):
        for name, alignment in (('gp', 4), ('table', 2), ('regular', 2),
                                ('caller_link', 2)):
            addr = getattr(self, name)
            if not _u32(addr) or not addr or addr % alignment:
                raise ValueError(f'{name}: invalid synthetic address or alignment')
        spans = sorted((
            (self.table - GUARD, self.table + 2 * TABLE_COUNT + GUARD, 'table'),
            (self.regular - GUARD, self.regular + 2 * REGULAR_COUNT + GUARD, 'regular'),
            (self.gp_cursor, self.table_ptr + 4, 'gp cells'),
            (B, A + 4, 'fixed control area'),  # synthetic reservation, not helper state
            (ENTRY, BODY_END, 'native body'),
            (ACQUIRE, ACQUIRE + 2, 'acquire PC'),
            (RELEASE, RELEASE + 2, 'release PC'),
            (self.caller_link, self.caller_link + 2, 'caller PC'),
            (ADAPTER_LO, ADAPTER_HI, 'adapter window'),
        ))
        for lo, hi, name in spans:
            if not 0 <= lo < hi <= _U32_END:
                raise ValueError(f'{name}: span wraps or leaves RV32 address space')
        for (_, hi, name), (lo, _, other) in zip(spans, spans[1:]):
            if hi > lo:
                raise ValueError(f'overlapping spans: {name}, {other}')


@dataclass(frozen=True, slots=True)
class Image:
    """Fixed-size, little-endian body snapshot, excluding helper interiors."""

    table: bytes         # left guard, all 0x4000 halfwords, right guard
    regular: bytes       # left guard, 0x7000 halfwords, right guard
    global_cell: bytes   # global cursor halfword and its high-half sentinel
    gp_cells: bytes      # GP cursor, high-half sentinel, regular pointer, table pointer

    def __post_init__(self):
        for name, size in (('table', 2 * (GUARD + TABLE_COUNT)),
                           ('regular', 2 * (GUARD + REGULAR_COUNT)),
                           ('global_cell', 4), ('gp_cells', 12)):
            data = getattr(self, name)
            if type(data) is not bytes or len(data) != size:
                raise ValueError(f'{name}: requires exactly {size} immutable bytes')


@dataclass(frozen=True, slots=True)
class Fixture:
    layout: Layout
    ownership: Ownership
    before: Image

    def __post_init__(self):
        if (type(self.layout) is not Layout or type(self.ownership) is not Ownership
                or type(self.before) is not Image):
            raise ValueError('layout, explicit ownership, and full before image required')
        image, layout = self.before, self.layout
        if (_I.unpack_from(image.gp_cells, 4)[0] != layout.regular
                or _I.unpack_from(image.gp_cells, 8)[0] != layout.table):
            raise ValueError('initial pointer cells do not match the layout')
        if any(_H.unpack_from(cell)[0] >= TABLE_COUNT
               for cell in (image.global_cell, image.gp_cells)):
            raise ValueError('requires both secondary cursor seeds to be in range')
        seen = bytearray(TABLE_COUNT)
        for i in range(TABLE_COUNT):
            entry = _H.unpack_from(image.table, GUARD + 2 * i)[0]
            if entry >= TABLE_COUNT or seen[entry]:
                raise ValueError(f'table slot {i}: prior IDs are not a complete permutation')
            seen[entry] = 1


class Prior(Enum):
    WRAPPED = 'wrapped'
    PERMUTED = 'permuted'


def _ids(count, at):
    out = bytearray(2 * count)
    for i in range(count):
        _H.pack_into(out, 2 * i, at(i))
    return bytes(out)


_INDEX = _ids(TABLE_COUNT, lambda i: i)
_REGULAR = b'\x57' * GUARD + _ids(REGULAR_COUNT, lambda i: i) + b'\x92' * GUARD


def make_fixture(ownership: Ownership, *, prior: Prior, cursor: int = TABLE_COUNT - 1,
                 layout: Layout = Layout()) -> Fixture:
    """Make a complete synthetic fixture; ownership is a required declaration."""
    if type(ownership) is not Ownership or type(layout) is not Layout:
        raise ValueError('an explicit Ownership and a Layout are required')
    if type(cursor) is not int or not 0 <= cursor < TABLE_COUNT:
        raise ValueError('cursor seed out of range')
    if prior is Prior.WRAPPED:
        slots = _ids(TABLE_COUNT, lambda i: (i + 1) % TABLE_COUNT)
    elif prior is Prior.PERMUTED:
        slots = _ids(TABLE_COUNT, lambda i: (5 * i + 7) % TABLE_COUNT)
    else:
        raise ValueError('specify a supported prior contents pattern')
    before = Image(b'\xb6' * GUARD + slots + b'\xc9' * GUARD, _REGULAR,
                   _H.pack(cursor) + b'\x3c\xa5',
                   _H.pack(cursor) + b'\xde\x51' + _I.pack(layout.regular)
                   + _I.pack(layout.table))
    return Fixture(layout, ownership, before)


class Phase(Enum):
    BEFORE_TABLE_LOAD = 'before-table-load'
    BEFORE_FILL_STORE = 'before-fill-store'
    BEFORE_GLOBAL_CLEAR = 'before-global-clear'
    BEFORE_GP_CLEAR = 'before-gp-clear'
    BEFORE_RELEASE_A = 'before-release-a'
    BEFORE_TAIL_B = 'before-tail-b'
    CALLER = 'caller'


@dataclass(frozen=True, slots=True)
class Cut:
    phase: Phase
    stores: int | None = None  # only for BEFORE_FILL_STORE; already retired

    def __post_init__(self):
        if type(self.phase) is not Phase:
            raise ValueError('invalid checkpoint phase')
        if self.phase is Phase.BEFORE_FILL_STORE:
            if type(self.stores) is not int or not 0 <= self.stores < TABLE_COUNT:
                raise ValueError('fill cut needs a retired-store count in [0, 0x4000)')
        elif self.stores is not None:
            raise ValueError('store count belongs only to a fill cut')


@dataclass(frozen=True, slots=True)
class Observation:
    """Supplied by the caller, never constructed by this oracle from predictions."""

    before: Image
    events: Iterable[Event]  # one-shot is fine; captured in retired body-effect order
    after: Image
    halt_pc: int
    returned: bool           # explicit observation of caller arrival, not a tail call

    def __post_init__(self):
        if type(self.before) is not Image or type(self.after) is not Image:
            raise ValueError('full before and after images are required')
        if not _u32(self.halt_pc) or not self.halt_pc or self.halt_pc % 2:
            raise ValueError('invalid observed instruction PC')
        if type(self.returned) is not bool:
            raise ValueError('returned must be an explicit bool')


@dataclass(frozen=True, slots=True)
class Prediction:
    after: Image
    event_count: int
    halt_pc: int
    returned: bool


@dataclass(frozen=True, slots=True)
class _Plan:
    load: bool
    stores: int
    clears: int
    releases: int
    pc: int
    returned: bool = False

    @property
    def event_count(self):
        return 2 + int(self.load) + self.stores + self.clears + self.releases


_LATE_CUTS = {  # phase -> (# clears, # releases, PC of next native effect)
    Phase.BEFORE_GLOBAL_CLEAR: (0, 0, 0x84004E5A),
    Phase.BEFORE_GP_CLEAR: (1, 0, 0x84004E5E),
    Phase.BEFORE_RELEASE_A: (2, 0, 0x84004E62),
    Phase.BEFORE_TAIL_B: (2, 1, 0x84004E72),
}


def _plan(fixture, cut, linked_store_pc):
    if type(fixture) is not Fixture or type(cut) is not Cut:
        raise ValueError('validated Fixture and explicit Cut required')
    phase = cut.phase
    if linked_store_pc is not None:
        if (phase is not Phase.BEFORE_FILL_STORE or not _u32(linked_store_pc)
                or linked_store_pc % 2 or not ADAPTER_LO <= linked_store_pc < ADAPTER_HI):
            raise ValueError('linked store PC must designate a fill cut in the W26 window')
    if phase is Phase.BEFORE_TABLE_LOAD:
        return _Plan(False, 0, 0, 0, 0x84004E3C)
    if phase is Phase.BEFORE_FILL_STORE:
        return _Plan(True, cut.stores, 0, 0, linked_store_pc or 0x84004E42)
    if phase is Phase.CALLER:
        return _Plan(True, TABLE_COUNT, 2, 2, fixture.layout.caller_link, True)
    clears, releases, pc = _LATE_CUTS[phase]
    return _Plan(True, TABLE_COUNT, clears, releases, pc)


def _events(fixture, plan) -> Iterator[Event]:
    layout = fixture.layout
    yield ('call', ACQUIRE, A, 0x84004E2C)
    yield ('call', ACQUIRE, B, 0x84004E38)
    if plan.load:
        table = _I.unpack_from(fixture.before.gp_cells, 8)[0]
        yield ('r', layout.table_ptr, 4, table)
        for index in range(plan.stores):
            yield ('w', table + 2 * index, 2, index)
    if plan.clears >= 1:
        yield ('w', GLOBAL_CURSOR, 2, 0)
    if plan.clears == 2:
        yield ('w', layout.gp_cursor, 2, 0)
    if plan.releases >= 1:
        yield ('call', RELEASE, A, 0x84004E66)
    if plan.releases == 2:
        yield ('call', RELEASE, B, layout.caller_link)


def expected_events(fixture: Fixture, cut: Cut) -> Iterator[Event]:
    """Fresh lazy stream of predictions, not an execution trace."""
    return _events(fixture, _plan(fixture, cut, None))


def _after(before, plan):
    # Closed-form state, not a replay of either stream.
    table = before.table
    end = 2 * plan.stores
    if end:
        table = table[:GUARD] + _INDEX[:end] + table[GUARD + end:]
    g = b'\0\0' + before.global_cell[2:] if plan.clears >= 1 else before.global_cell
    gp = b'\0\0' + before.gp_cells[2:] if plan.clears == 2 else before.gp_cells
    return Image(table, before.regular, g, gp)


def predict(fixture: Fixture, cut: Cut, *, linked_store_pc: int | None = None) -> Prediction:
    """Predict state and metadata for a named prefix, independently of observations."""
    plan = _plan(fixture, cut, linked_store_pc)
    return Prediction(_after(fixture.before, plan), plan.event_count, plan.pc, plan.returned)


def _check_image(label, seen, want, layout):
    for field, base in (('table', layout.table - GUARD), ('regular', layout.regular - GUARD),
                        ('global_cell', GLOBAL_CURSOR), ('gp_cells', layout.gp_cursor)):
        actual, expected = getattr(seen, field), getattr(want, field)
        if actual != expected:
            for offset, (value, target) in enumerate(zip(actual, expected)):
                if value != target:
                    raise Mismatch(f'{label}.{field} at {base + offset:#x}: '
                                   f'observed {value:#04x}, expected {target:#04x}')


def verify(fixture: Fixture, cut: Cut, observation: Observation, *,
           linked_store_pc: int | None = None) -> int:
    """Check one independent capture; return the number of matched body events.

    Use the default native instruction PCs, or supply an independently known
    linked store PC for a fill cut in the W26 window. Other PCs do not move.
    Consumes at most the expected number of events plus one EOF/extra probe.
    """
    plan = _plan(fixture, cut, linked_store_pc)
    if type(observation) is not Observation:
        raise ValueError('supply an independent Observation, not a Prediction')
    if observation.halt_pc != plan.pc:
        raise Mismatch(f'halt PC: observed {observation.halt_pc:#x}, expected {plan.pc:#x}')
    if observation.returned is not plan.returned:
        raise Mismatch('caller-arrival flag does not match the checkpoint')
    _check_image('before', observation.before, fixture.before, fixture.layout)
    try:
        stream = iter(observation.events)
    except TypeError as exc:
        raise Mismatch('observed events are not iterable') from exc
    eos = object()
    for index, want in enumerate(_events(fixture, plan)):
        row = next(stream, eos)
        if row is eos:
            raise Mismatch(f'event {index}: ended early; expected {want!r}')
        if type(row) not in (tuple, list) or len(row) != 4:
            raise Mismatch(f'event {index}: expected a four-field record')
        kind, x, y, z = row
        if type(kind) is not str or kind not in ('r', 'w', 'call') or not all(map(_u32, (x, y, z))):
            raise Mismatch(f'event {index}: invalid kind or unsigned integer fields')
        if (kind, x, y, z) != want:
            raise Mismatch(f'event {index}: observed {(kind, x, y, z)!r}, expected {want!r}')
    if next(stream, eos) is not eos:
        raise Mismatch(f'event {plan.event_count}: extra event after specified prefix')
    _check_image('after', observation.after, _after(fixture.before, plan), fixture.layout)
    return plan.event_count
