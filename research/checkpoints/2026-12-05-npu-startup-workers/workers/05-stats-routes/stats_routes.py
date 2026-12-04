"""Read-only checker for one projected RV32 invocation of 0x8400a364.

Point is a register snapshot before the instruction at pc. Edge is one actual
instruction transition: src executed, after is the state at its immediate next
PC (including a link register update, if any). Store is an observed write.
See STATS_ROUTES.md for the capture contract and assumptions.
"""
from typing import Iterable, NamedTuple, Optional, Union

U32 = (1 << 32) - 1
U64 = (1 << 64) - 1
ENTRY, GETTER, RET = 0x8400a364, 0x84005200, 0x8400a392
START_CALL, START_LINK = 0x8400d294, 0x8400d298
MAX_RECORDS = 265  # longest path: mode 1, selected success, 250 clear stores


class TraceError(ValueError):
    """The observations are incomplete, inconsistent, or outside the contract."""


class Origin(NamedTuple):
    capture: str
    hart: int
    invocation: int


class Point(NamedTuple):
    pc: int
    sp: int
    ra: int
    a0: int
    a1: Optional[int] = None
    a5: Optional[int] = None


class Edge(NamedTuple):
    src: int
    after: Point


class Store(NamedTuple):
    pc: int
    address: int
    width: int  # bytes
    value: int


class Record(NamedTuple):
    origin: Origin
    seq: int
    event: Union[Point, Edge, Store]


class SelectedSymbols(NamedTuple):
    # Linked addresses from the capture's independently known image, not from events.
    stats0: int  # npu_emulation_rx_stats0
    stats2: int  # npu_emulation_rx_stats2
    valid: int   # npu_emulation_rx_stats_valid


class Result(NamedTuple):
    mode: int
    from_d1d4_call: bool
    getter_type: int
    getter_link: int
    binding: Optional[str]
    getter_a0: int
    slot_written: Optional[int]
    clear_words: int
    caller_resume: int
    return_a0: int


class _Route(NamedTuple):
    branch_target: int
    call_pc: int
    link: int
    displacement: int
    getter_type: int
    words: int
    redirect: Optional[str]

    @property
    def a5(self):
        # AUIPC's addition is modulo 2**32, including the signed U-immediate.
        return (self.link + (0xba8f8 << 12)) & U32

    @property
    def slot(self):
        return (self.a5 + self.displacement) & U32


_ZERO = _Route(0x8400a3a8, 0x8400a3aa, 0x8400a3ae, -0x4aa, 10, 250, 'stats0')
_ONE = _Route(0x8400a394, 0x8400a396, 0x8400a39a, -0x482, 9, 250, 'stats2')
_OTHER = _Route(0x8400a370, 0x8400a372, 0x8400a376, -0x46e, 11, 28, None)
_EOF = object()


def _need(ok, message):
    if not ok:
        raise TraceError(message)


def _uint(x, ceiling=U32):
    return type(x) is int and 0 <= x <= ceiling


def _origin(x):
    return (type(x) is Origin and type(x.capture) is str and 0 < len(x.capture) <= 128
            and _uint(x.hart) and _uint(x.invocation, U64))


def _at(event, pc, src=None, **expected):
    if src is not None:
        _need(type(event) is Edge and _uint(event.src) and event.src == src,
              f'expected edge from {src:#010x}')
        event = event.after
    _need(type(event) is Point, f'expected register point at {pc:#010x}')
    _need(all(_uint(v) for v in event[:4]) and
          all(v is None or _uint(v) for v in event[4:]), 'invalid RV32 register point')
    _need(event.pc == pc, f'wrong PC {event.pc:#010x}, expected {pc:#010x}')
    for name, value in expected.items():
        _need(getattr(event, name) == value, f'{name} mismatch at {pc:#010x}')
    return event


class _Reader:
    def __init__(self, records, origin):
        self.it = iter(records)
        self.origin = origin
        self.last = None
        self.consumed = 0

    def pop(self):
        _need(self.consumed < MAX_RECORDS, 'record budget exceeded')
        row = next(self.it, _EOF)
        _need(row is not _EOF, 'truncated trace')
        _need(type(row) is Record, 'expected Record')
        _need(_origin(row.origin) and row.origin == self.origin, 'mixed capture/hart/invocation')
        _need(_uint(row.seq, U64) and (self.last is None or row.seq == self.last + 1),
              'missing or out-of-order projected record')
        self.last = row.seq
        self.consumed += 1
        return row.event

    def edge(self, src, pc, **regs):
        return _at(self.pop(), pc, src, **regs)

    def point(self, pc, **regs):
        return _at(self.pop(), pc, **regs)

    def word_store(self, pc, address, value):
        row = self.pop()
        _need(type(row) is Store and all(_uint(x) for x in row) and
              row == Store(pc, address, 4, value),
              f'expected word store at {pc:#010x} to {address:#010x}, value {value:#010x}')

    def finish(self, result):
        _need(next(self.it, _EOF) is _EOF, 'trailing observation after caller return')
        return result


def _check_symbols(symbols):
    if symbols is None:
        return
    _need(type(symbols) is SelectedSymbols and
          all(_uint(pc) and pc != 0 and pc % 2 == 0 for pc in symbols),
          'expected three linked selected symbol PCs')
    lo, hi = sorted((symbols.stats0, symbols.stats2))
    _need(lo + 0x48 <= hi and hi + 0x47 <= U32 and
          not any(p <= symbols.valid < p + 0x48 for p in (lo, hi)),
          'selected wrapper and validator addresses overlap or wrap')


def check_trace(records: Iterable[Record], *, origin: Origin,
                selected: Optional[SelectedSymbols]) -> Result:
    """Validate exactly one frame, with explicit image choice (None for retail).

    At most MAX_RECORDS records plus one EOF/trailing-event probe are consumed.
    No observed addresses are dereferenced and no input objects are modified.
    """
    _need(_origin(origin), 'invalid expected origin')
    _check_symbols(selected)
    rd = _Reader(records, origin)
    first = rd.pop()
    startup = type(first) is Edge
    if startup:
        outer = _at(first, ENTRY, START_CALL, a0=2, ra=START_LINK)
    else:
        outer = _at(first, ENTRY)
        _need(outer.ra != START_LINK, 'missing d1d4 call edge')
    _need(outer.sp >= 16 and outer.sp % 16 == 0 and outer.ra % 2 == 0,
          'invalid outer stack or return PC')
    mode = outer.a0
    route = _ZERO if mode == 0 else _ONE if mode == 1 else _OTHER
    frame = outer.sp - 16
    rd.word_store(0x8400a366, frame + 12, outer.ra)
    branch_regs = dict(sp=frame, ra=outer.ra, a0=mode)
    rd.edge(0x8400a368, route.branch_target if mode == 0 else 0x8400a36a, **branch_regs)
    if mode != 0:
        rd.edge(0x8400a36c, route.branch_target, **branch_regs)
    rd.edge(route.call_pc, GETTER, sp=frame, ra=route.link, a0=route.getter_type)
    returned = rd.point(route.link, sp=frame)
    base = returned.a0
    saved = dict(sp=frame, ra=returned.ra, a0=base)
    slot_pc = route.link + 4

    binding = None
    if selected is not None and route.redirect is not None:
        shim = getattr(selected, route.redirect)
        binding = 'npu_emulation_rx_' + route.redirect
        _need(frame >= 16, 'selected stack would wrap')
        rd.edge(route.link, shim, **saved)
        inner = frame - 16
        rd.word_store(shim + 0x04, inner + 12, returned.ra)
        rd.word_store(shim + 0x08, inner + 8, base)
        # s5 .option norvc, s6 --no-relax: call is AUIPC + JALR.
        rd.edge(shim + 0x14, selected.valid, sp=inner, ra=shim + 0x18,
                a0=base, a1=route.getter_type)
        valid = rd.point(shim + 0x18, sp=inner).a0 != 0
        rd.edge(shim + 0x28, shim + (0x2c if valid else 0x38), **saved)
        if not valid:
            rd.edge(shim + 0x44, outer.ra, sp=outer.sp, ra=outer.ra, a0=0)
            return rd.finish(Result(mode, startup, route.getter_type, route.link,
                                    binding, base, None, 0, outer.ra, 0))
        rd.edge(shim + 0x34, slot_pc, a5=route.a5, **saved)
    else:
        # This edge executes the native AUIPC, not a selected jump.
        rd.edge(route.link, slot_pc, a5=route.a5, **saved)

    end = base + 4 * route.words
    _need(base != 0 and base % 4 == 0 and end <= U32,
          'clear requires a non-null aligned nonwrapping range')
    rd.word_store(slot_pc, route.slot, base)
    for address in range(base, end, 4):
        rd.word_store(0x8400a384, address, 0)
    rd.edge(RET, outer.ra, sp=outer.sp, ra=outer.ra, a0=end)
    return rd.finish(Result(mode, startup, route.getter_type, route.link, binding,
                            base, route.slot, route.words, outer.ra, end))
