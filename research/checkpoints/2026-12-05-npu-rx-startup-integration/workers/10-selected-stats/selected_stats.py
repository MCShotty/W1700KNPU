"""Read-only validator for the selected s5/s6 detours at the s3/s4 sites.

Input is a complete ordered projection, not a list of hits or a BOOT receipt.
The caller supplies the independently reviewed Plan; see SELECTED_STATS.md.
"""
from dataclasses import dataclass
from typing import Iterable, NamedTuple, Optional, Tuple, Union
import re

U32 = 0xffffffff
MAX_RECORDS, MAX_STEP = 288, (1 << 26) - 1
W18_CODE = '27be42175bf845f0580f2897176a6b0712eed65ff91200ee1f42e5ec44ee701c'
RAW_DATA = '3ce199e557fa135875b30ac5b0ad180ca5313b06dfbb0b09d3aa6f02e66cc6f2'
GET, STATS, WRAPPER = 0x84005200, 0x8400a364, 0x8400d1d4
RESET, GATE_CALL, GATE = 0x8400420a, 0x8400e37a, 0x84047000
STARTUP = 'npu_emulation_startup_allocate'
CALLBACK = 'npu_emulation_callback_allocate'
NATIVE = 'native-fallback'
_CB_LINKS = (0x8400a3ae, 0x8400a39a)
_START_LINKS = (0x84005a34, 0x84004eca, 0x84004eee, 0x84004f2c,
                0x8400b932, 0x8400a376, 0x8400bab8, 0x8400148a)
_EOF = object()


class EvidenceError(ValueError):
    pass


@dataclass(frozen=True)
class Origin:
    machine: str
    run: str
    hart: int
    code: str          # whole-file SHA-256, independently bound by the recorder
    raw_data: str      # not the post-loader runtime data hash
    setup: str         # same reviewed input/model/replay identity for a pair
    fixture: bool = False


@dataclass(frozen=True)
class Regs:
    pc: int
    sp: int
    ra: int
    a0: int
    a1: Optional[int] = None
    a4: Optional[int] = None
    a5: Optional[int] = None


@dataclass(frozen=True)
class Edge:
    src: int           # executed instruction; after is the immediate successor
    after: Regs


@dataclass(frozen=True)
class Store:
    pc: int
    address: int
    width: int        # bytes
    value: int


@dataclass(frozen=True)
class Stop:
    pc: int           # pre-instruction observer stop, not guest code execution
    reason: str       # 'gate-entry' or 'caller-resume', only on complete capture


@dataclass(frozen=True)
class Record:
    origin: Origin
    seq: int          # zero-based projection ordinal assigned by the recorder
    step: int         # same-hart instruction ordinal at src/pc, not a timestamp
    event: Union[Regs, Edge, Store, Stop]


@dataclass(frozen=True)
class Call:
    pc: int
    link: int


@dataclass(frozen=True)
class Links:
    # Exact linked PCs, supplied separately from the trace. No default VMAs.
    dispatch: int     # npu_emulation_allocator_startup_dispatch
    startup: int      # npu_emulation_startup_allocate
    callback: int     # npu_emulation_callback_allocate
    stats0: int       # npu_emulation_rx_stats0
    stats2: int       # npu_emulation_rx_stats2
    valid: int        # npu_emulation_rx_stats_valid
    startup_exits: Tuple[int, ...]
    callback_exits: Tuple[int, ...]
    valid_exits: Tuple[int, ...]


@dataclass(frozen=True)
class Leaf:
    exits: Tuple[int, ...]
    getter: Optional[Call]  # None is a reviewed no-getter route, not missing data


@dataclass(frozen=True)
class Plan:
    origin: Origin
    links: Links
    mode: int         # 2 = native cold d1d4 window; 0/1 = separate stats controls
    caller: Call      # reviewed incoming call to d1d4 (cold) or a364 (control)
    base: Optional[Leaf] = None      # b928
    stride: Optional[Leaf] = None    # baae


class Getter(NamedTuple):
    call: Call
    tag: int
    binding: str
    exit_pc: int
    a0: int           # from observed return, not an allocation prediction


class Statistics(NamedTuple):
    mode: int
    hook: Optional[str]
    valid_a0: Optional[int]
    slot: Optional[int]
    words: int
    a0: int           # observed native resume a0; not a success flag


@dataclass(frozen=True)
class Report:
    origin: Origin
    statistics: Statistics
    getters: Tuple[Getter, ...]
    leaf_a0: Tuple[int, ...]
    wrapper_a0: Optional[int]
    stores: Tuple[Store, ...]       # checked effects; excludes stack saves


class _Lane(NamedTuple):
    load: int
    call: Call
    tag: int
    slot: int
    words: int
    hook: Optional[str]


_LANES = (
    _Lane(0x8400a3a8, Call(0x8400a3aa, 0x8400a3ae), 10, 0x3e901f04, 250, 'stats0'),
    _Lane(0x8400a394, Call(0x8400a396, 0x8400a39a), 9, 0x3e901f18, 250, 'stats2'),
    _Lane(0x8400a370, Call(0x8400a372, 0x8400a376), 11, 0x3e901f08, 28, None),
)


def _need(ok, why):
    if not ok:
        raise EvidenceError(why)


def _u(x, top=U32):
    return type(x) is int and 0 <= x <= top


def _pc(x):
    return _u(x) and x != 0 and x % 2 == 0


def _origin(o):
    return (type(o) is Origin and _u(o.hart) and type(o.fixture) is bool
            and all(type(s) is str and 0 < len(s) <= 128 for s in (o.machine, o.run))
            and all(type(s) is str and len(s) == 64 and re.fullmatch('[0-9a-f]{64}', s)
                    for s in (o.code, o.raw_data, o.setup)))


def binding_for_link(link):
    """Classify the s5 selector, conditional on actually executing it."""
    _need(_u(link), 'invalid link register')
    if link in _CB_LINKS:
        return CALLBACK
    return STARTUP if link in _START_LINKS else NATIVE


def _exit_spec(pcs):
    _need(type(pcs) is tuple and 1 <= len(pcs) <= 16 and all(map(_pc, pcs)),
          'expected reviewed exit PCs')


def _call_spec(site):
    _need(type(site) is Call and _pc(site.pc) and _pc(site.link)
          and site.link - site.pc in (2, 4), 'invalid reviewed call site/link')


def _plan(plan):
    _need(type(plan) is Plan and _origin(plan.origin) and _u(plan.mode, 2),
          'expected an independently bound trace plan')
    _call_spec(plan.caller)
    l = plan.links
    _need(type(l) is Links, 'missing linked detour PCs')
    entries = (l.dispatch, l.stats0, l.stats2, l.startup, l.callback, l.valid)
    for pc in entries:
        _need(_pc(pc), 'invalid linked detour PC')
    spans = sorted((pc, pc + size) for pc, size in zip(entries, (0x90, 0x48, 0x48, 2, 2, 2)))
    fixed = ((GET, GET + 0x84), (STATS, 0x8400a3bc), (WRAPPER, 0x8400d2d4),
             (RESET, RESET + 2), (GATE_CALL, GATE_CALL + 4), (GATE, GATE + 2))
    _need(spans[-1][1] <= U32 + 1 and all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
          and not any(a < d and c < b for a, b in spans for c, d in fixed),
          'aliased, wrapping or native-overlapping detour PCs')
    for pcs in (l.startup_exits, l.callback_exits, l.valid_exits):
        _exit_spec(pcs)
    if plan.mode == 2:
        _need(plan.origin.hart == 0, 'cold coordinator must be hart 0')
        for leaf, link in ((plan.base, 0x8400b932), (plan.stride, 0x8400bab8)):
            _need(type(leaf) is Leaf, 'missing reviewed cold leaf route')
            _exit_spec(leaf.exits)
            if leaf.getter is not None:
                _call_spec(leaf.getter)
                _need(leaf.getter.link == link, 'leaf getter link is not the selected native link')
    else:
        _need(plan.base is None and plan.stride is None, 'stats-only control has cold leaves')


def _regs(r, pc, wanted):
    _need(type(r) is Regs and _pc(r.pc) and all(_u(x) for x in (r.sp, r.ra, r.a0))
          and all(x is None or _u(x) for x in (r.a1, r.a4, r.a5)), 'invalid RV32 snapshot')
    _need(r.pc == pc, f'destination PC {r.pc:#010x}, expected {pc:#010x}')
    for name, x in wanted.items():
        _need(getattr(r, name) == x, f'{name} mismatch at {pc:#010x}')


class _Reader:
    def __init__(self, records, origin):
        self.it, self.origin = iter(records), origin
        self.n, self.step = 0, None
        self.getters, self.stores = [], []

    def pop(self, gap=None):
        _need(self.n < MAX_RECORDS, 'projection budget exceeded')
        row = next(self.it, _EOF)
        _need(row is not _EOF, 'incomplete projection')
        _need(type(row) is Record and _origin(row.origin) and row.origin == self.origin,
              'foreign machine/run/hart/image/setup record')
        _need(_u(row.seq, MAX_RECORDS - 1) and row.seq == self.n, 'projection ordinal gap or reorder')
        _need(_u(row.step, MAX_STEP) and (self.step is None or row.step > self.step),
              'invalid instruction ordinal or order')
        if gap is not None:
            _need(self.step is not None and row.step - self.step == gap, 'instruction gap mismatch')
        self.step = row.step
        self.n += 1
        return row.event

    def edge(self, src, pc, *, gap=None, **wanted):
        e = self.pop(gap)
        _need(type(e) is Edge and _pc(e.src)
              and (e.src in src if type(src) is tuple else e.src == src),
              f'expected executed edge from {src!r}')
        _regs(e.after, pc, wanted)
        return e

    def write(self, pc, address, value, *, gap=None, effect=True):
        e = self.pop(gap)
        expected = Store(pc, address, 4, value)
        _need(type(e) is Store and all(_u(x) for x in (e.pc, e.address, e.width, e.value))
              and e == expected, f'expected word store at {pc:#010x} to {address:#010x}')
        if effect:
            self.stores.append(e)

    def finish(self, pc, reason):
        e = self.pop(1)
        _need(type(e) is Stop and _pc(e.pc) and e == Stop(pc, reason), 'wrong capture termination')
        _need(next(self.it, _EOF) is _EOF, 'trailing projection record')


def _stack(sp, need=16):
    _need(sp >= need and sp % 16 == 0, 'invalid or wrapping RV32 call frame')


def _getter(rd, l, site, *, gap=None, tag=None, sp=None, max_sp=None):
    args = {'ra': site.link}
    if tag is not None:
        args['a0'] = tag
    if sp is not None:
        args['sp'] = sp
    called = rd.edge(site.pc, GET, gap=gap, **args).after
    _stack(called.sp)
    _need(max_sp is None or called.sp <= max_sp, 'getter escaped cold leaf frame')
    regs = dict(sp=called.sp, ra=site.link, a0=called.a0)
    # A direct call to the helper or a jump past 5200 does not satisfy this pair.
    rd.edge(GET, l.dispatch, gap=1, **regs)
    binding = binding_for_link(site.link)
    if binding == STARTUP:
        rd.edge(l.dispatch + 0x84, l.startup, a1=site.link, **regs)
        exits = l.startup_exits
    elif binding == CALLBACK:
        rd.edge(l.dispatch + 0x8c, l.callback, a1=site.link, **regs)
        exits = l.callback_exits
    else:
        # The only native fallback accepted in this projection is s4's lookup.
        _need(site == Call(0x8400d2c2, 0x8400d2c6) and called.a0 == 0x109,
              'unsupported native fallback invocation')
        rd.edge(l.dispatch + 0x7c, 0x84005204, a4=0x80, **regs)
        rd.edge(0x84005204, 0x84005208, gap=1, **regs)
        rd.edge(0x84005210, 0x8400522c, gap=3, **regs)
        rd.edge(0x84005230, 0x84005234, gap=2, **regs)
        exits = (0x8400526c, 0x84005282)
    ret = rd.edge(exits, site.link, sp=called.sp)
    if ret.src == 0x8400526c and binding == NATIVE:
        _need(ret.after.a0 == 0, 'native table miss did not return zero')
    rd.getters.append(Getter(site, called.a0, binding, ret.src, ret.after.a0))
    return ret.after


def _stats(rd, plan, caller, *, sp=None, gap=None):
    mode, l = plan.mode, plan.links
    lane = _LANES[mode]
    want = {} if sp is None else {'sp': sp}
    outer = rd.edge(caller.pc, STATS, gap=gap, a0=mode, ra=caller.link, **want).after
    _stack(outer.sp, 32 if lane.hook else 16)
    frame = outer.sp - 16
    rd.write(0x8400a366, frame + 12, outer.ra, gap=2, effect=False)
    regs = dict(a0=mode, sp=frame, ra=outer.ra)
    rd.edge(0x8400a368, lane.load if mode == 0 else 0x8400a36a, gap=1, **regs)
    if mode != 0:
        rd.edge(0x8400a36c, lane.load, gap=2, a5=1, **regs)
    ret = _getter(rd, l, lane.call, gap=2, tag=lane.tag, sp=frame)
    base = ret.a0
    saved = dict(a0=base, sp=frame, ra=ret.ra)
    slot_pc = lane.call.link + 4
    a5 = (lane.call.link + 0xba8f8000) & U32
    hook, valid = None, None
    if lane.hook is None:
        rd.edge(lane.call.link, slot_pc, gap=1, a5=a5, **saved)
    else:
        shim = getattr(l, lane.hook)
        hook = 'npu_emulation_rx_' + lane.hook
        rd.edge(lane.call.link, shim, gap=1, **saved)
        inner = frame - 16
        rd.write(shim + 4, inner + 12, ret.ra, gap=2, effect=False)
        rd.write(shim + 8, inner + 8, base, gap=1, effect=False)
        rd.edge(shim + 0x14, l.valid, gap=3, a0=base, a1=lane.tag, sp=inner, ra=shim + 0x18)
        valid = rd.edge(l.valid_exits, shim + 0x18, sp=inner).after.a0
        rd.edge(shim + 0x28, shim + (0x2c if valid else 0x38), gap=5, **saved)
        if not valid:
            ex = rd.edge(shim + 0x44, outer.ra, gap=4, a0=0, sp=outer.sp, ra=outer.ra)
            return Statistics(mode, hook, valid, None, 0, ex.after.a0)
        rd.edge(shim + 0x34, slot_pc, gap=3, a5=a5, **saved)
    end = base + lane.words * 4
    _need(base != 0 and base % 4 == 0 and end <= U32, 'unsupported native clear range')
    rd.write(slot_pc, lane.slot, base, gap=1)
    for i in range(lane.words):
        rd.write(0x8400a384, base + i * 4, 0, gap=3 if i else (4 if mode == 2 else 5))
    ex = rd.edge(0x8400a392, outer.ra, gap=5, a0=end, sp=outer.sp, ra=outer.ra)
    return Statistics(mode, hook, valid, lane.slot, lane.words, ex.after.a0)


def _leaf(rd, l, spec, site, entry, sp, *, gap=None):
    rd.edge(site.pc, entry, gap=gap, sp=sp, ra=site.link)
    if spec.getter is not None:
        # The native leaf's tag is observed and compared, not guessed from s5.
        _getter(rd, l, spec.getter, max_sp=sp)
    return rd.edge(spec.exits, site.link, sp=sp).after.a0


def validate(records: Iterable[Record], *, plan: Plan) -> Report:
    """Validate one complete capture. Consumes at most MAX_RECORDS + one probe."""
    _plan(plan)
    rd = _Reader(records, plan.origin)
    if plan.mode != 2:
        stats = _stats(rd, plan, plan.caller)
        rd.finish(plan.caller.link, 'caller-resume')
        return Report(plan.origin, stats, tuple(rd.getters), (), None, tuple(rd.stores))

    _regs(rd.pop(), RESET, {})
    _need(rd.step == 0, 'missing instruction-zero reset anchor')
    outer = rd.edge(plan.caller.pc, WRAPPER, ra=plan.caller.link).after
    _stack(outer.sp, 32)
    frame = outer.sp - 16
    rd.write(0x8400d202, frame + 12, outer.ra, effect=False)
    a0b = _leaf(rd, plan.links, plan.base, Call(0x8400d28e, 0x8400d292), 0x8400b928, frame)
    stats = _stats(rd, plan, Call(0x8400d294, 0x8400d298), sp=frame, gap=2)
    rd.write(0x8400d29c, 0x3e904588, 0, gap=2)
    rd.write(0x8400d2a6, 0x3e9021e0, 0x1a, gap=3)
    rd.write(0x8400d2ae, 0x3e9021e4, 0, gap=2)
    rd.write(0x8400d2b6, 0x3e902a84, 0, gap=2)
    a0s = _leaf(rd, plan.links, plan.stride, Call(0x8400d2ba, 0x8400d2be), 0x8400baae, frame, gap=1)
    lookup = _getter(rd, plan.links, Call(0x8400d2c2, 0x8400d2c6), tag=0x109, sp=frame, gap=2)
    rd.write(0x8400d2cc, 0x3e902ac0, lookup.a0, gap=3)
    ret = rd.edge(0x8400d2d2, outer.ra, gap=2, a0=lookup.a0, sp=outer.sp, ra=outer.ra)
    rd.edge(GATE_CALL, GATE, ra=GATE_CALL + 4)
    rd.finish(GATE, 'gate-entry')
    return Report(plan.origin, stats, tuple(rd.getters), (a0b, a0s), ret.after.a0, tuple(rd.stores))


def compare_reset(parent: Iterable[Record], child: Iterable[Record], *,
                  parent_plan: Plan, child_plan: Plan) -> Tuple[Report, Report]:
    """Strict comparison of two specific independently approved same-machine runs."""
    _plan(parent_plan)
    _plan(child_plan)
    p, c = parent_plan.origin, child_plan.origin
    _need(parent_plan.mode == child_plan.mode == 2, 'pair requires two cold reset traces')
    _need(p.machine == c.machine and p.hart == c.hart and p.setup == c.setup
          and p.raw_data == c.raw_data and p.fixture == c.fixture, 'unmatched replay/machine context')
    _need(p.run != c.run and p.code != c.code, 'need distinct parent/child runs and images')
    _need(p.fixture or (p.code == W18_CODE and p.raw_data == RAW_DATA), 'not the reviewed W18 parent/raw data')
    _need(parent_plan.links == child_plan.links, 'selected linkage changed')
    a, b = validate(parent, plan=parent_plan), validate(child, plan=child_plan)
    _need(a.getters == b.getters, 'observed getter path/arguments/returns differ')
    _need(a.statistics == b.statistics, 'statistics path/return differs')
    _need(a.stores == b.stores, 'ordered statistics/wrapper effects differ')
    _need((a.leaf_a0, a.wrapper_a0) == (b.leaf_a0, b.wrapper_a0), 'native a0 differs')
    return a, b
