"""Independent checker for a lossless *projection* of the ordinary 9da4 path."""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from typing import Literal, TypeAlias, TypeVar, cast


class InvalidTrace(ValueError):
    """Schema, observation, or chronology mismatch (not a valid stop)."""


@dataclass(frozen=True)
class Context:
    cpu: int
    gp: int
    sp: int
    link: int


@dataclass(frozen=True)
class Observation:
    seq: int
    cpu: int


@dataclass(frozen=True)
class AtPC(Observation):
    pc: int


@dataclass(frozen=True)
class Access(AtPC):
    address: int
    width: int
    value: int


@dataclass(frozen=True)
class Load(Access):
    pass


@dataclass(frozen=True)
class Store(Access):
    pass


@dataclass(frozen=True)
class Entry(AtPC):
    args: tuple[int, ...]


@dataclass(frozen=True)
class Call(AtPC):
    target: int
    args: tuple[int, ...]


@dataclass(frozen=True)
class Return(AtPC):
    target: int
    a0: int | None


@dataclass(frozen=True)
class MessageIRQAck(Observation):
    irq: int


CPUEvent: TypeAlias = Load | Store | Entry | Call | Return
Event: TypeAlias = CPUEvent | MessageIRQAck
Outcome: TypeAlias = Literal['returned', 'prefix', 'blocked']


@dataclass(frozen=True)
class End:
    kind: Outcome
    reason: str | None = None


@dataclass(frozen=True)
class Trace:
    context: Context
    events: tuple[Event, ...]
    end: End


@dataclass(frozen=True)
class BandIndex:
    seq: int
    band: int
    index: int


@dataclass(frozen=True)
class RingIndex:
    seq: int
    ring: int
    index: int


@dataclass(frozen=True)
class Report:
    outcome: Outcome
    frontier: str | None
    cpu: int
    served_ring: int | None
    pop_cursor_stores: int
    pop_refusals_rearmed: int
    rx_rearm_stores: int
    outgoing_ownership_stores: int
    matching_owner_readbacks: int
    handoff_returns: int
    outgoing_progress: tuple[BandIndex, ...]
    rx_publications: tuple[RingIndex, ...]
    band_publications: tuple[BandIndex, ...]
    rx_software_cursor: int | None
    cpu_return: int | None
    message_irq_acks: int
    peer_completion: Literal['not-assessed'] = 'not-assessed'


BASE = 0x84000000
MASK32 = 0xffffffff
OWNER_WORD = 0x40800000
BLOCKERS = ('tx-current', 'tx-next', 'tx-readback', 'rx-diagnostic')


def _object(value: object, where: str) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(k, str) for k in value):
        raise InvalidTrace(f'{where}: expected an object with string keys')
    return cast(dict[str, object], value)


def _keys(obj: dict[str, object], where: str, *keys: str) -> None:
    if obj.keys() != set(keys):
        raise InvalidTrace(f'{where}: expected keys {sorted(keys)}, got {sorted(obj)}')


def _uint(raw: object, where: str, bits: int = 32) -> int:
    if isinstance(raw, str) and re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', raw):
        value = int(raw, 16)
    elif type(raw) is int:  # In particular, bool is not a number in this schema.
        value = raw
    else:
        raise InvalidTrace(f'{where}: expected an unsigned integer or hex string')
    if not 0 <= value < (1 << bits):
        raise InvalidTrace(f'{where}: not an unsigned {bits}-bit value')
    return value


def _aligned(raw: object, where: str, align: int) -> int:
    value = _uint(raw, where)
    if value % align:
        raise InvalidTrace(f'{where}: {value:#x} is not {align}-byte aligned')
    return value


def _args(raw: object, where: str) -> tuple[int, ...]:
    if not isinstance(raw, list) or len(raw) > 5:
        raise InvalidTrace(f'{where}: expected an array of at most five words')
    return tuple(_uint(word, f'{where}[{i}]') for i, word in enumerate(raw))


def _event(raw: object, where: str) -> Event:
    e = _object(raw, where)
    kind = e.get('kind')
    if kind == 'peer_completion':
        raise InvalidTrace(f'{where}: peer completion is outside this CPU-only schema')
    basic = ('kind', 'seq', 'cpu')
    seq = _uint(e.get('seq'), where + '.seq', 64)
    cpu = _uint(e.get('cpu'), where + '.cpu')
    if kind == 'message_irq_ack':
        _keys(e, where, *basic, 'irq')
        return MessageIRQAck(seq, cpu, _uint(e['irq'], where + '.irq'))
    pc = _aligned(e.get('pc'), where + '.pc', 2)
    if kind in ('load', 'store'):
        _keys(e, where, *basic, 'pc', 'address', 'width', 'value')
        width = _uint(e['width'], where + '.width')
        if width not in (1, 2, 4):
            raise InvalidTrace(f'{where}: invalid access width')
        address = _aligned(e['address'], where + '.address', width)
        value = _uint(e['value'], where + '.value', width * 8)
        return (Load if kind == 'load' else Store)(seq, cpu, pc, address, width, value)
    if kind == 'entry':
        _keys(e, where, *basic, 'pc', 'args')
        return Entry(seq, cpu, pc, _args(e['args'], where + '.args'))
    if kind == 'call':
        _keys(e, where, *basic, 'pc', 'target', 'args')
        return Call(seq, cpu, pc, _aligned(e['target'], where + '.target', 2),
                    _args(e['args'], where + '.args'))
    if kind == 'return':
        _keys(e, where, *basic, 'pc', 'target', 'a0')
        a0 = None if e['a0'] is None else _uint(e['a0'], where + '.a0')
        return Return(seq, cpu, pc, _aligned(e['target'], where + '.target', 2), a0)
    raise InvalidTrace(f'{where}: unknown event kind {kind!r}')


def parse_trace(raw: object) -> Trace:
    """Decode untrusted normalized JSON (no implicit masking or coercion)."""
    obj = _object(raw, 'trace')
    _keys(obj, 'trace', 'format', 'context', 'events', 'end')
    if obj['format'] != 'band-chronology/1':
        raise InvalidTrace('trace.format: expected band-chronology/1')
    c = _object(obj['context'], 'context')
    _keys(c, 'context', 'cpu', 'gp', 'sp', 'link')
    context = Context(_uint(c['cpu'], 'context.cpu'), _aligned(c['gp'], 'context.gp', 4),
                      _aligned(c['sp'], 'context.sp', 16), _aligned(c['link'], 'context.link', 2))
    if not isinstance(obj['events'], list):
        raise InvalidTrace('trace.events: expected an array')
    events: list[Event] = []
    for i, raw_event in enumerate(obj['events']):
        e = _event(raw_event, f'events[{i}]')
        if events and e.seq <= events[-1].seq:
            raise InvalidTrace(f'events[{i}]: seq must strictly increase in capture order')
        events.append(e)
    end = _object(obj['end'], 'end')
    kind = end.get('kind')
    if kind == 'blocked':
        _keys(end, 'end', 'kind', 'reason')
        reason = end['reason']
        if not isinstance(reason, str) or reason not in BLOCKERS:
            raise InvalidTrace('end.reason: unknown blocking witness')
        ending = End('blocked', reason)
    elif kind == 'returned' or kind == 'prefix':
        _keys(end, 'end', 'kind')
        ending = End(kind)
    else:
        raise InvalidTrace('end.kind: expected returned, prefix or blocked')
    return Trace(context, tuple(events), ending)


@dataclass(frozen=True)
class Band:
    slots: int
    desc_global: int
    header_global: int
    cursor: int
    regs_global: int
    load_desc: int
    load_header: int
    load_cursor: int
    save_band: int
    current_word: int
    reload_desc: int
    next_word: int
    reload_cursor: int
    advance: int
    wrap: int
    pub_regs: int
    pub_load: int
    pub_store: int
    pub_ret: int


# s4: selection/probes, advance and wrap; s5: the later publisher.
BANDS = (
    Band(512, 0x3e9021ec, 0x3e901f38, 0x3e903978, 0x3e904700,
         0xf26c, 0xf270, 0xf278, 0xf286, 0xf28c, 0xf348, 0xf34e,
         0xf4c8, 0xf4de, 0xf520, 0xf1be, 0xf1c4, 0xf1c8, 0xf1ca),
    Band(1024, 0x3e90459c, 0x3e902abc, 0x3e9021f4, 0x3e9046fc,
         0xf2e6, 0xf2e8, 0xf2f0, 0xf2fe, 0xf304, 0xf37c, 0xf380,
         0xf4ea, 0xf500, 0xf514, 0xf1dc, 0xf1e2, 0xf1e6, 0xf1e8),
)


def _sx16(value: int) -> int:
    low = value & 0xffff
    return low | 0xffff0000 if low & 0x8000 else low


def _negative(word: int) -> bool:
    return bool(word & 0x80000000)


class _Await(Exception):
    pass


class _Blocked(Exception):
    pass


E = TypeVar('E', bound=CPUEvent)


class _Proof:
    def __init__(self, trace: Trace) -> None:
        self.c = trace.context
        self.events: tuple[CPUEvent, ...] = tuple(
            e for e in trace.events if not isinstance(e, MessageIRQAck))
        self.acks = len(trace.events) - len(self.events)
        self.pos = 0
        self.last: CPUEvent | None = None
        # Consistency of repeated observations in the stable, single-invocation RAM
        # profile. Never used to supply a missing read. Not used for MMIO.
        self.ram: dict[tuple[int, int], int] = {}
        self.band_byte = (self.c.sp - 0x45) & MASK32
        self.ring: int | None = None
        self.popped = self.refusals = self.rearmed = 0
        self.owners = self.readbacks = self.handoff_returns = 0
        self.progress: list[BandIndex] = []
        self.rx_pub: list[RingIndex] = []
        self.tx_pub: list[BandIndex] = []
        self.rx_cursor: int | None = None
        self.cpu_return: int | None = None

    def bad(self, message: str) -> InvalidTrace:
        loc = f'seq {self.last.seq}' if self.last is not None else 'entry'
        return InvalidTrace(f'{loc}: {message}')

    def take(self, typ: type[E], pc: int, role: str) -> E:
        pc += BASE
        if self.pos == len(self.events):
            raise _Await(f'{role}: {typ.__name__} at {pc:#010x}')
        ev = self.events[self.pos]
        self.pos += 1
        self.last = ev
        if ev.cpu != self.c.cpu:
            raise self.bad(f'{role}: CPU {ev.cpu} is not invocation CPU {self.c.cpu}')
        if not isinstance(ev, typ) or ev.pc != pc:
            raise self.bad(f'{role}: expected {typ.__name__} at {pc:#010x}, got '
                           f'{type(ev).__name__} at {ev.pc:#010x}')
        return cast(E, ev)

    def load(self, pc: int, address: int, role: str, width: int = 4, *, ram: bool = True) -> int:
        address &= MASK32
        ev = self.take(Load, pc, role)
        if (ev.address, ev.width) != (address, width):
            raise self.bad(f'{role}: expected load {width} bytes at {address:#010x}, got '
                           f'{ev.width} at {ev.address:#010x}')
        if ram:
            key = (address, width)
            if key in self.ram and self.ram[key] != ev.value:
                raise self.bad(f'{role}: load {ev.value:#x} disagrees with earlier RAM '
                               f'observation {self.ram[key]:#x}')
            self.ram[key] = ev.value
        return ev.value

    def store(self, pc: int, address: int, value: int, role: str, width: int = 4,
              *, ram: bool = True) -> Store:
        address &= MASK32
        ev = self.take(Store, pc, role)
        if (ev.address, ev.width, ev.value) != (address, width, value):
            raise self.bad(f'{role}: expected {width}-byte store {value:#x} to {address:#010x}, '
                           f'got {ev.width}-byte store {ev.value:#x} to {ev.address:#010x}')
        if ram:
            self.ram[address, width] = value
        return ev

    def call(self, pc: int, target: int, args: tuple[int, ...], role: str) -> None:
        ev = self.take(Call, pc, role)
        if (ev.target, ev.args) != (BASE + target, args):
            raise self.bad(f'{role}: expected target {BASE + target:#x}, args {args!r}; '
                           f'got {ev.target:#x}, {ev.args!r}')

    def ret(self, pc: int, target: int, a0: int | None, role: str) -> None:
        ev = self.take(Return, pc, role)
        if (ev.target, ev.a0) != (target, a0):
            raise self.bad(f'{role}: expected link {target:#x}, a0 {a0!r}; '
                           f'got {ev.target:#x}, {ev.a0!r}')

    def pop_id(self) -> int:
        # s3: the comparison decides consumption, not the returned sentinel.
        self.call(0x9e74, 0x4c16, (), 'ID pop call')
        selector = self.load(0x4c22, 0x3e901bb8, 'pop lock selector')
        lane = (selector & 31) * 4
        token = (self.c.cpu & 0xff) << 8
        self.store(0x4c40, 0x1ec03180 | lane, token | 0x40, 'pop lock request', ram=False)
        self.load(0x4c44, 0x1ec03000 | lane, 'pop lock read', ram=False)
        head = self.load(0x4c4a, 0x3e901bb4, 'pop head', 2)
        limit = self.load(0x4c52, self.c.gp - 0x7e8, 'pop wrap sentinel')
        candidate = (head + 1) & 0xffff
        next_head = 0 if candidate == limit else candidate
        comparison = self.load(0x4c72, self.c.gp + 0x7ec, 'pop comparison cursor', 2)
        if next_head == comparison:
            self.store(0x4cc6, 0x1ec03200 | lane, token, 'empty pop unlock', ram=False)
            self.ret(0x4cca, BASE + 0x9e78, MASK32, 'empty pop return')
            return MASK32
        table = self.load(0x4c94, self.c.gp + 0x7dc, 'pop ID table')
        raw_id = self.load(0x4c9a, table + 2 * head, 'pop ID halfword', 2)
        self.store(0x4ca2, 0x3e901bb4, next_head, 'pop head advance', 2)
        self.popped += 1
        self.store(0x4cb0, 0x1ec03200 | lane, token, 'occupied pop unlock', ram=False)
        result = _sx16(raw_id)
        self.ret(0x4cb2, BASE + 0x9e78, result, 'occupied pop return')
        return result

    def handoff(self, rx: int, old: int, length: int, old_id: int) -> int:
        # s2 call binds the old pointer/ID. s4 chooses band from descriptor bits.
        self.call(0x9eb6, 0xf1ea, (old, length, _sx16(old_id), rx + 0x10 & MASK32,
                                    self.band_byte), 'ordinary handoff call')
        tag0 = self.load(0xf1f0, rx + 0x10, 'RX metadata word 0')
        tag2 = self.load(0xf266, rx + 0x18, 'RX metadata word 2')
        band = (tag0 >> 25) & 1
        b = BANDS[band]
        desc_base = self.load(b.load_desc, b.desc_global, 'outgoing descriptor base')
        header_base = self.load(b.load_header, b.header_global, 'outgoing header base')
        cursor = self.load(b.load_cursor, b.cursor, 'outgoing starting cursor', 2)
        if cursor >= b.slots:
            raise self.bad(f'band {band} cursor {cursor} outside {b.slots} slots')
        desc = (desc_base + 0x10 * cursor) & MASK32
        header = (header_base + 0x80 * cursor) & MASK32
        self.store(b.save_band, self.band_byte, band, 'handoff result band byte', 1)
        current = self.load(b.current_word, desc + 4, 'outgoing current owner')
        if not _negative(current):
            raise _Blocked('tx-current')
        nxt = (cursor + 1) % b.slots
        self.load(b.reload_desc, b.desc_global, 'outgoing look-ahead base')
        ahead = self.load(b.next_word, desc_base + 0x10 * nxt + 4, 'outgoing next owner')
        if not _negative(ahead):
            raise _Blocked('tx-next')

        route = (tag0 >> 26) & 0xf
        code = (tag0 >> 14) & 0x7ff
        self.store(0xf3ae, header + 0x24, 0x210000 | route << 8 | (tag2 >> 24 & 0x7f),
                   'outgoing header +24')
        self.store(0xf3b6, header + 0x20, (old_id & 0xffff) << 16 | (tag2 >> 31) << 2 | 0x180,
                   'outgoing header +20 (old ID)')
        self.store(0xf3ca, header + 0x28, 0x0fff0008 if code == 0x7ff else code << 16 | 8,
                   'outgoing header +28')
        self.store(0xf3da, header + 0x30, old, 'outgoing header +30 (old pointer)')
        self.store(0xf3de, header + 0x34, length & 0xfff, 'outgoing header +34 (length)')
        self.store(0xf3e8, desc, header & 0x1fffffff, 'outgoing descriptor header pointer')
        self.store(0xf3ea, desc + 8, 0, 'outgoing descriptor word 2')
        self.store(0xf3ee, desc + 4, OWNER_WORD, 'outgoing ownership store', ram=False)
        self.owners += 1
        # Require the actual read. Do not forward the observed store as a readback.
        readback = self.load(0xf3f0, desc + 4, 'outgoing ownership readback', ram=False)
        if _negative(readback):
            raise _Blocked('tx-readback')
        if readback != OWNER_WORD:
            raise self.bad('ownership readback is not the stored word in the ordinary stable profile')
        self.ram[(desc + 4) & MASK32, 4] = readback
        self.readbacks += 1
        self.load(b.reload_cursor, b.cursor, 'outgoing cursor before advance', 2)
        ev = self.store(b.wrap if nxt == 0 else b.advance, b.cursor, nxt,
                        'outgoing cursor advance', 2)
        self.progress.append(BandIndex(ev.seq, band, nxt))
        self.ret(0xf45e, BASE + 0x9eba, 0, 'ordinary handoff return')
        self.handoff_returns += 1
        return band

    def publish_band(self, band: int, count: int, batch: bool) -> None:
        s = 0x9f58 if batch else 0x9f9e
        self.call(s, 0xf1b4, (band, count), 'ordinary band publisher call')
        b = BANDS[band]
        regs = self.load(b.pub_regs, b.regs_global, 'band publisher register base')
        index = self.load(b.pub_load, b.cursor, 'band publisher software cursor', 2)
        ev = self.store(b.pub_store, regs + 8, index, 'band CPU-index publication', ram=False)
        self.tx_pub.append(BandIndex(ev.seq, band, index))
        self.ret(b.pub_ret, BASE + s + 4, None, 'band publisher return')

    def publish_rx(self, ring: int, index: int, pc: int) -> None:
        ev = self.store(pc, 0x1fb50908 + 0x10 * ring, index,
                        'served RX CPU-index publication', ram=False)
        self.rx_pub.append(RingIndex(ev.seq, ring, index))

    def run(self) -> None:
        ev = self.take(Entry, 0x9da4, 'service entry')
        if len(ev.args) != 2 or ev.args[0] not in (0, 1):
            raise self.bad('entry requires (served_ring in {0,1}, uint32 budget)')
        ring, budget = ev.args
        self.ring = ring
        remaining = min(budget, 128)
        sw = self.c.gp + 0x3d4 + 4 * ring
        index = self.load(0x9db2, sw, 'RX software cursor at entry')
        if index >= 1024:
            raise self.bad('RX cursor outside 1024 slots')
        self.store(0x9de0, self.band_byte, 0, 'initial result band byte', 1)
        rx_base = self.load(0x9de8, 0x3e901f28 + 4 * ring, 'served RX descriptor base')
        processed = successful = last_band = 0
        while True:
            rx = (rx_base + 0x20 * index) & MASK32
            status = self.load(0x9e2e, rx + 4, 'RX eligibility and length')
            if not _negative(status):
                if self.load(0x9fac, 0x3e904640, 'RX diagnostic guard') == 1:
                    raise _Blocked('rx-diagnostic')
                break
            pool_before = self.load(0x9e6a, 0x3e902ab8, 'old buffer pool base')
            old = self.load(0x9e6e, rx + 8, 'old RX buffer pointer')
            replacement_id = self.pop_id()
            if replacement_id == MASK32:
                self.store(0x9f3e, rx + 4, 0x800, 'RX rearm without replacement')
                self.rearmed += 1
                self.refusals += 1
            else:
                pool_after = self.load(0x9e80, 0x3e902ab8, 'replacement pool base')
                old_id = ((old - pool_before) & MASK32) >> 11 & 0xffff
                replacement = ((pool_after + (replacement_id << 11)) & 0x3fffffff) | 0x80000000
                if old_id == (replacement_id & 0xffff) or ((old ^ replacement) & 0x3fffffff) == 0:
                    raise self.bad('replacement aliases the old RX buffer (not well-formed)')
                self.store(0x9e9e, rx + 8, replacement, 'RX replacement pointer')
                self.store(0x9eaa, rx + 4, 0x800, 'RX rearm with replacement')
                self.rearmed += 1
                last_band = self.handoff(rx, old, status & 0xffff, old_id)
                successful += 1

            processed += 1
            if processed == 8:
                # This LBU is *before* the batch RX index store; the tail LBU follows it.
                self.load(0x9f4c, self.band_byte, 'batch publisher band byte', 1)
                self.publish_rx(ring, index, 0x9f54)
                self.publish_band(last_band, successful, batch=True)
                processed = successful = 0
            index = (index + 1) & 0x3ff
            if replacement_id == MASK32:
                break
            remaining = (remaining - 1) & MASK32
            if remaining == 0:
                break

        if processed:
            self.publish_rx(ring, (index - 1) & 0x3ff, 0x9f8c if index == 0 else 0x9fc2)
            if successful:
                self.load(0x9f96, self.band_byte, 'tail publisher band byte', 1)
                self.publish_band(last_band, successful, batch=False)
        self.store(0x9ef4, sw, index, 'RX software cursor at exit')
        self.rx_cursor = index
        result = int(bool(self.rx_pub))
        self.ret(0x9f12, self.c.link, result, 'service return')
        self.cpu_return = result


def check(trace: Trace) -> Report:
    """Check a parsed Trace. A valid prefix/blocked result is not a CPU return."""
    m = _Proof(trace)
    frontier: str | None = None
    actual = End('returned')
    try:
        m.run()
    except _Await as cut:
        frontier = str(cut)
        actual = End('prefix')
    except _Blocked as stop:
        frontier = str(stop)
        actual = End('blocked', frontier)
    if m.pos < len(m.events):
        extra = m.events[m.pos]
        raise InvalidTrace(f'seq {extra.seq}: extra CPU event after {frontier or "service return"}')
    if trace.end != actual:
        raise InvalidTrace(f'end: declared {trace.end}, observed {actual}'
                           + (f' at {frontier}' if frontier else ''))
    return Report(actual.kind, frontier, m.c.cpu, m.ring, m.popped, m.refusals, m.rearmed,
                  m.owners, m.readbacks, m.handoff_returns, tuple(m.progress), tuple(m.rx_pub),
                  tuple(m.tx_pub), m.rx_cursor, m.cpu_return, m.acks)


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise InvalidTrace(f'duplicate JSON key {key!r}')
        obj[key] = value
    return obj


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace', help='normalized trace JSON file, or - for stdin')
    args = parser.parse_args(argv)
    try:
        if args.trace == '-':
            raw = json.load(sys.stdin, object_pairs_hook=_unique)
        else:
            with open(args.trace, encoding='utf-8') as infile:
                raw = json.load(infile, object_pairs_hook=_unique)
        result = check(parse_trace(raw))
    except (ValueError, OSError, RecursionError) as err:
        print(f'invalid trace: {err}', file=sys.stderr)
        return 1
    print(json.dumps(asdict(result), indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
