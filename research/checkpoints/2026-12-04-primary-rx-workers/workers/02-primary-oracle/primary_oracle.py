#!/usr/bin/env python3
"""Leaf-boundary trace oracle for one primary RX call on selected TX7.

Import: predict(Scenario(...)) -> Result; validate(case, observed_trace)
checks events in order and then the final images. Python 3.10+, stdlib only.
CLI: python3 primary_oracle.py < case.json. JSON uses the Scenario field names,
fifo as a hex string, headers as [address, word] pairs, and null for None;
output is the JSON equivalent of Result (fifo also hex).

A case has one active lane (0/1) with a u16 cursor in 0..511, a 6144-byte
FIFO image, and aligned, disjoint fixture regions. Records are little-endian
<IHHHBB: ID, metadata, length, metadata, flags, tag. stats starts at byte
offset zero and includes at least 0x70 bytes as u32 words. pool is the word
at the packet-pool global; headers supplies words at effective read
addresses, not IDs. Pointers and header words are fixed fixture inputs.

returns supplies exactly one u32 (including zero), or None for no observed
return, per entered publish call. Optional flags and id_reloads are exact
u8 and u16 observation tapes for all +10 loads and post-publish ID loads,
respectively. Absent tapes read the image. Tapes override the sampled value,
not memory; they distinguish separate loads without asserting a producer
race. Missing or unused observations are fixture errors.

Events: ('r'/'w', absolute_address, width_in_bytes, unsigned_value),
('publish', target, slot, (a0, ..., a7, stack_arg9)),
('publish-return', slot, u32), ('free', target, low16_id), and ('return',).
stop is 'unowned', 'quota', 'publish-deferred' (lane 0, returned nonzero),
or 'publish-unreturned'. Only the last lacks a normal return. committed
counts cursor stores, not delivered packets. After a normal return, a
new case can start from Trace.cursor, Trace.fifo and Trace.stats with new
observation tapes. That is a new invocation, not a resume of an unreturned
call.

This is the selected TX7 policy, not the stock a5b6 tail and not the
secondary staging queue. The lane-0 defer jump and epilogue have no separate
leaf-call event. Publish and free are controlled boundaries here; free
returns and neither helper mutates the fixture. Snapshots and counter
events therefore describe direct consumer effects only. Actual scheduler
pulses, counters and queue writes, and free-list writes and accounting must
be checked separately in real-helper tests. Stack traffic (except the
logical ninth argument), faults and outer caller behavior are not modeled.
"""

from dataclasses import asdict, dataclass
from itertools import zip_longest

SLOTS, STRIDE, STAT_WORDS = 512, 12, 0x70 // 4
_U32 = 0xFFFFFFFF
_ALIAS_MASK = 0x3FFFFFFF
_END = object()

# s8, RV32 AUIPC sites + their load/store displacements:
# cursor: a418/a5ee (loads), a4c0/a51c (stores); FIFO: a432/a42a;
# stats: a448/a450; pool: a43c. Lane 1 takes the s2==0 exit after commit.
_LANES = (
    (0x3E902CEC, 0x3E902AA8, 0x3E901F04, 256),
    (0x3E902AAC, 0x3E901F48, 0x3E901F18, 1),
)
_POOL_PTR = 0x3E90396C
_PUBLISH, _FREE = 0x8400F8BE, 0x84004D0E


@dataclass(frozen=True)
class Scenario:
    lane: int
    head: int
    fifo_base: int
    stats_base: int
    fifo: bytes
    stats: tuple[int, ...] = (0,) * STAT_WORDS
    pool: int = 0
    headers: tuple[tuple[int, int], ...] = ()
    returns: tuple[int | None, ...] = ()
    flags: tuple[int, ...] | None = None
    id_reloads: tuple[int, ...] | None = None


@dataclass(frozen=True)
class Trace:
    events: tuple[tuple, ...]
    fifo: bytes
    stats: tuple[int, ...]
    cursor: int


@dataclass(frozen=True)
class Result:
    stop: str
    committed: int
    trace: Trace


class TraceMismatch(ValueError):
    """The observed projected trace or one of its final images differs."""


def _uint(value, bits, name):
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise ValueError(f"{name} must be u{bits}: {value!r}")
    return value


def _word_address(value, name):
    if _uint(value, 32, name) & 3:
        raise ValueError(f"{name} must be word aligned")
    return value


def _take(tape, name):
    value = next(tape, _END)
    if value is _END:
        raise ValueError(f"missing {name} observation")
    return value


class _Image:
    """Sparse fixture bytes; seeding and snapshots are not trace events."""

    def __init__(self):
        self.cells = {}
        self.events = []

    def seed(self, at, data):
        if at + len(data) > 1 << 32 or any(a in self.cells for a in range(at, at + len(data))):
            raise ValueError(f"wrapping or overlapping fixture region at 0x{at:08x}")
        self.cells.update(enumerate(data, at))

    def peek(self, at, size):
        try:
            return bytes(self.cells[a] for a in range(at, at + size))
        except KeyError as exc:
            raise ValueError(f"unmapped fixture byte at 0x{exc.args[0]:08x}") from exc

    def read(self, at, width, sample=None):
        data = self.peek(at, width)
        value = int.from_bytes(data, "little") if sample is None else sample
        self.events.append(("r", at, width, value))
        return value

    def write(self, at, width, value):
        self.peek(at, width)
        self.cells.update(enumerate(value.to_bytes(width, "little"), at))
        self.events.append(("w", at, width, value))


def predict(case: Scenario) -> Result:
    """Derive the selected consumer's projected actions from a synthetic case."""
    lane = _uint(case.lane, 1, "lane")
    head = _uint(case.head, 9, "head")
    fifo_base = _word_address(case.fifo_base, "FIFO base")
    stats_base = _word_address(case.stats_base, "stats base")
    pool = _word_address(case.pool, "pool base")
    if type(case.fifo) is not bytes or len(case.fifo) != SLOTS * STRIDE:
        raise ValueError("fifo must be a 6144-byte image")
    if len(case.stats) < STAT_WORDS:
        raise ValueError("stats must include words through offset 0x6c")
    stat_bytes = b"".join(_uint(v, 32, "stat").to_bytes(4, "little") for v in case.stats)
    cursor_ptr, fifo_ptr, stats_ptr, quota = _LANES[lane]
    mem = _Image()
    mem.seed(cursor_ptr, head.to_bytes(2, "little"))
    for at, value in ((fifo_ptr, fifo_base), (stats_ptr, stats_base), (_POOL_PTR, pool)):
        mem.seed(at, value.to_bytes(4, "little"))
    mem.seed(fifo_base, case.fifo)
    mem.seed(stats_base, stat_bytes)
    for at, word in case.headers:
        mem.seed(_word_address(at, "header address"), _uint(word, 32, "header").to_bytes(4, "little"))

    r, w, emit = mem.read, mem.write, mem.events.append
    returns = iter(case.returns)
    flags = None if case.flags is None else iter(case.flags)
    reloads = None if case.id_reloads is None else iter(case.id_reloads)

    def sample(at, width, tape, name):
        value = None if tape is None else _uint(_take(tape, name), 8 * width, name)
        return r(at, width, value)

    def bump(at):
        w(at, 4, (r(at, 4) + 1) & _U32)

    def finish(stop, committed):
        for tape, name in ((returns, "publish return"), (flags, "flags"), (reloads, "ID reload")):
            if tape is not None and next(tape, _END) is not _END:
                raise ValueError(f"unused {name} observation")
        if stop != "publish-unreturned":
            emit(("return",))
        stats = tuple(int.from_bytes(mem.peek(stats_base + off, 4), "little")
                      for off in range(0, len(stat_bytes), 4))
        final_head = int.from_bytes(mem.peek(cursor_ptr, 2), "little")
        return Result(stop, committed, Trace(tuple(mem.events),
                                             mem.peek(fifo_base, SLOTS * STRIDE), stats, final_head))

    cursor = r(cursor_ptr, 2)
    for committed in range(quota):
        rec = r(fifo_ptr, 4) + STRIDE * cursor
        if not (sample(rec + 10, 1, flags, "flags") & 1):
            return finish("unowned", committed)

        counters = r(stats_ptr, 4)
        ident = r(rec, 4)
        bump(counters + 0x24)
        if ident & 0x80000000:  # signed blt; no length load on this edge
            bump(r(stats_ptr, 4) + 0x28)
        else:
            length = r(rec + 6, 2)
            if length == 0:
                bump(r(stats_ptr, 4) + 0x2C)
            else:
                # s8:a528..a570. Header adds the delta AFTER alias selection;
                # payload masks the sum BEFORE alias selection.
                pool_word = r(_POOL_PTR, 4)
                delta = (ident << 11) & _U32
                f = sample(rec + 10, 1, flags, "flags")
                header = r((((pool_word & _ALIAS_MASK) | 0x40000000) + delta) & _U32, 4)
                meta8 = r(rec + 8, 2)
                tag = r(rec + 11, 1)
                meta4 = r(rec + 4, 2)
                payload = (((pool_word + delta) & _ALIAS_MASK) | 0x80000000) + 0x80
                args = (payload, length, lane, meta4, tag, f >> 2, meta8, (f >> 1) & 1, header)
                emit(("publish", _PUBLISH, cursor, args))
                rc = _take(returns, "publish return")
                if rc is None:
                    return finish("publish-unreturned", committed)
                rc = _uint(rc, 32, "publish return")
                emit(("publish-return", cursor, rc))
                # s1 replaces the stock a5b6 load: lane 0 jumps via 840528bc
                # to a4fa before any post-status accesses. Lane 1 instead
                # branches from a5b2 to a5e4 and still drops/frees on refusal.
                if lane == 0 and rc != 0:
                    return finish("publish-deferred", committed)

                # s8:a582..a58c. The lhu is between the counter load/store.
                at = r(stats_ptr, 4) + (0x30 if rc == 0 else 0x6C)
                old = r(at, 4)
                ident16 = sample(rec, 2, reloads, "ID reload")
                w(at, 4, (old + 1) & _U32)
                emit(("free", _FREE, ident16))

        # s8:a490..a4ce / a518..a526. Ownership clears last in the record.
        w(rec, 4, _U32)
        w(rec + 4, 4, 0)
        w(rec + 8, 2, 0)
        w(rec + 11, 1, 0)
        cursor = (cursor + 1) & 0xFFFF
        w(rec + 10, 1, 0)
        if cursor == SLOTS:
            cursor = 0
        counters = r(stats_ptr, 4)
        w(cursor_ptr, 2, cursor)
        bump(counters + 0x14)

    return finish("quota", quota)


def validate(case: Scenario, observed: Trace) -> Result:
    """Raise TraceMismatch at the first wrong event or final image."""
    expected = predict(case)
    for i, (actual, want) in enumerate(zip_longest(observed.events, expected.trace.events, fillvalue=_END)):
        if actual != want:
            got = "<end>" if actual is _END else repr(actual)
            needed = "<end>" if want is _END else repr(want)
            raise TraceMismatch(f"event {i}: expected {needed}, got {got}")
    for name in ("cursor", "stats", "fifo"):
        if getattr(observed, name) != getattr(expected.trace, name):
            raise TraceMismatch(f"final {name} differs")
    return expected


def main():
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(description="Read a JSON selected-TX7 primary FIFO case from stdin.")
    parser.parse_args()
    try:
        fields = json.load(sys.stdin)
        fields["fifo"] = bytes.fromhex(fields["fifo"])
        result = asdict(predict(Scenario(**fields)))
    except (KeyError, TypeError, ValueError) as exc:
        parser.exit(2, f"primary_oracle: {exc}\n")
    result["trace"]["fifo"] = result["trace"]["fifo"].hex()
    json.dump(result, sys.stdout)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
