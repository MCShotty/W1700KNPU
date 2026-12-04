"""Pure oracle for one admitted staging slice, from native s3:e51e..e7f0.

Scenario: head is 0..127; fifo is 128 consecutive 12-byte records
(<IHHB3s: ID, total, segment, flags, untouched); stats are u32 words
starting at byte offset 0 (at least 0xc4 bytes). The initial cursor is head.
`flags=None` reads the current image. Otherwise `flags` is an exact u8
observation tape for the head read, every probe, and the three more reads
on each owned probe (last, count, ordinal, in that order, even on nonlast).
A tape can distinguish split reads without claiming that a legal producer
mutates a sealed record. It does not write the image. `budgets` gives one
u16 per actual sample, in order. `posts` install full owned records at
unowned, unsealed slots during numbered (one-based) gather delays, in input
order within a delay. `returns` gives one RV32 word per scheduler entry:
0 = returned success, nonzero = returned synchronous reject, None = not
observed to return. All supplied observations/posts must be consumed.

Recurrence: with a accepted and m=0 initially, scan=(head+a)%128. On a
miss set m=(m+1)&0xffff, complete 10000 iterations (allowing posts), then
read live B. On an owned nonlast with a+1<count, include it and read live B
without delay or resetting m. Both edges continue exactly when m<=B.
A nonlast limit excludes that slot. A last always includes it and is valid
iff count=ordinal=a+1 (using the previous a). Neither terminal shape edge
samples B. probe_limit stops *before* another probe; that cut is not a
firmware result. In particular native misses wrap; the s4 rollover guard
is not modeled as a timeout or a return.

Trace projection (ordered tuples): ('r'/'w', region, byte_offset, width,
value), for cursor, budget (offset 0), gather FIFO flag loads, all consumer
FIFO stores and stage-stat RMWs. FIFO offsets are 12*slot+field_offset.
('delay-begin', ticks), ('post', slot, record_bytes), ('delay-end', actual
iterations) distinguish entry, producer effects and completed countdown.
('call', slot, zero_based_attempt), ('rc', slot, attempt, word) are distinct.
('free', low16_id) is entry; ('credit', low16_id) must be independently
observed credit transfer by the completed free service, not inferred from
entry, a statistic, or a speculative store. ('return',) is normal slice
resumption. In gather_only mode instead observe ('batch', head, accepted,
valid, commit) at rxs_gather return and no retirement. Neither a cut nor a
pending scheduler has a normal return marker. Final FIFO, stats and cursor
are snapshots at the observed boundary. Pointer loads, publisher ABI,
leaf internals, fences and outer work/idle are outside this projection.
"""
from dataclasses import dataclass
from itertools import zip_longest

SLOTS, STRIDE, STAT_WORDS = 128, 12, 0xc4 // 4
U16, U32 = 0xffff, 0xffffffff
_END = object()


@dataclass(frozen=True)
class Post:
    delay: int
    slot: int
    record: bytes


@dataclass(frozen=True)
class Scenario:
    head: int
    fifo: bytes
    stats: tuple[int, ...] = (0,) * STAT_WORDS
    flags: tuple[int, ...] | None = None
    budgets: tuple[int, ...] = ()
    posts: tuple[Post, ...] = ()
    returns: tuple[int | None, ...] = ()
    probe_limit: int = 1 << 17


@dataclass(frozen=True)
class Batch:
    head: int
    accepted: int
    valid: int
    commit: int


@dataclass(frozen=True)
class Trace:
    events: tuple[tuple, ...]
    fifo: bytes
    stats: tuple[int, ...]
    cursor: int


@dataclass(frozen=True)
class Result:
    status: str | None                 # None at an unfinished gather cut
    stop: str                          # return, gather-return, probe-limit, scheduler-pending
    batch: Batch | None
    prefix: tuple[int, ...]             # selected slots, not necessarily retired
    misses: int
    trace: Trace


class TraceMismatch(ValueError):
    pass


def _uint(value, bits, name):
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise ValueError(f"{name} must be u{bits}: {value!r}")
    return value


def _take(tape, name):
    value = next(tape, _END)
    if value is _END:
        raise ValueError(f"missing {name} observation")
    return value


def predict(case: Scenario, *, gather_only=False) -> Result:
    """Derive the result and expected trace only from the input scenario."""
    head = cursor = _uint(case.head, 7, "head")
    if type(case.fifo) is not bytes or len(case.fifo) != SLOTS * STRIDE:
        raise ValueError("fifo must be a 1536-byte image")
    if len(case.stats) < STAT_WORDS:
        raise ValueError("missing initial stat words")
    if type(case.probe_limit) is not int or case.probe_limit < 1:
        raise ValueError("probe_limit must be a positive integer")
    fifo = bytearray(case.fifo)
    stats = [_uint(word, 32, "stat") for word in case.stats]
    posts = {}
    for post in case.posts:
        _uint(post.slot, 7, "post slot")
        if type(post.delay) is not int or post.delay < 1:
            raise ValueError("post delay index must be positive")
        if type(post.record) is not bytes or len(post.record) != STRIDE or not (post.record[8] & 1):
            raise ValueError("post must supply one owned record")
        posts.setdefault(post.delay, []).append(post)
    flags = None if case.flags is None else iter(case.flags)
    budgets, returns = iter(case.budgets), iter(case.returns)
    events, prefix, sealed = [], [], set()
    emit = events.append
    misses = gaps = 0

    def finish(status, stop, batch):
        for tape, name in ((flags, "flags"), (budgets, "budget"), (returns, "scheduler")):
            if tape is not None and next(tape, _END) is not _END:
                raise ValueError(f"unused {name} observation")
        if posts:
            raise ValueError("unused producer post")
        return Result(status, stop, batch, tuple(prefix), misses,
                      Trace(tuple(events), bytes(fifo), tuple(stats), cursor))

    def flag(slot):
        off = STRIDE * slot + 8
        value = fifo[off] if flags is None else _uint(_take(flags, "flags"), 8, "flags")
        emit(("r", "fifo", off, 1, value))
        return value

    def budget():
        value = _uint(_take(budgets, "budget"), 16, "budget")
        emit(("r", "budget", 0, 2, value))
        return value

    def stat_read(off):
        old = stats[off // 4]
        emit(("r", "stats", off, 4, old))
        return old

    def bump(off, old=None):
        old = stat_read(off) if old is None else old
        stats[off // 4] = new = (old + 1) & U32
        emit(("w", "stats", off, 4, new))

    def delay(ticks):
        nonlocal gaps
        emit(("delay-begin", ticks))
        if ticks == 10000:
            gaps += 1
            for post in posts.pop(gaps, ()):
                off = STRIDE * post.slot
                if post.slot in sealed or fifo[off + 8] & 1:
                    raise ValueError(f"producer post overwrites owned slot {post.slot}")
                fifo[off:off + STRIDE] = post.record
                emit(("post", post.slot, post.record))
        emit(("delay-end", ticks))

    emit(("r", "cursor", 0, 2, head))
    if not (flag(head) & 1):
        bump(0x98)
        status = "empty"
    else:
        sealed.add(head)
        for _ in range(case.probe_limit):
            slot = (head + len(prefix)) % SLOTS
            bump(0x9c)
            if flag(slot) & 1:
                sealed.add(slot)
                bump(0xa0)
                last, count, ordinal = flag(slot) & 2, flag(slot) >> 5, (flag(slot) >> 2) & 7
                n = len(prefix) + 1  # count is 3 bits, so n cannot approach u16 wrap
                if last:
                    prefix.append(slot)
                    bump(0xa8)
                    if count != ordinal:
                        bump(0xac)
                    if count != n:
                        bump(0xb0)
                    status = "bad-last"
                    if count == n == ordinal:
                        bump(0xa4)
                        status = "valid"
                    break
                if n >= count:
                    bump(0xb4)
                    status = "nonlast-limit"
                    break
                prefix.append(slot)
            else:
                misses = (misses + 1) & U16
                delay(10000)
            if misses > budget():
                bump(0xb8)
                status = "timeout"
                break
        else:
            return finish(None, "probe-limit", None)

    batch = Batch(head, len(prefix), int(status == "valid"), int(status != "empty"))
    if gather_only:
        emit(("batch", head, batch.accepted, batch.valid, batch.commit))
        return finish(status, "gather-return", batch)

    def call(slot, attempt):
        emit(("call", slot, attempt))
        rc = _take(returns, "scheduler")
        if rc is not None:
            emit(("rc", slot, attempt, _uint(rc, 32, "scheduler return")))
        return rc

    for slot in prefix:
        if batch.valid:
            rc = call(slot, 0)
            if rc is None:
                return finish(status, "scheduler-pending", batch)
            if rc != 0:
                old = stat_read(0x88)  # e76e load precedes e776 budget sample
                retries = budget()
                bump(0x88, old)
                for attempt in range(1, retries + 1):
                    rc = call(slot, attempt)
                    if rc is None:
                        return finish(status, "scheduler-pending", batch)
                    if rc == 0:
                        break
                    delay(8000)  # includes the final returned retry failure
            if rc == 0:
                bump(0xbc)
        base = STRIDE * slot
        ident = int.from_bytes(fifo[base:base + 4], "little") & U16
        emit(("free", ident))
        emit(("credit", ident))
        for off, width, value in ((base, 4, U32), (base + 4, 4, 0), (base + 8, 1, 0)):
            fifo[off:off + width] = value.to_bytes(width, "little")
            emit(("w", "fifo", off, width, value))
        bump(0xc0)
    if batch.commit:
        cursor = (head + batch.accepted) % SLOTS
        emit(("w", "cursor", 0, 2, cursor))
    emit(("return",))
    return finish(status, "return", batch)


def validate(case: Scenario, observed: Trace, *, gather_only=False) -> Result:
    """Check every projected event and final snapshot; raise on first mismatch."""
    result = predict(case, gather_only=gather_only)
    for i, (actual, expected) in enumerate(zip_longest(observed.events, result.trace.events, fillvalue="<end>")):
        if actual != expected:
            raise TraceMismatch(f"event {i}: expected {expected!r}, got {actual!r}")
    for field in ("cursor", "stats", "fifo"):
        if getattr(observed, field) != getattr(result.trace, field):
            raise TraceMismatch(f"final {field} differs")
    return result
