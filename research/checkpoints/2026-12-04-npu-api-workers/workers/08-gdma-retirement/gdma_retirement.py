"""Pure evidence correlation for the selected staged-RX GDMA producer.

The types describe already-qualified observations, not an authentication or
hardware interface. See README.md for the input contract and proof limits.
"""
from dataclasses import dataclass
from enum import Enum

GDMA_BASE = 0x1FB30000
DONE = GDMA_BASE + 0x204
ENABLE = 2
U32_MAX = (1 << 32) - 1
SELECTED_HART = 3
HOST_VIEW = "host-rx-payload"


@dataclass(frozen=True)
class Writer:
    controller: str
    channel: int


SELECTED_WRITER = Writer("gdma@1fb30000", 3)


@dataclass(frozen=True)
class Lease:
    boot: str
    run_epoch: int
    hart: int
    writer: Writer
    nonce: str


@dataclass(frozen=True)
class Copy:
    lease: Lease
    source: int
    destination: int
    length: int


class Origin(Enum):
    CPU_TRACE = "executed_cpu_trace"
    DEVICE_MONITOR = "independent_device_monitor"
    PLATFORM_MONITOR = "independent_platform_monitor"
    MODEL = "model"


class Op(Enum):
    READ = "mmio_read32"
    WRITE = "mmio_write32"
    FENCE = "fence_iorw_iorw"
    TIMEOUT = "observed_gdma_timeout_return"


@dataclass(frozen=True)
class Step:
    seq: int
    op: Op
    address: int | None = None
    word: int | None = None


@dataclass(frozen=True)
class GuardTrace:
    lease: Lease
    through: int
    steps: tuple[Step, ...]
    origin: Origin
    ref: str
    serialized: bool
    irqs_gated: bool
    lossless: bool


@dataclass(frozen=True)
class Transaction:
    copy: Copy
    writer: Writer  # observed device bus master, not the hart's claimed owner
    generation: str | None  # None means unavailable, NOT the barrier epoch
    ticket: str  # unique transaction correlation within this writer generation


@dataclass(frozen=True)
class Latch:
    txn: Transaction
    seq: int
    generation_window: tuple[int, int] | None  # independently observed continuity
    source_sha256: bytes | None  # digest of the exact bytes read for this transfer
    origin: Origin
    ref: str


@dataclass(frozen=True)
class Visibility:
    txn: Transaction
    seq: int
    view: str
    destination_sha256: bytes
    origin: Origin
    ref: str


@dataclass(frozen=True)
class StopCut:
    copy: Copy  # scope: both leased ranges, including all reachable aliases
    boot: str
    stop_epoch: int
    requested_at: int
    at: int


@dataclass(frozen=True)
class WriterGeneration:
    writer: Writer
    generation: str | None


@dataclass(frozen=True)
class Inventory:
    cut: StopCut
    members: tuple[WriterGeneration, ...]
    origin: Origin
    ref: str


@dataclass(frozen=True)
class Mark:
    seq: int
    ref: str


@dataclass(frozen=True)
class PhysicalWitness:
    cut: StopCut
    member: WriterGeneration
    origin: Origin
    gate_closed: Mark
    engine_idle: Mark
    fabric_visible: Mark
    gate_held_through: int


class CopyState(str, Enum):
    UNKNOWN = "unknown"
    IN_FLIGHT = "in_flight_at_sample"
    COMPLETED = "completed_copy_observed"
    CONFLICT = "inconsistent_evidence"


class PhysicalState(str, Enum):
    UNKNOWN = "unknown"
    WITNESSED_AT_CUT = "physical_quiescence_witnessed_at_scope_cut"


@dataclass(frozen=True)
class CopyFinding:
    state: CopyState
    reasons: tuple[str, ...]
    launch_generation: str | None = None
    at: int | None = None


@dataclass(frozen=True)
class PhysicalFinding:
    state: PhysicalState
    reasons: tuple[str, ...]
    cut: StopCut | None = None
    missing: tuple[WriterGeneration, ...] = ()


@dataclass(frozen=True)
class Report:
    copy: CopyFinding
    physical: PhysicalFinding


def _label(s):
    return isinstance(s, str) and bool(s.strip())


def _seq(i):
    return type(i) is int and i >= 0


def _u32(i):
    return _seq(i) and i <= U32_MAX


def _selected(copy):
    k = copy.lease
    return (k.hart == SELECTED_HART and k.writer == SELECTED_WRITER
            and _label(k.boot) and _label(k.nonce)
            and _u32(k.run_epoch) and k.run_epoch > 0
            and _u32(copy.length) and 1 <= copy.length <= 0xffff
            and all(_u32(a) and a + copy.length - 1 <= U32_MAX
                    for a in (copy.source, copy.destination)))


class _BadGuard(ValueError):
    pass


@dataclass
class _Progress:
    pre_idle: int | None = None
    launch: int | None = None
    # Paired (DONE read, control read) observing this channel only.
    busy: tuple[int, int] | None = None
    idle: tuple[int, int] | None = None
    ack: int | None = None
    issue: str | None = "guard_prefix"


def _expect(step, op, address=None, word=None):
    if (step.op is not op or step.address != address
            or (address is None and step.word is not None)
            or (address is not None and not _u32(step.word))
            or (word is not None and word != step.word)):
        raise _BadGuard("guard_step_mismatch")


def _scan_guard(copy, steps):
    base = GDMA_BASE + 16 * copy.lease.writer.channel
    bit = 1 << copy.lease.writer.channel
    control = base + 8
    rows = iter(steps)
    p = _Progress()

    def take(op, address=None, word=None):
        s = next(rows)
        _expect(s, op, address, word)
        return s

    def terminal():
        if next(rows, None) is not None:
            raise _BadGuard("events_after_guard_terminal")
        return p

    try:
        while True:
            s = take(Op.READ, control)
            if not s.word & ENABLE:
                p.pre_idle = s.seq
                break
        take(Op.FENCE)
        take(Op.WRITE, DONE, bit)
        take(Op.FENCE)
        if take(Op.READ, DONE).word & bit:
            p.issue = "preclear_not_observed"
            return terminal()
        take(Op.FENCE)
        take(Op.WRITE, base, copy.source)
        take(Op.WRITE, base + 4, copy.destination)
        take(Op.FENCE)
        p.launch = take(Op.WRITE, control, (copy.length << 16) | 0x23).seq
        take(Op.FENCE)
        polls = 0
        while True:
            d = next(rows)
            if d.op is Op.TIMEOUT:
                _expect(d, Op.TIMEOUT)
                if not polls:
                    raise _BadGuard("timeout_without_poll")
                p.issue = "timeout_unresolved"
                return terminal()
            _expect(d, Op.READ, DONE)
            polls += 1
            if d.word & bit:  # s1 reads control only on this branch
                s = take(Op.READ, control)
                if s.word & ENABLE:
                    p.busy = d.seq, s.seq
                else:
                    p.idle = d.seq, s.seq
                    break
        take(Op.FENCE)
        take(Op.WRITE, DONE, bit)
        take(Op.FENCE)
        s = take(Op.READ, DONE)
        if s.word & bit:
            p.issue = "ack_clear_not_observed"
        else:
            p.ack = s.seq
            p.issue = None
        return terminal()
    except StopIteration:
        return p  # a prefix never supplies missing polls, fences or ACKs


def _device(receipt):
    return receipt.origin is Origin.DEVICE_MONITOR and _label(receipt.ref)


def _copy_finding(copy, guard, latches, visibility):
    generation = terminal_generation = None

    def result(state, reason, *, at=None, need_terminal=False, generation_gap=False):
        reasons = (reason,)
        if generation is None or generation_gap or (need_terminal and terminal_generation is None):
            reasons += ("device_generation_unknown",)
        return CopyFinding(state, reasons, generation, at)

    if (guard is None or guard.lease != copy.lease or not guard.steps
            or guard.origin is not Origin.CPU_TRACE or not _label(guard.ref)
            or not (guard.serialized and guard.irqs_gated and guard.lossless)):
        return result(CopyState.UNKNOWN, "no_qualified_guard_projection")
    order = tuple(s.seq for s in guard.steps)
    if (not _seq(guard.through) or not all(_seq(i) for i in order)
            or any(a >= b for a, b in zip(order, order[1:])) or order[-1] > guard.through):
        return result(CopyState.CONFLICT, "guard_order_or_cut_mismatch")
    try:
        p = _scan_guard(copy, guard.steps)
    except _BadGuard as exc:
        return result(CopyState.CONFLICT, str(exc))

    def selected(r):
        return (_device(r) and r.txn.writer == copy.lease.writer
                and r.txn.copy.lease == copy.lease)

    starts = tuple(r for r in latches if selected(r))
    ends = tuple(r for r in visibility if selected(r))
    if len(starts) > 1:
        return result(CopyState.CONFLICT, "duplicate_device_latch")
    if len(ends) > 1:
        return result(CopyState.CONFLICT, "duplicate_completion")
    if any(_device(r) and r.txn.writer == copy.lease.writer
           and r.txn.copy.lease.boot == copy.lease.boot and r.txn.copy.lease != copy.lease
           and order[0] <= r.seq <= guard.through for r in latches):
        return result(CopyState.CONFLICT, "another_lease_latched_on_selected_channel")
    start = starts[0] if starts else None
    end = ends[0] if ends else None
    sample = p.idle or p.busy
    if start is not None:
        if (start.txn.copy != copy or not _label(start.txn.ticket) or not _seq(start.seq)
                or p.launch is None or not p.launch <= start.seq <= guard.through
                or (sample is not None and start.seq >= sample[0])):
            return result(CopyState.CONFLICT, "latch_does_not_bind_to_launch")
        if _label(start.txn.generation):
            generation = start.txn.generation
    if p.issue not in (None, "guard_prefix"):
        # A later hardware observation cannot turn a failed guarded call into
        # a completed guarded copy. This does not assert that writes ceased.
        return result(CopyState.UNKNOWN, p.issue, need_terminal=p.launch is not None)
    if end is not None:
        if end.txn.copy != copy or not _seq(end.seq):
            return result(CopyState.CONFLICT, "visibility_transfer_mismatch")
        if _label(end.txn.generation):
            terminal_generation = end.txn.generation
        if generation and terminal_generation and generation != terminal_generation:
            return result(CopyState.CONFLICT, "device_generation_mismatch")
    if start is None or generation is None:
        return result(CopyState.UNKNOWN, "device_latch_or_tag_not_observed")

    def covers(at):
        window = start.generation_window
        return (window is not None and p.pre_idle is not None
                and _seq(window[0]) and _seq(window[1])
                and window[0] <= p.pre_idle <= start.seq <= at <= window[1])

    if p.ack is None:
        if p.idle is None and p.busy is not None:
            at = p.busy[1]
            if not covers(at):
                return result(CopyState.UNKNOWN, "generation_gap_at_enable_sample", generation_gap=True)
            if end is not None and end.txn == start.txn and end.seq <= at:
                return result(CopyState.CONFLICT, "visibility_conflicts_with_active_sample")
            return result(CopyState.IN_FLIGHT, "done_with_enable_set", at=at)
        return result(CopyState.UNKNOWN, "guard_prefix", need_terminal=True)
    if not covers(p.ack):
        return result(CopyState.UNKNOWN, "generation_gap_through_ack", generation_gap=True)
    if end is None or terminal_generation is None:
        return result(CopyState.UNKNOWN, "attributed_visibility_or_tag_not_observed", need_terminal=True)
    if end.txn != start.txn:
        return result(CopyState.CONFLICT, "visibility_transaction_mismatch")
    if not p.ack < end.seq <= guard.through:
        return result(CopyState.UNKNOWN, "visibility_outside_fenced_lease_cut")
    if end.view != HOST_VIEW:
        return result(CopyState.UNKNOWN, "wrong_consumer_view")
    if (not isinstance(start.source_sha256, bytes) or len(start.source_sha256) != 32
            or not isinstance(end.destination_sha256, bytes)
            or end.destination_sha256 != start.source_sha256):
        return result(CopyState.UNKNOWN, "full_payload_match_not_observed")
    return result(CopyState.COMPLETED, "guard_and_transaction_visibility_observed", at=end.seq)


def _physical_finding(copy, copy_finding, stop, inventory, witnesses):
    def no(reason, *, missing=()):
        return PhysicalFinding(PhysicalState.UNKNOWN, (reason,), missing=missing)

    if stop is None:
        return no("no_stop_cut_requested")
    if (stop.copy != copy or stop.boot != copy.lease.boot
            or not _u32(stop.stop_epoch) or stop.stop_epoch < copy.lease.run_epoch
            or not _seq(stop.requested_at) or not _seq(stop.at) or stop.requested_at > stop.at):
        return no("stop_scope_mismatch")
    if (inventory is None or inventory.cut != stop or inventory.origin is not Origin.PLATFORM_MONITOR
            or not _label(inventory.ref)):
        return no("no_qualified_writer_inventory")
    members = inventory.members
    if any(not _label(m.generation) for m in members):
        return no("device_generation_unknown")
    if len(set(members)) != len(members) or not any(m.writer == copy.lease.writer for m in members):
        return no("inconsistent_writer_inventory")
    launch_member = WriterGeneration(copy.lease.writer, copy_finding.launch_generation)
    if copy_finding.launch_generation is not None and launch_member not in members:
        return no("inventory_omits_observed_launch_generation")

    by_member = {}
    for w in witnesses:
        if w.cut != stop or w.origin is not Origin.PLATFORM_MONITOR:
            continue
        if not _label(w.member.generation):
            return no("device_generation_unknown")
        if w.member not in members or w.member in by_member:
            return no("unexpected_or_duplicate_writer_witness")
        by_member[w.member] = w
    missing = tuple(m for m in members if m not in by_member)
    if missing:
        return no("missing_physical_writer_witness", missing=missing)
    for w in by_member.values():
        marks = w.gate_closed, w.engine_idle, w.fabric_visible
        if (not all(_seq(m.seq) and _label(m.ref) for m in marks)
                or not _seq(w.gate_held_through)
                or not (stop.requested_at <= w.gate_closed.seq < w.engine_idle.seq
                        < w.fabric_visible.seq <= stop.at <= w.gate_held_through)):
            return no("gate_idle_fabric_order_or_coverage_missing")
        if (w.member == launch_member and copy_finding.state is CopyState.IN_FLIGHT
                and w.engine_idle.seq <= copy_finding.at <= stop.at):
            return no("active_sample_conflicts_with_platform_idle")
    return PhysicalFinding(PhysicalState.WITNESSED_AT_CUT,
                           ("independent_writer_evidence_covers_cut",), cut=stop)


def check(copy: Copy, guard: GuardTrace | None = None, *,
          latches: tuple[Latch, ...] = (), visibility: tuple[Visibility, ...] = (),
          stop: StopCut | None = None, inventory: Inventory | None = None,
          witnesses: tuple[PhysicalWitness, ...] = ()) -> Report:
    """Correlate a complete evidence set/prefix; no side effects or permissions."""
    if not _selected(copy):
        return Report(CopyFinding(CopyState.UNKNOWN, ("outside_selected_nonempty_path",)),
                      PhysicalFinding(PhysicalState.UNKNOWN, ("unsupported_copy_scope",)))
    c = _copy_finding(copy, guard, latches, visibility)
    return Report(c, _physical_finding(copy, c, stop, inventory, witnesses))
