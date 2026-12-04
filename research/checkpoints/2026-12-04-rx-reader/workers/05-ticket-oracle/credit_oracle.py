"""Check the credit/ticket projection of one phase-matching RV32 primary.

Pass Primary parameters and one Ticket per primary ordinal, in order (including
empty and stale rows). Their count, raw words, and resolved base/port bindings
come from the fixture, not the trace under test. Bindings are fixed during this
call. The primary ticket count is len(tickets).

Observed events are (op, byte_address, width_in_bytes, unsigned_value), where
op is 'store' (RAM), 'load' (block link, value read), or 'mmio' (ticket ACK).
Supply the complete ordered projection: ring-slot stores, credit index and
optional credit stats stores, block link reads, address-generation invalidation,
ticket ACKs, and the primary index store. Retain unexpected accesses in this
projection, not just matches to the fixture. Do not reconstruct events from
snapshots. Other accesses (including primary phase/ACK, readiness and record
processing) are outside this contract. Nothing here observes a device.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

Event = tuple[str, int, int, int]
U32 = 0xFFFFFFFF
CREDIT_INDEX = 0x3E901F40
PRIMARY_INDEX = 0x3E901FD4
CREDIT_SLOTS = 0x2000
PRIMARY_SLOTS = 0x600


@dataclass(frozen=True)
class Primary:
    selector: int                  # decoded 12-bit selector
    first_ticket: int              # decoded 12-bit first ticket
    address_base: int              # special base, or station root[selector >> 3]
    ticket_ack_port: int           # bound MMIO address, not the pointer cell
    credit_origin: int             # raw subtraction base
    credit_ring: int               # base of the halfword list
    credit_index: int              # initial list cursor
    primary_index: int             # initial primary cursor
    credit_stats: tuple[int, int] | None = None  # (nonzero stats base, initial +0x40 value)


@dataclass(frozen=True)
class Ticket:
    count: int | None               # 0 = valid empty; None = stale after any retry
    blocks: tuple[int, ...] = ()   # one raw word per consumed block, in link order
    end_link: int | None = None    # unused link word after a last full block
    # None leaves only that word's value unchecked, never the read itself.


class TraceMismatch(AssertionError):
    """First wrong, missing, or extra event in the supplied projection."""


def _uint(name: str, value: int, limit: int = U32) -> int:
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError(f"{name} must be an integer in [0, {limit:#x}]")
    return value


def _geometry(p: Primary, tickets: Sequence[Ticket]) -> list[tuple[int, int]]:
    _uint("selector", p.selector, 0xFFF)
    _uint("first_ticket", p.first_ticket, 0xFFF)
    _uint("ticket count", len(tickets), 0x1FFF)
    _uint("credit_index", p.credit_index, CREDIT_SLOTS - 1)
    _uint("primary_index", p.primary_index, PRIMARY_SLOTS - 1)
    for field in ("address_base", "ticket_ack_port", "credit_origin", "credit_ring"):
        _uint(field, getattr(p, field))
    if p.credit_stats is not None:
        base, initial = p.credit_stats
        if not _uint("credit_stats base", base):
            raise ValueError("use None for disabled credit stats")
        _uint("credit_stats initial", initial)

    sizes = []
    for i, t in enumerate(tickets, 1):
        n = 0 if t.count is None else _uint(f"ticket {i} record count", t.count, 0x7FF)
        full, tail = divmod(n, 5)
        if len(t.blocks) != full + bool(tail):
            raise ValueError(f"ticket {i}: wrong number of consumed block words")
        for raw in t.blocks:
            _uint(f"ticket {i} raw block", raw)
        if t.end_link is not None:
            _uint(f"ticket {i} end_link", t.end_link)
            if not full or tail:
                raise ValueError(f"ticket {i}: end_link requires a last full block")
        sizes.append((full, tail))
    return sizes


def check_trace(p: Primary, tickets: Sequence[Ticket], observed: Iterable[Event]) -> None:
    """Return None on an exact match; raise TraceMismatch or fixture ValueError."""
    geometry = _geometry(p, tickets)
    rows = iter(observed)
    missing = object()
    event_no = posted = 0

    def expect(op: str, addr: int, width: int, value: int | None, why: str) -> None:
        nonlocal event_no
        got = next(rows, missing)
        want = (op, addr, width, value)
        if got is missing:
            raise TraceMismatch(f"event {event_no} ({why}): missing {want!r}")
        if (not isinstance(got, (tuple, list)) or len(got) != 4
                or tuple(got[:3]) != want[:3]
                or any(type(x) is not int for x in got[1:])
                or not 0 <= got[3] < (1 << (8 * width))
                or (value is not None and got[3] != value)):
            raise TraceMismatch(f"event {event_no} ({why}): expected {want!r}, got {got!r}")
        event_no += 1

    def post(raw: int, why: str) -> None:
        # s1 c62a-c65c / c444-c470: sub, srli, sh slot, sh index, optional sw.
        # An occurrence advances the cursor even if its token has appeared before.
        nonlocal posted
        cursor = p.credit_index + posted
        posted += 1
        token = (((raw - p.credit_origin) & U32) >> 7) & 0xFFFF
        slot_addr = (p.credit_ring + 2 * (cursor % CREDIT_SLOTS)) & U32
        expect("store", slot_addr, 2, token, why + " credit slot")
        expect("store", CREDIT_INDEX, 2, (cursor + 1) % CREDIT_SLOTS, why + " credit index")
        if p.credit_stats is not None:
            base, initial = p.credit_stats
            expect("store", (base + 0x40) & U32, 4, (initial + posted) & U32, why + " credit stats")

    def ack(serial: int, why: str) -> None:
        expect("mmio", p.ticket_ack_port, 4, (serial << 16) | p.selector, why)

    # s1 c33e-c38e / c508-c51a: 12-bit serial, 10-bit row, optional station bank.
    bank = 0 if p.selector == 0x400 else (p.selector & 7) << 10
    for i, (t, (full, tail)) in enumerate(zip(tickets, geometry), 1):
        serial = (p.first_ticket + i - 1) & 0xFFF
        why = f"ticket {i} ({serial:#05x})"
        for j in range(full):
            raw = t.blocks[j]
            block = f"{why} full block {j + 1}"
            post(raw, block)
            # c800-c80e forms the control alias. c65e loads before c66e tests
            # remaining records, so a last full block still reads its link.
            link = ((raw & 0x3FFFFFFF) | 0x40000000) + 0x78
            next_raw = t.blocks[j + 1] if j + 1 < len(t.blocks) else t.end_link
            expect("load", link, 4, next_raw, block + " link")

        # c3ec / c67e invalidate; c3f0-c412 count all ordinals; c414 gates tail.
        row = bank | (serial & 0x3FF)
        expect("store", (p.address_base + 8 * row + 7) & U32, 1, 0xFF, why + " invalidate")
        if i % 4 == 0:
            ack(serial, why + " every-four ACK")
        if tail:
            post(t.blocks[full], why + " tail")

    # s1 c484-c4a8: the residual ACK is outside the loop, after the last tail.
    if len(tickets) % 4:
        ack((p.first_ticket + len(tickets) - 1) & 0xFFF, "residual ACK")
    expect("store", PRIMARY_INDEX, 4, (p.primary_index + 1) % PRIMARY_SLOTS, "primary index")
    extra = next(rows, missing)
    if extra is not missing:
        raise TraceMismatch(f"event {event_no}: unexpected extra event {extra!r}")
