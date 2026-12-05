"""Model completed, serialized W25 CPU-owned PUT and POP calls."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace

_U16 = 0xFFFF
_U32 = 0xFFFFFFFF


def _unsigned(name: str, value: int, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"{name} must be an integer in [0, {maximum}]")
    return value


def _inc32(value: int) -> int:
    return (value + 1) & _U32


@dataclass(frozen=True)
class Stats:
    """Optional context words at +0x4c, +0x50, and +0x54."""

    puts: int = 0
    pops: int = 0
    empties: int = 0

    def __post_init__(self) -> None:
        _unsigned("stats.puts", self.puts, _U32)
        _unsigned("stats.pops", self.pops, _U32)
        _unsigned("stats.empties", self.empties, _U32)


@dataclass(frozen=True)
class PopResult:
    """The loaded halfword's bits, or None if POP took the empty branch."""

    raw_id: int | None

    @property
    def empty(self) -> bool:
        return self.raw_id is None

    @property
    def value(self) -> int:
        """Native signed integer. Both empty and a loaded 0xffff give -1."""
        raw = self.raw_id
        if raw is None:
            return -1
        return raw - 0x10000 if raw & 0x8000 else raw


class W25Queue:
    """One shared ring, with calls scheduled one at a time by the caller.

    The live pool consists of the readable arc and one held-back slot.
    ``owners`` maps initial CPU-owned raw IDs to their harts. All live and
    CPU-owned IDs must be distinct; stale cells have no ownership meaning.
    """

    def __init__(
        self,
        table: Iterable[int],
        *,
        producer: int,
        consumer: int,
        harts: Iterable[int] = (0,),
        owners: Mapping[int, int] | None = None,
        put_total: int = 0,
        pop_total: int = 0,
        stats: Stats | None = None,
    ) -> None:
        self._table = list(table)
        if not 1 <= self.limit <= _U16 + 1:
            raise ValueError("table length must be in [1, 65536]")
        for raw in self._table:
            _unsigned("table halfword", raw, _U16)
        self._producer = _unsigned("producer", producer, self.limit - 1)
        self._consumer = _unsigned("consumer", consumer, self.limit - 1)

        hart_ids = tuple(harts)
        if not hart_ids or any(type(h) is not int or h < 0 for h in hart_ids):
            raise ValueError("supply one or more nonnegative integer hart IDs")
        self._harts = frozenset(hart_ids)
        if len(self._harts) != len(hart_ids):
            raise ValueError("hart IDs must be distinct")
        self._owners = {} if owners is None else dict(owners)
        for raw, hart in self._owners.items():
            _unsigned("owned ID", raw, _U16)
            self._require_hart(hart)
        resident = self.readable_ids + (self.held_back_id,)
        if len(set(resident)) != len(resident) or any(x in self._owners for x in resident):
            raise ValueError("resident IDs must be unique and disjoint from CPU-owned IDs")

        self._put_total = _unsigned("put_total", put_total, _U32)
        self._pop_total = _unsigned("pop_total", pop_total, _U32)
        if stats is not None and not isinstance(stats, Stats):
            raise ValueError("stats must be None or a Stats value")
        self._stats = stats

    def _require_hart(self, hart: int) -> None:
        if type(hart) is not int or hart not in self._harts:
            raise ValueError("hart not in this fixture")

    def _advance(self, index: int) -> int:
        # Both bodies truncate first, then compare with the limit word.
        nxt = (index + 1) & _U16
        return 0 if nxt == self.limit else nxt

    @property
    def limit(self) -> int:
        return len(self._table)

    @property
    def capacity(self) -> int:
        """Maximum readable depth; one resident slot is always held back."""
        return self.limit - 1

    @property
    def cursors(self) -> tuple[int, int]:
        """(producer, consumer), both slot indices."""
        return self._producer, self._consumer

    @property
    def table(self) -> tuple[int, ...]:
        return tuple(self._table)

    @property
    def owners(self) -> dict[int, int]:
        return self._owners.copy()

    @property
    def totals(self) -> tuple[int, int]:
        """(PUT completions, successful POPs); neither is the readable depth."""
        return self._put_total, self._pop_total

    @property
    def stats(self) -> Stats | None:
        return self._stats

    @property
    def held_back_slot(self) -> int:
        # This is the C that would satisfy next(C) == P.
        return (self._producer - 1) % self.limit

    @property
    def held_back_id(self) -> int:
        return self._table[self.held_back_slot]

    @property
    def depth(self) -> int:
        return (self.held_back_slot - self._consumer) % self.limit

    @property
    def readable_ids(self) -> tuple[int, ...]:
        c, n = self._consumer, self.limit
        return tuple(self._table[(c + i) % n] for i in range(self.depth))

    @property
    def empty(self) -> bool:
        return self._advance(self._consumer) == self._producer

    @property
    def full(self) -> bool:
        return self._producer == self._consumer

    def put(self, hart: int, value: int) -> None:
        """Return an owned ID into old P; advance P to expose the prior H."""
        self._require_hart(hart)
        if type(value) is not int:
            raise ValueError("PUT input must be an integer")
        raw = value & _U16
        if self._owners.get(raw) != hart:
            raise ValueError("PUT requires CPU ownership by the calling hart")
        if self.full:
            raise ValueError("PUT has no spare insertion slot")

        p = self._producer
        self._table[p] = raw
        self._put_total = _inc32(self._put_total)
        self._producer = self._advance(p)
        if self._stats is not None:
            self._stats = replace(self._stats, puts=_inc32(self._stats.puts))
        del self._owners[raw]

    def pop(self, hart: int) -> PopResult:
        """Read old C only when advanced C differs from P, then transfer it."""
        self._require_hart(hart)
        c = self._consumer
        nxt = self._advance(c)
        if nxt == self._producer:
            if self._stats is not None:
                self._stats = replace(self._stats, empties=_inc32(self._stats.empties))
            return PopResult(None)

        self._pop_total = _inc32(self._pop_total)
        if self._stats is not None:
            self._stats = replace(self._stats, pops=_inc32(self._stats.pops))
        raw = self._table[c]
        self._consumer = nxt
        self._owners[raw] = hart
        return PopResult(raw)
