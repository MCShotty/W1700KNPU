"""Validate already captured records for one ordinary W25 invocation.

Actions and samples are input evidence, not instructions to a runner.
"""

from dataclasses import dataclass
from typing import Iterable, Optional, Union

PUBLIC_ENTRY = 0x84004B96
DESCRIPTOR = 0x3E901BC4
TOTAL_ADDR = 0x3E901BB0
_DATA_WRITES = ("table_store", "counter", "cursor_store", "stats")


class PrefixError(ValueError):
    """The fixture or an observation is inconsistent with the prefix contract."""


@dataclass(frozen=True)
class Fixture:
    hart: int
    return_pc: int
    a0: int
    gp: int
    table: int
    limit: int
    cursor: int
    slot: int  # initial halfword at table + 2 * cursor
    total: int
    stats_ctx: int = 0
    stats: Optional[int] = None  # initial word at stats_ctx + 0x4c, if present


@dataclass(frozen=True)
class Action:
    label: str
    args: tuple = ()  # see the semantic record schema in README.md


@dataclass(frozen=True)
class Sample:
    """Passive observation of one tracked cell at this cut, not a guest load."""
    address: int
    width: int  # bytes
    value: int


@dataclass(frozen=True)
class Prefix:
    actions: tuple[Action, ...]
    next_label: Optional[str]  # grammar only; None at either terminal cut

    @property
    def writes(self) -> tuple[Action, ...]:
        """Recorded bookkeeping and tail release stores, including same-value stores."""
        return tuple(a for a in self.actions
                     if a.label in _DATA_WRITES or a.label == "tail_release_store")

    @property
    def stopped_at_status(self) -> bool:
        return bool(self.actions and self.actions[-1].label == "status_pending")

    @property
    def returned(self) -> bool:
        return bool(self.actions and self.actions[-1].label == "caller_return")


def _uint(value, bits):
    return type(value) is int and 0 <= value < (1 << bits)


def _contract(f):
    for name in ("hart", "return_pc", "a0", "gp", "table", "limit", "total", "stats_ctx"):
        if not _uint(getattr(f, name), 32):
            raise PrefixError(f"fixture {name} is not a u32")
    for name in ("cursor", "slot"):
        if not _uint(getattr(f, name), 16):
            raise PrefixError(f"fixture {name} is not a u16")
    if f.cursor >= f.limit or f.return_pc & 1:
        raise PrefixError("fixture needs an in-range cursor and an aligned continuation")
    if f.stats_ctx:
        if not _uint(f.stats, 32):
            raise PrefixError("non-null stats context needs an initial u32 count")
    elif f.stats is not None:
        raise PrefixError("null stats context must not have a count")

    inc16 = (f.cursor + 1) & 0xFFFF
    cursor = 0 if inc16 == f.limit else inc16
    cells = [
        ("table_store", f.table + 2 * f.cursor, 2, f.slot, f.a0 & 0xFFFF),
        ("counter", TOTAL_ADDR, 4, f.total, (f.total + 1) & 0xFFFFFFFF),
        ("cursor_store", f.gp + 0x7EC, 2, f.cursor, cursor),
    ]
    if f.stats_ctx:
        cells.append(("stats", f.stats_ctx + 0x4C, 4, f.stats, (f.stats + 1) & 0xFFFFFFFF))

    expected = [
        Action("caller_entry", (PUBLIC_ENTRY, f.return_pc, f.hart)),
        Action("acquire_request", (DESCRIPTOR,)),
        Action("status_retired", (f.hart, True)),
    ]
    memory = {}
    for label, address, width, old, new in cells:
        if address % width or address + width > (1 << 32):
            raise PrefixError(f"fixture {label} cell is unaligned or outside RV32")
        if any(address < a + w and a < address + width for a, w in memory):
            raise PrefixError(f"fixture {label} cell overlaps another tracked cell")
        memory[address, width] = old
        expected.append(Action(label, (address, width, new)))
    expected.extend((Action("tail_release_store", (DESCRIPTOR,)),
                     Action("caller_return", (f.return_pc,))))
    return expected, memory


def _same_args(got, want):
    # In particular, the status match assertion is a bool, not a raw status word.
    return (type(got) is tuple and len(got) == len(want)
            and all(type(g) is type(w) and g == w for g, w in zip(got, want)))


def verify_prefix(fixture: Fixture, records: Iterable[Union[Action, Sample]]) -> Prefix:
    """Check a chronological prefix, or raise PrefixError on inconsistent records.

    Samples do not advance the action sequence. A status-entry stop is terminal
    for actions; passive samples of that frozen cut can still be checked.
    """
    expected, memory = _contract(fixture)
    seen = []
    stopped = False
    for i, record in enumerate(records):
        where = f"record {i}"
        if isinstance(record, Sample):
            key = (record.address, record.width)
            if any(type(v) is not int for v in (*key, record.value)) or key not in memory:
                raise PrefixError(f"{where}: sample must be an integer observation of a tracked cell")
            if record.value != memory[key]:
                raise PrefixError(f"{where}: sample disagrees with the writes seen at this cut")
            continue
        if not isinstance(record, Action) or type(record.label) is not str:
            raise PrefixError(f"{where}: expected an Action or Sample")
        if stopped or len(seen) == len(expected):
            raise PrefixError(f"{where}: action after terminal cut")

        want = expected[len(seen)]
        if record.label == "status_pending":
            if want.label != "status_retired" or not _same_args(record.args, ()):
                raise PrefixError(f"{where}: pending status must be a valueless pre-read stop after request")
            stopped = True
        else:
            if record.label != want.label or not _same_args(record.args, want.args):
                raise PrefixError(f"{where}: expected {want!r}, got {record!r}")
            if record.label in _DATA_WRITES:
                address, width, value = record.args
                memory[address, width] = value
        seen.append(record)

    next_label = None if stopped or len(seen) == len(expected) else expected[len(seen)].label
    return Prefix(tuple(seen), next_label)
