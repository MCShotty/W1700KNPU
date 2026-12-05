"""Offline W27 secondary CPU-owned return: predict and check value snapshots.

This fixture convention reserves the predecessor of producer as the held-back
resident. Equal cursors encode a full inventory, not an empty-readable one.
The convention is inferred from s1/s2 with s3 as a separate-ring reference;
this module is not a native access-order or execution verifier.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

CAPACITY = 0x4000
LEFT_GUARD = (0xA155, 0x5A3E)
RIGHT_GUARD = (0xE642, 0xF90D)
TABLE_START = len(LEFT_GUARD)  # word index in the synthetic snapshot
_MASK = CAPACITY - 1
_U32 = 1 << 32


@dataclass(frozen=True)
class Snapshot:
    """Passive descriptor; words = left guard + 16384 halfwords + right guard."""
    words: tuple[int, ...]
    producer: int
    consumer: int
    cpu_held: tuple[int, ...]
    outstanding_device: tuple[int, ...]  # must explicitly be empty
    total: int = 0
    stat: int | None = None  # None means the optional +0x18 statistic is absent


@dataclass(frozen=True)
class Inventory:
    readable: tuple[int, ...]  # ordered from consumer, not sorted by ID
    held_back: int            # ID at (producer - 1) % CAPACITY
    cpu_held: frozenset[int]


@dataclass(frozen=True)
class Prediction:
    old_slot: int
    next_u16: int  # before the native wrap, not a public return value
    after: Snapshot


def _uint(value: int, bound: int, label: str) -> None:
    if type(value) is not int or not 0 <= value < bound:
        raise ValueError(f"{label} must be an integer in [0, {bound})")


def _unique_ids(values: tuple[int, ...], label: str) -> set[int]:
    seen = set()
    for token in values:
        _uint(token, CAPACITY, label)
        if token in seen:
            raise ValueError(f"duplicate {label}: {token}")
        seen.add(token)
    return seen


def inventory(s: Snapshot) -> Inventory:
    """Validate a closed CPU-only snapshot, including a possible full post-state."""
    if type(s) is not Snapshot:
        raise ValueError("expected a passive Snapshot")
    if type(s.outstanding_device) is not tuple or s.outstanding_device:
        raise ValueError("outstanding-device inventory must be an empty tuple")
    if type(s.cpu_held) is not tuple or len(s.cpu_held) > CAPACITY:
        raise ValueError("CPU-held inventory must be a bounded tuple of IDs")
    _uint(s.producer, CAPACITY, "producer")
    _uint(s.consumer, CAPACITY, "consumer")
    _uint(s.total, _U32, "total")
    if s.stat is not None:
        _uint(s.stat, _U32, "statistic")
    words = s.words
    if type(words) is not tuple or len(words) != TABLE_START + CAPACITY + len(RIGHT_GUARD):
        raise ValueError("expected exactly 16384 table halfwords plus guards")
    for word in words:
        _uint(word, 1 << 16, "halfword")
    if words[:TABLE_START] != LEFT_GUARD or words[-len(RIGHT_GUARD):] != RIGHT_GUARD:
        raise ValueError("bad table guard")

    count = ((s.producer - s.consumer) % CAPACITY) or CAPACITY
    readable = tuple(words[TABLE_START + (s.consumer + k) % CAPACITY] for k in range(count - 1))
    held_back = words[TABLE_START + (s.producer - 1) % CAPACITY]
    resident = _unique_ids(readable + (held_back,), "resident ID")
    cpu_held = _unique_ids(s.cpu_held, "CPU-held ID")
    if not resident.isdisjoint(cpu_held):
        raise ValueError("resident ID declared CPU-held")
    if len(resident) + len(cpu_held) != CAPACITY:
        raise ValueError("inventory must account for every ID")
    # Nonresident table words are stale payload, not evidence of ownership.
    return Inventory(readable, held_back, frozenset(cpu_held))


def validate_fixture(before: Snapshot, raw_id: int) -> Inventory:
    """Reject inadmissible returns before building any predicted post-state."""
    _uint(raw_id, CAPACITY, "return ID")  # no truncation or decorated inputs
    current = inventory(before)
    if before.producer == before.consumer:
        raise ValueError("no room: all slots are resident")
    if raw_id not in current.cpu_held:
        raise ValueError("return ID is resident, not CPU-held")
    return current


def _counts(before: Snapshot) -> tuple[int, int | None]:
    return (before.total + 1) % _U32, None if before.stat is None else (before.stat + 1) % _U32


def predict_return(before: Snapshot, raw_id: int) -> Prediction:
    """Construct only the expected snapshot for one admissible producer return."""
    validate_fixture(before, raw_id)
    old = before.producer
    k = TABLE_START + old
    next_u16 = old + 1
    total, stat = _counts(before)
    after = replace(before, words=before.words[:k] + (raw_id,) + before.words[k + 1:],
                    producer=next_u16 & _MASK, total=total, stat=stat,
                    cpu_held=tuple(token for token in before.cpu_held if token != raw_id))
    return Prediction(old, next_u16, after)


def verify_return(before: Snapshot, raw_id: int, after: Snapshot) -> None:
    """Check a passive post-snapshot; a value match is not evidence of a store."""
    prior = validate_fixture(before, raw_id)
    current = inventory(after)
    k = TABLE_START + before.producer
    if (after.words[k] != raw_id or after.words[:k] != before.words[:k]
            or after.words[k + 1:] != before.words[k + 1:]):
        raise ValueError("table must be unchanged outside the selected old slot")
    if after.consumer != before.consumer or after.producer != (before.producer + 1) % CAPACITY:
        raise ValueError("incorrect cursors")
    if (after.total, after.stat) != _counts(before):
        raise ValueError("incorrect counter values")
    if (current.readable != prior.readable + (prior.held_back,)
            or current.held_back != raw_id or current.cpu_held != prior.cpu_held - {raw_id}):
        raise ValueError("incorrect inventory transition")
