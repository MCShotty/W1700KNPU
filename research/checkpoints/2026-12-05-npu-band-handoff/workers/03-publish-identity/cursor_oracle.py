"""Typed architectural oracle for the isolated band-cursor writer."""
from dataclasses import dataclass
from typing import Literal, NewType, Protocol

U16 = NewType("U16", int)
U32 = NewType("U32", int)
MASK32 = 0xFFFFFFFF

# Full a0 selects a pair of SRAM cells, not a fixed destination register.
BANKS = (
    (0x3E904700, 0x3E903978),
    (0x3E9046FC, 0x3E9021F4),
)


class CursorReads(Protocol):
    def read_u32(self, address: int) -> U32: ...
    def read_u16(self, address: int) -> U16: ...


@dataclass(frozen=True)
class Access:
    op: Literal["read", "write"]
    address: int
    width: int  # bytes
    value: int  # unsigned


@dataclass(frozen=True)
class Prediction:
    post_a0: U32  # architectural residue, not a C result or a status
    accesses: tuple[Access, ...]


def predict(memory: CursorReads, a0: U32, _a1: U32) -> Prediction:
    """Predict ordered accesses from pre-call state; do not perform the store.

    The inputs are RV32 register words. For a supported band, the caller of
    this model supplies a well-formed pointer and an unsigned cursor cell.
    """
    if not 0 <= a0 <= MASK32:
        raise ValueError("a0 must be an unsigned RV32 word")
    if a0 not in (0, 1):
        return Prediction(a0, ())
    slot, cursor_cell = BANKS[a0]
    base = memory.read_u32(slot)
    cursor = memory.read_u16(cursor_cell)
    return Prediction(a0, (
        Access("read", slot, 4, base),
        Access("read", cursor_cell, 2, cursor),
        Access("write", (base + 8) & MASK32, 4, U32(cursor)),
    ))
