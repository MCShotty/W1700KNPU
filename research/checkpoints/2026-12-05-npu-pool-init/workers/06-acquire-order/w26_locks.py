"""Check a single offline, retired-instruction history of native 0x84004e1c.

No execution, capture, memory mapping, or device I/O. A cut is an observation
about a prefix from public entry, never a token to resume or reset anything.
"""
from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Iterator

REINIT = 0x84004E1C
ACQUIRE, RELEASE, HART_ID = 0x840064B4, 0x8400651C, 0x84004212
STATUS_LOAD, RELEASE_STORE = 0x840064F4, 0x84006554
A, B = 0x3E901BA8, 0x3E901B9C
GP = 0x3E9013A8  # s6:15, s7:14; s2 supplies the offsets
TABLE_PTR, CURSOR_GP, CURSOR_GLOBAL = GP + 0x7E0, GP + 0x7D8, 0x3E901BA4
TABLE_ENTRIES = 0x4000
MAX_RETIRED = 4 * TABLE_ENTRIES + 23 + 2 * (35 + 2) + 2 * (26 + 2)

# Instruction-derived CPU-view address arithmetic only (s3, s4).
_STATUS_BASE, _REQUEST_BASE, _RELEASE_BASE = 0x1EC03000, 0x1EC03180, 0x1EC03200
_FILL = 0x84004E42
_ACQUIRE_RET, _RELEASE_RET = 0x84006516, 0x8400655A
_U32 = 1 << 32
_EOF = object()


class HistoryError(ValueError):
    """Invalid fixture metadata, retired instruction, or endpoint."""


class Mode(Enum):
    READ = "r"
    WRITE = "w"


class Boundary(Enum):
    BEFORE_STATUS_A = "before_status_a"
    BEFORE_STATUS_B = "before_status_b"
    BEFORE_RELEASE_A = "before_release_a"
    BEFORE_RELEASE_B = "before_release_b"
    CALLER_RETURN = "caller_return"


@dataclass(frozen=True, slots=True)
class Fixture:
    """Metadata for an already-initialized, pre-use, CPU-owned fixture."""

    table: int
    descriptor_a_word: int
    descriptor_b_word: int
    hart: int
    entry_sp: int
    caller_pc: int
    entry_s0: int


@dataclass(frozen=True, slots=True)
class Access:
    mode: Mode
    address: int
    width: int  # bytes
    value: int  # unsigned, in the access width


@dataclass(frozen=True, slots=True)
class Registers:
    """Pre-instruction snapshot; scratch registers can be absent where unused."""

    ra: int
    sp: int
    gp: int
    s0: int
    a0: int | None = None
    a4: int | None = None
    a5: int | None = None


@dataclass(frozen=True, slots=True)
class Instruction:
    pc: int
    word: int  # zero-extended fetched instruction, including compressed words
    accesses: tuple[Access, ...] = ()  # all data effects, including stack accesses
    before: Registers | None = None


@dataclass(frozen=True, slots=True)
class Endpoint:
    pc: int  # next, not retired; the PC is also required for a completed history
    before: Registers


@dataclass(frozen=True, slots=True)
class Validation:
    boundary: Boundary
    next_pc: int
    retired: int
    acquire_returns: int
    table_stores: int
    release_stores: int
    release_returns: int


# Inferred RV32/C words from the s2-s5 disassemblies, not a binary input.
# The accepted acquire path ends at 6516; 6518/651a aren't in this grammar.
def _native_words() -> dict[int, int]:
    words = {}
    for pc, text in (
        (REINIT, """
            1141 ba8fd517 d8a50513 c606 68c010ef ba8fd517 d7050513 680010ef
            7e018793 4398 6691 4781 00f71023 0785 0709 fed79ce3
            ba8fd517 d5a50513 ba8fd797 d4079723 7c019c23 6ba010ef
            40b2 ba8fd517 d3450513 0141 6aa0106f
        """),
        (ACQUIRE, """
            1141 c422 c606 842a d57fd0ef 4014 65c1 6805 1ec037b7 15fd 068a
            00851613 00a51713 c0080813 07c6f693 8e6d 01077733 18078593 04066613
            8dd5 8f55 8f5d c190 431c 00f79713 00075f63 87a1 0ff7f793 40a78533
            00a03533 40a00533 40b2 4422 0141 8082
        """),
        (RELEASE, """
            1141 c422 c606 842a ceffd0ef 401c 6685 00a51713 078a c0068693 8f75
            07c7f793 8fd9 6741 177d 0522 8d79 1ec03737 40b2 4422 20070713
            8fd9 c388 4501 0141 8082
        """),
        (HART_ID, "f1402573 8082"),
    ):
        for token in text.split():
            word = int(token, 16)
            words[pc] = word
            pc += _size(word)
    return words


def _size(word: int) -> int:
    return 4 if word & 3 == 3 else 2


_WORDS = _native_words()


def _u32(value: object) -> bool:
    return type(value) is int and 0 <= value < _U32


def _check_fixture(f: Fixture) -> None:
    if not isinstance(f, Fixture) or not all(_u32(n) for n in (
        f.table, f.descriptor_a_word, f.descriptor_b_word, f.hart,
        f.entry_sp, f.caller_pc, f.entry_s0,
    )):
        raise HistoryError("expected Fixture with unsigned RV32 fields")
    if f.hart > 0xFF:
        raise HistoryError("normal owner byte must match the full hart value")
    if (f.descriptor_a_word & 31) == (f.descriptor_b_word & 31):
        raise HistoryError("fixture must select distinct A/B slots")
    if not f.table or f.table & 1 or f.table + 2 * TABLE_ENTRIES > _U32:
        raise HistoryError("table must be non-null, aligned, and non-wrapping")
    if f.entry_sp <= 32 or f.entry_sp & 15 or not f.caller_pc or f.caller_pc & 1:
        raise HistoryError("invalid entry stack or caller continuation alignment")
    spans = (
        ("table", f.table, f.table + 2 * TABLE_ENTRIES),
        ("stack frames", f.entry_sp - 32, f.entry_sp),
        ("caller continuation", f.caller_pc, f.caller_pc + 2),
        ("native code neighborhood", HART_ID, _RELEASE_RET + 2),
        ("named globals", CURSOR_GP, A + 4),
        ("CPU-view synchronization window", _STATUS_BASE, _STATUS_BASE + 0x1000),
    )
    for i, (name, lo, hi) in enumerate(spans):
        for other, start, end in spans[:i]:
            if lo < end and start < hi:
                raise HistoryError(f"fixture overlaps {name} with {other}")


def _read(address: int, value: int) -> Access:
    return Access(Mode.READ, address, 4, value)


def _write(address: int, value: int, width: int = 4) -> Access:
    return Access(Mode.WRITE, address, width, value)


def _regs(f: Fixture, ra: int, sp: int, *, s0: int | None = None,
          a0: int | None = None, a4: int | None = None,
          a5: int | None = None) -> Registers:
    return Registers(ra, sp, GP, f.entry_s0 if s0 is None else s0, a0, a4, a5)


@dataclass(frozen=True, slots=True)
class _Status:
    address: int  # no expected/supplied readback word


@dataclass(frozen=True, slots=True)
class _At:
    pc: int
    effect: Access | _Status | None = None
    regs: Registers | None = None
    cut: Boundary | None = None


def _span(first: int, end: int, *special: _At) -> Iterator[_At]:
    by_pc = {row.pc: row for row in special}
    while first < end:
        yield by_pc.get(first) or _At(first)
        first += _size(_WORDS[first])


def _helper_head(f: Fixture, entry: int, desc: int, link: int,
                 parent_sp: int) -> Iterator[_At]:
    # A real helper frame, then the real nested CSR call and its return.
    sp, inner_link = parent_sp - 16, entry + 12
    yield from _span(entry, inner_link,
                     _At(entry, regs=_regs(f, link, parent_sp, a0=desc)),
                     _At(entry + 2, _write(sp + 8, f.entry_s0)),
                     _At(entry + 4, _write(sp + 12, link)),
                     _At(entry + 8, regs=_regs(f, link, sp, s0=desc, a0=desc)))
    yield _At(HART_ID, regs=_regs(f, inner_link, sp, s0=desc, a0=desc))
    yield _At(HART_ID + 4, regs=_regs(f, inner_link, sp, s0=desc, a0=f.hart))


def _acquire(f: Fixture, desc: int, word: int, link: int,
             cut: Boundary) -> Iterator[_At]:
    parent_sp = f.entry_sp - 16
    sp, inner_link = parent_sp - 16, 0x840064C0
    lane, bank, tag = (word & 31) << 2, (f.hart & 3) << 10, f.hart << 8
    status = _STATUS_BASE | bank | lane
    yield from _helper_head(f, ACQUIRE, desc, link, parent_sp)
    yield from _span(inner_link, _ACQUIRE_RET + 2,
                     _At(inner_link, _read(desc, word),
                         _regs(f, inner_link, sp, s0=desc, a0=f.hart)),
                     _At(0x840064F2, _write(_REQUEST_BASE | lane, tag | 0x40)),
                     _At(STATUS_LOAD, _Status(status),
                         _regs(f, inner_link, sp, s0=desc, a0=f.hart, a4=status), cut),
                     _At(0x84006510, _read(sp + 12, link)),
                     _At(0x84006512, _read(sp + 8, f.entry_s0)),
                     _At(_ACQUIRE_RET, regs=_regs(f, link, parent_sp, a0=0)))


def _release(f: Fixture, desc: int, word: int, link: int,
             parent_sp: int, cut: Boundary) -> Iterator[_At]:
    sp, inner_link = parent_sp - 16, 0x84006528
    address = _RELEASE_BASE | ((word & 31) << 2) | ((f.hart & 3) << 10)
    tag = f.hart << 8
    yield from _helper_head(f, RELEASE, desc, link, parent_sp)
    yield from _span(inner_link, _RELEASE_RET + 2,
                     _At(inner_link, _read(desc, word),
                         _regs(f, inner_link, sp, s0=desc, a0=f.hart)),
                     _At(0x8400654A, _read(sp + 12, link)),
                     _At(0x8400654C, _read(sp + 8, f.entry_s0)),
                     _At(RELEASE_STORE, _write(address, tag),
                         _regs(f, link, sp, a0=tag, a5=address), cut),
                     _At(_RELEASE_RET, regs=_regs(f, link, parent_sp, a0=0)))


def _schedule(f: Fixture) -> Iterator[_At]:
    link, sp = f.caller_pc, f.entry_sp - 16
    after_a, after_b, after_rel_a = 0x84004E2C, 0x84004E38, 0x84004E66
    yield from _span(REINIT, after_a,
                     _At(REINIT, regs=_regs(f, link, f.entry_sp)),
                     _At(0x84004E26, _write(sp + 12, link)),
                     _At(0x84004E28, regs=_regs(f, link, sp, a0=A)))
    yield from _acquire(f, A, f.descriptor_a_word, after_a, Boundary.BEFORE_STATUS_A)
    yield from _span(after_a, after_b,
                     _At(after_a, regs=_regs(f, after_a, sp, a0=0)),
                     _At(0x84004E34, regs=_regs(f, after_a, sp, a0=B)))
    yield from _acquire(f, B, f.descriptor_b_word, after_b, Boundary.BEFORE_STATUS_B)
    yield from _span(after_b, _FILL,
                     _At(after_b, regs=_regs(f, after_b, sp, a0=0)),
                     _At(0x84004E3C, _read(TABLE_PTR, f.table)))
    loop_suffix = (_At(0x84004E46), _At(0x84004E48), _At(0x84004E4A))
    for index in range(TABLE_ENTRIES):
        yield _At(_FILL, _write(f.table + 2 * index, index, 2))
        yield from loop_suffix
    yield from _span(0x84004E4E, after_rel_a,
                     _At(0x84004E5A, _write(CURSOR_GLOBAL, 0, 2)),
                     _At(0x84004E5E, _write(CURSOR_GP, 0, 2)),
                     _At(0x84004E62, regs=_regs(f, after_b, sp, a0=A)))
    yield from _release(f, A, f.descriptor_a_word, after_rel_a, sp, Boundary.BEFORE_RELEASE_A)
    yield from _span(after_rel_a, 0x84004E76,
                     _At(after_rel_a, _read(sp + 12, link),
                         _regs(f, after_rel_a, sp, a0=0)),
                     _At(0x84004E72, regs=_regs(f, link, f.entry_sp, a0=B)))
    yield from _release(f, B, f.descriptor_b_word, link, f.entry_sp, Boundary.BEFORE_RELEASE_B)


def _check_regs(got: Registers | None, want: Registers | None) -> None:
    if got is None and want is None:
        return
    if not isinstance(got, Registers):
        raise HistoryError("missing or invalid register snapshot")
    for name in ("ra", "sp", "gp", "s0", "a0", "a4", "a5"):
        value = getattr(got, name)
        if not (value is None and name in ("a0", "a4", "a5")) and not _u32(value):
            raise HistoryError(f"invalid register {name}")
        if want is not None:
            expected = getattr(want, name)
            if expected is not None and expected != value:
                raise HistoryError(f"register {name}: expected {expected:#x}, got {value!r}")


def _check_instruction(got: object, step: _At, hart: int) -> None:
    if not isinstance(got, Instruction) or not _u32(got.pc) or not _u32(got.word):
        raise HistoryError("expected typed Instruction with RV32 PC and word")
    if got.pc != step.pc:
        raise HistoryError(f"unexpected retired PC {got.pc:#010x}")
    if got.word != _WORDS[step.pc]:
        raise HistoryError(f"expected native word {_WORDS[step.pc]:#x}, got {got.word:#x}")
    _check_regs(got.before, step.regs)
    effect = step.effect
    if type(got.accesses) is not tuple or len(got.accesses) != int(effect is not None):
        raise HistoryError("wrong data access count for this instruction")
    if effect is None:
        return
    seen = got.accesses[0]
    if not (isinstance(seen, Access) and isinstance(seen.mode, Mode) and
            type(seen.width) is int and seen.width in (2, 4) and
            _u32(seen.address) and _u32(seen.value) and seen.value < 1 << (8 * seen.width)):
        raise HistoryError("invalid typed data access")
    if isinstance(effect, _Status):
        if seen.mode is not Mode.READ or seen.address != effect.address or seen.width != 4:
            raise HistoryError("wrong status load address, direction, or width")
        if not (seen.value & 0x10000) or ((seen.value >> 8) & 0xFF) != hart:
            raise HistoryError("status is not normal and matching")
    elif seen != effect:
        raise HistoryError(f"wrong data access: expected {effect!r}, got {seen!r}")


def validate_history(fixture: Fixture, retired: Iterable[Instruction], end: Endpoint,
                     *, expected: Boundary | None = None) -> Validation:
    """Match one whole history or one exact passive prefix from public entry.

    `end` is an observed next-PC snapshot, separate from retired instructions.
    `expected`, if set, requires the recognized boundary to match. At most
    MAX_RETIRED + 1 records are pulled; no restart or resume state is returned.
    """
    _check_fixture(fixture)
    if not isinstance(end, Endpoint) or not _u32(end.pc):
        raise HistoryError("expected an Endpoint with an RV32 next PC")
    if expected is not None and not isinstance(expected, Boundary):
        raise HistoryError("expected boundary must be a Boundary")
    try:
        source = iter(retired)
    except TypeError as exc:
        raise HistoryError("retired must be an iterable of Instruction") from exc
    count = acquired = stores = released = release_returns = 0

    def finish(boundary: Boundary, pc: int, regs: Registers | None) -> Validation:
        if end.pc != pc:
            raise HistoryError(f"after {count} retired: expected next PC {pc:#010x}, got {end.pc:#010x}")
        if expected is not None and expected is not boundary:
            raise HistoryError(f"wrong boundary: expected {expected.value}, got {boundary.value}")
        _check_regs(end.before, regs)
        return Validation(boundary, pc, count, acquired, stores, released, release_returns)

    for step in _schedule(fixture):
        got = next(source, _EOF)
        if got is _EOF:
            if step.cut is None:
                raise HistoryError(f"truncated outside a supported cut at {step.pc:#010x}")
            return finish(step.cut, step.pc, step.regs)
        try:
            _check_instruction(got, step, fixture.hart)
        except HistoryError as exc:
            raise HistoryError(f"retired[{count}] at expected {step.pc:#010x}: {exc}") from None
        count += 1
        acquired += step.pc == _ACQUIRE_RET
        stores += step.pc == _FILL
        released += step.pc == RELEASE_STORE
        release_returns += step.pc == _RELEASE_RET

    if next(source, _EOF) is not _EOF:
        raise HistoryError("trailing instruction after native tail return")
    return finish(Boundary.CALLER_RETURN, fixture.caller_pc,
                  _regs(fixture, fixture.caller_pc, fixture.entry_sp, a0=0))
