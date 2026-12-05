"""Compare instruction observations from one ordinary RV32 outer invocation.

All PCs are guest virtual addresses. This module reads no files, executes no
instructions and has no notion of instruction latency. See README.md for the
trace contract, especially the separate caller-continuation observation.
"""
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from itertools import zip_longest


OUTER = "outer"
ADDRESS_END = 1 << 32


class ProfileError(ValueError):
    """Malformed code extent, observation, or out-of-scope control flow."""


def _pc(value):
    return type(value) is int and 0 <= value < ADDRESS_END and value % 2 == 0


@dataclass(frozen=True, slots=True)
class Span:
    """An executed, contiguous, half-open span in chronological order."""

    start: int
    end: int
    single: bool = False

    def __post_init__(self):
        if not (_pc(self.start) and type(self.end) is int
                and self.start < self.end <= ADDRESS_END and self.end % 2 == 0):
            raise ProfileError(f"invalid PC span {self.start!r} .. {self.end!r}")
        if self.single and self.end - self.start not in (2, 4):
            raise ProfileError("single-instruction span must have size 2 or 4")

    @classmethod
    def step(cls, pc: int, size: int) -> "Span":
        """Convert a (pc, size) hook record, checking its reported width later."""
        if not _pc(pc) or type(size) is not int:
            raise ProfileError("invalid (pc, size) hook record")
        return cls(pc, pc + size, single=True)


@dataclass(frozen=True, slots=True)
class Invocation:
    """Start at the public entry; omit caller instructions from spans."""

    spans: Iterable[Span]
    caller_link: int                  # expected caller continuation (not evidence of return)
    resumed_at: int | None = None    # observed next PC after the last span, if caller resumed


@dataclass(frozen=True, slots=True)
class Region:
    """An exact executable byte slice, with a logical role and optional entry."""

    role: str
    start: int
    code: bytes
    entry: bool = True

    def __post_init__(self):
        if not isinstance(self.role, str) or not self.role:
            raise ProfileError("region needs a nonempty role")
        if not _pc(self.start) or not isinstance(self.code, bytes) or not self.code:
            raise ProfileError("region needs an aligned PC and nonempty immutable bytes")
        if self.end > ADDRESS_END or self.end % 2:
            raise ProfileError(f"invalid region end at {self.end:#x}")

    @property
    def end(self) -> int:
        return self.start + len(self.code)


@dataclass(frozen=True, slots=True)
class Count:
    """Counts by instruction width; the same type holds signed deltas."""

    rv16: int
    rv32: int

    @property
    def instructions(self) -> int:
        return self.rv16 + self.rv32

    @property
    def instruction_bytes(self) -> int:
        return 2 * self.rv16 + 4 * self.rv32

    def __sub__(self, other: "Count") -> "Count":
        return Count(self.rv16 - other.rv16, self.rv32 - other.rv32)


@dataclass(frozen=True, slots=True)
class RoleCount:
    exclusive: Count
    inclusive: Count

    def __sub__(self, other: "RoleCount") -> "RoleCount":
        return RoleCount(self.exclusive - other.exclusive, self.inclusive - other.inclusive)


@dataclass(frozen=True, slots=True)
class Extent:
    role: str
    start: int
    end: int
    static: Count


@dataclass(frozen=True, slots=True)
class _Instruction:
    pc: int
    width: int
    role: str
    flow: str
    target: int | None

    @property
    def end(self):
        return self.pc + self.width


def _bits(value, low, width=1):
    return (value >> low) & ((1 << width) - 1)


def _relative(pc, imm, bits):
    sign = 1 << (bits - 1)
    return (pc + (imm ^ sign) - sign) % ADDRESS_END


def _flow(pc, word, width):
    """Decode only the RV32IMAC control transfers used to account for scope.

    None means no encoded target; for JALR/C.JALR/etc. the next PC is observed,
    not computed from registers. This is not an instruction legality decoder.
    """
    if width == 2:
        funct = word >> 13
        if word & 3 == 1:
            if funct in (1, 5):  # C.JAL (RV32) / C.J
                imm = (_bits(word, 12) << 11 | _bits(word, 11) << 4
                       | _bits(word, 9, 2) << 8 | _bits(word, 8) << 10
                       | _bits(word, 7) << 6 | _bits(word, 6) << 7
                       | _bits(word, 3, 3) << 1 | _bits(word, 2) << 5)
                return ("call" if funct == 1 else "jump"), _relative(pc, imm, 12)
            if funct in (6, 7):  # C.BEQZ / C.BNEZ
                imm = (_bits(word, 12) << 8 | _bits(word, 10, 2) << 3
                       | _bits(word, 5, 2) << 6 | _bits(word, 3, 2) << 1
                       | _bits(word, 2) << 5)
                return "branch", _relative(pc, imm, 9)
        if word & 0xe07f == 0x8002:  # C.JR / C.JALR (rs2 == 0)
            rs1 = _bits(word, 7, 5)
            if not rs1:  # reserved / C.EBREAK
                return "unsupported", None
            if word & 0x1000:
                return "call", None
            return ("ret" if rs1 == 1 else "jump"), None
    else:
        opcode, rd = word & 0x7f, _bits(word, 7, 5)
        if opcode == 0x6f:  # JAL
            imm = (_bits(word, 31) << 20 | _bits(word, 21, 10) << 1
                   | _bits(word, 20) << 11 | _bits(word, 12, 8) << 12)
            kind = {0: "jump", 1: "call"}.get(rd, "unsupported")
            return kind, _relative(pc, imm, 21)
        if opcode == 0x67:  # JALR
            if _bits(word, 12, 3):
                return "unsupported", None
            if word == 0x00008067:  # jalr x0, 0(ra)
                return "ret", None
            return {0: "jump", 1: "call"}.get(rd, "unsupported"), None
        if opcode == 0x63:  # conditional branch
            imm = (_bits(word, 31) << 12 | _bits(word, 25, 6) << 5
                   | _bits(word, 8, 4) << 1 | _bits(word, 7) << 11)
            return "branch", _relative(pc, imm, 13)
        if opcode == 0x73 and _bits(word, 12, 3) == 0:
            return "unsupported", None  # traps/privileged transfers aren't ordinary calls
    return "linear", None


class Layout:
    """Index exact instruction boundaries once, separately for each build.

    Multiple disjoint regions can have a common role, e.g. public RX entry code
    and a relocated outer body. iteration_pcs are outer instruction starts;
    required_pcs must have been observed before accepting an outer return.
    """

    def __init__(self, public_entry: int, regions: Iterable[Region], *,
                 iteration_pcs: Iterable[int] = (), required_pcs: Iterable[int] = ()):
        self.public_entry = public_entry
        self._text: dict[int, _Instruction] = {}
        self._entries = set()
        extents = []
        prev_end = -1
        for region in sorted(regions, key=lambda r: r.start):
            if region.start < prev_end:
                raise ProfileError(f"overlapping executable extents at {region.start:#x}")
            prev_end = region.end
            if region.entry:
                self._entries.add(region.start)
            pc = region.start
            widths = Counter()
            while pc < region.end:
                off = pc - region.start
                parcel = int.from_bytes(region.code[off:off + 2], "little")
                if parcel & 3 != 3:
                    width = 2
                elif parcel & 0x1f != 0x1f:
                    width = 4
                else:
                    raise ProfileError(f"unsupported instruction length at {pc:#x}")
                if pc + width > region.end:
                    raise ProfileError(f"instruction crosses extent end at {pc:#x}")
                word = int.from_bytes(region.code[off:off + width], "little")
                flow, target = _flow(pc, word, width)
                self._text[pc] = _Instruction(pc, width, region.role, flow, target)
                widths[width] += 1
                pc += width
            extents.append(Extent(region.role, region.start, region.end, Count(widths[2], widths[4])))
        self.extents = tuple(extents)
        self.roles = tuple(sorted({extent.role for extent in self.extents}))
        self.iteration_pcs = frozenset(iteration_pcs)
        self.required_pcs = frozenset(required_pcs)
        if (not _pc(public_entry) or public_entry not in self._entries
                or self._text[public_entry].role != OUTER):
            raise ProfileError("public entry must be a declared outer entry")
        for anchor in self.iteration_pcs:
            if not _pc(anchor) or anchor not in self._text or self._text[anchor].role != OUTER:
                raise ProfileError(f"iteration anchor is not an outer instruction: {anchor!r}")
        for required in self.required_pcs:
            if not _pc(required) or required not in self._text:
                raise ProfileError(f"required PC is not an instruction start: {required!r}")

    def _observations(self, spans):
        for index, span in enumerate(spans):
            if not isinstance(span, Span):
                raise ProfileError(f"span {index}: expected a Span observation")
            pc = span.start
            while pc < span.end:
                insn = self._text.get(pc)
                if insn is None:
                    raise ProfileError(f"span {index}: {pc:#x} not a scoped instruction start")
                if insn.end > span.end or (span.single and insn.end != span.end):
                    raise ProfileError(f"span {index}: width/boundary mismatch at {pc:#x}")
                if insn.flow == "unsupported":
                    raise ProfileError(f"span {index}: unsupported transfer at {pc:#x}")
                yield insn
                pc = insn.end


@dataclass(slots=True)
class _Frame:
    role: str
    link: int
    tail_ancestors: set[str] = field(default_factory=set)


def _advance(layout, stack, prev, incoming):
    def require(ok, reason):
        if not ok:
            raise ProfileError(f"edge {prev.pc:#x} -> {incoming.pc:#x}: {reason}")

    pc, role = incoming.pc, incoming.role
    fallthrough = prev.end % ADDRESS_END
    if prev.flow == "ret":
        require(len(stack) > 1, "outer return must end spans and use a resume observation")
        require(pc == stack[-1].link and role == stack[-2].role, "wrong helper return link")
        stack.pop()
    elif prev.flow in ("call", "jump"):
        require(prev.target is None or pc == prev.target, "wrong direct transfer target")
        if prev.flow == "call":
            require(pc in layout._entries, "call does not enter a declared entry")
            continuation = layout._text.get(fallthrough)
            require(continuation is not None and continuation.role == prev.role,
                    "call has no scoped continuation in its caller")
            stack.append(_Frame(role, fallthrough))
        elif role != prev.role:
            require(pc in layout._entries, "cross-role tail jump does not enter a declared entry")
            stack[-1].tail_ancestors.add(prev.role)
            stack[-1].role = role  # a tail jump keeps the current linkage, not a new return site
    else:
        require(pc == fallthrough or (prev.flow == "branch" and pc == prev.target),
                "unexpected successor (check for a missing or unordered record)")
        require(role == prev.role, "branch/fallthrough crosses roles")


@dataclass(frozen=True, slots=True)
class Window:
    complete: bool
    anchor_pc: int | None
    by_role: dict[str, RoleCount]

    @property
    def total(self) -> Count:
        return self.by_role[OUTER].inclusive


@dataclass(frozen=True, slots=True)
class Profile:
    extents: tuple[Extent, ...]
    invocation: Window
    prelude: Window
    iterations: tuple[Window, ...]


class _Counts:
    def __init__(self):
        self.exclusive = Counter()
        self.inclusive = Counter()

    def observe(self, insn, active):
        self.exclusive[insn.role, insn.width] += 1
        for role in active:
            self.inclusive[role, insn.width] += 1

    def freeze(self, roles, complete, anchor=None):
        return Window(complete, anchor, {
            r: RoleCount(Count(self.exclusive[r, 2], self.exclusive[r, 4]),
                         Count(self.inclusive[r, 2], self.inclusive[r, 4]))
            for r in roles
        })


def profile(layout: Layout, trace: Invocation) -> Profile:
    """Count the available observations; EOF alone never completes a window."""
    link = trace.caller_link
    if not _pc(link) or any(e.start <= link < e.end for e in layout.extents):
        raise ProfileError("caller link must be an aligned PC outside measured extents")
    complete = trace.resumed_at is not None
    if complete and (not _pc(trace.resumed_at) or trace.resumed_at != link):
        raise ProfileError("resume observation does not match expected caller link")

    stack = [_Frame(OUTER, link)]
    total, part = _Counts(), _Counts()
    previous = anchor = prelude = None
    iterations = []
    required = set(layout.required_pcs)
    for insn in layout._observations(trace.spans):
        if previous is None:
            if insn.pc != layout.public_entry:
                raise ProfileError(f"first observation {insn.pc:#x} is not the public entry")
        else:
            _advance(layout, stack, previous, insn)
        active = {frame.role for frame in stack}
        for frame in stack:
            active.update(frame.tail_ancestors)
        if insn.pc in layout.iteration_pcs:
            if active != {OUTER}:
                raise ProfileError(f"iteration anchor {insn.pc:#x} reached inside a helper")
            closed = part.freeze(layout.roles, True, anchor)
            if anchor is None:
                prelude = closed
            else:
                iterations.append(closed)
            anchor, part = insn.pc, _Counts()
        required.discard(insn.pc)
        total.observe(insn, active)
        part.observe(insn, active)
        previous = insn

    if complete:
        if previous is None or previous.flow != "ret" or len(stack) != 1:
            raise ProfileError("resume observation lacks an outer return with no pending helper")
        if required:
            missing = ", ".join(hex(pc) for pc in sorted(required))
            raise ProfileError(f"completed path did not visit required PC(s): {missing}")

    last = part.freeze(layout.roles, complete, anchor)
    if prelude is None:
        prelude = last
    else:
        iterations.append(last)
    return Profile(layout.extents, total.freeze(layout.roles, complete), prelude, tuple(iterations))


@dataclass(frozen=True, slots=True)
class WindowPair:
    parent: Window | None
    child: Window | None
    parent_state: str
    child_state: str
    delta: dict[str, RoleCount | None] | None  # child minus parent; see README


@dataclass(frozen=True, slots=True)
class CaseComparison:
    parent_extents: tuple[Extent, ...] | None
    child_extents: tuple[Extent, ...] | None
    invocation: WindowPair
    prelude: WindowPair
    iterations: tuple[WindowPair, ...]


def _state(result, window):
    if result is None:
        return "missing-case"
    if window is not None:
        return "complete" if window.complete else "prefix"
    return "no-iteration" if result.invocation.complete else "unobserved-iteration"


def compare_profiles(parent: Profile | None, child: Profile | None) -> CaseComparison:
    """Pair corresponding observed windows without filling missing rows with zeros."""
    def pair(p, c):
        delta = None
        if p is not None and c is not None and p.complete and c.complete:
            left, right = p.by_role, c.by_role
            delta = {r: right[r] - left[r] if r in left and r in right else None
                     for r in sorted(left.keys() | right.keys())}
        return WindowPair(p, c, _state(parent, p), _state(child, c), delta)

    return CaseComparison(
        parent.extents if parent is not None else None,
        child.extents if child is not None else None,
        pair(parent.invocation if parent is not None else None,
             child.invocation if child is not None else None),
        pair(parent.prelude if parent is not None else None,
             child.prelude if child is not None else None),
        tuple(pair(p, c) for p, c in zip_longest(
            parent.iterations if parent is not None else (),
            child.iterations if child is not None else ())),
    )


def compare_cases(parent_layout: Layout, parent: Mapping[str, Invocation],
                  child_layout: Layout, child: Mapping[str, Invocation]) -> dict[str, CaseComparison]:
    """Outer-join case names. Fail on malformed inputs, not on valid prefixes."""
    def read(side, name, layout, cases):
        if name not in cases:
            return None
        try:
            return profile(layout, cases[name])
        except ProfileError as exc:
            raise ProfileError(f"{side} case {name!r}: {exc}") from exc

    return {name: compare_profiles(read("parent", name, parent_layout, parent),
                                   read("child", name, child_layout, child))
            for name in sorted(parent.keys() | child.keys())}
