"""Account for ordered instruction visits to a bound RV32+C code image.

Only instruction lengths and ownership are decoded. No control-flow, register,
memory or device simulation is done here.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from types import MappingProxyType
from typing import Iterable, Mapping


@dataclass(frozen=True)
class Extent:
    role: str
    start: int
    end: int                         # exclusive guest byte address


@dataclass(frozen=True)
class Span:
    start: int
    end: int                         # exclusive guest byte address
    width: int | None = None         # supplied for exactly one observed visit

    @classmethod
    def visit(cls, pc: int, width: int) -> Span:
        if type(width) is not int or width not in (2, 4):
            raise ValueError("expected a 2- or 4-byte observed instruction")
        return cls(pc, pc + width, width)


@dataclass(frozen=True)
class Iteration:
    key: str
    start: int                      # dynamic instruction ordinal, from public
    end: int | None = None          # exclusive; None means no recorded end


@dataclass(frozen=True)
class Counts:
    narrow: int = 0
    wide: int = 0

    @property
    def total(self) -> int:
        return self.narrow + self.wide

    def __add__(self, other: Counts) -> Counts:
        return Counts(self.narrow + other.narrow, self.wide + other.wide)

    def __sub__(self, other: Counts) -> Counts:
        return Counts(self.narrow - other.narrow, self.wide - other.wide)

    def as_dict(self) -> dict:
        return {"2": self.narrow, "4": self.wide, "total": self.total}


@dataclass(frozen=True)
class Tally:
    status: str                      # complete, prefix, or missing
    by_role: Mapping[str, Counts]

    @property
    def outer_exclusive(self) -> Counts:
        # Outer-owned work: public/dispatch when separate, plus the body.
        return self.by_role.get("outer", Counts()) + self.by_role.get("selector", Counts())

    @property
    def inclusive(self) -> Counts:
        return sum(self.by_role.values(), Counts())

    def as_dict(self) -> dict:
        if self.status == "missing":
            return dict(status="missing", by_role=None, outer_exclusive=None, inclusive=None)
        return dict(status=self.status, by_role={r: n.as_dict() for r, n in self.by_role.items()},
                    outer_exclusive=self.outer_exclusive.as_dict(), inclusive=self.inclusive.as_dict())


@dataclass(frozen=True)
class Profile:
    code_sha256: str
    invocation: Tally
    iterations: Mapping[str, Tally]


class CodeLayout:
    """Contiguous flat CODE, with disjoint, half-open executable extents.

    Each extent must be tiled by instructions, starting on a known instruction
    boundary. Data, padding outside text and the caller are not extents. Multiple
    extents with the same role are allowed, e.g. a public thunk and a selector.
    """
    def __init__(self, code: bytes, base: int, public: int, extents: Iterable[Extent], *,
                 expected_sha256: str | None = None):
        if (not isinstance(code, bytes) or not code or type(base) is not int
                or not 0 <= base < base + len(code) <= 1 << 32 or base % 2):
            raise ValueError("expected immutable RV32 CODE at a halfword-aligned base")
        if type(public) is not int:
            raise ValueError("public PC must be an integer")
        self.code_sha256 = sha256(code).hexdigest()
        if expected_sha256 is not None and self.code_sha256 != expected_sha256:
            raise ValueError("CODE SHA-256 mismatch")
        self.public = public
        regions = tuple(extents)
        for e in regions:
            if (not isinstance(e.role, str) or not e.role or e.role == "caller"
                    or type(e.start) is not int or type(e.end) is not int
                    or not base <= e.start < e.end <= base + len(code) or e.start % 2 or e.end % 2):
                raise ValueError("invalid, unaligned or out-of-image text extent")
        self.extents = tuple(sorted(regions, key=lambda e: e.start))
        self.roles = tuple(sorted({"outer", "selector", *(e.role for e in self.extents)}))
        self._starts: dict[int, tuple[str, int]] = {}
        previous_end = base
        for e in self.extents:
            if e.start < previous_end:
                raise ValueError("overlapping text extents")
            pc = e.start
            while pc < e.end:
                low = code[pc - base]
                if low & 3 != 3:
                    size = 2
                elif low & 0x1f != 0x1f:
                    size = 4             # may begin at 2 modulo 4
                else:
                    raise ValueError(f"unsupported instruction length at {pc:#x}")
                if pc + size > e.end:
                    raise ValueError(f"instruction crosses end of {e.role} text")
                self._starts[pc] = (e.role, size)
                pc += size
            previous_end = e.end
        if self._starts.get(public, (None, None))[0] not in ("outer", "selector"):
            raise ValueError("public PC is not an outer instruction start")

    def _visits(self, spans: Iterable[Span]):
        for span in spans:
            if (type(span.start) is not int or type(span.end) is not int
                    or not 0 <= span.start < span.end <= 1 << 32 or span.start % 2 or span.end % 2):
                raise ValueError("invalid half-open PC span")
            if span.width is not None and (type(span.width) is not int or span.width not in (2, 4)):
                raise ValueError("expected a 2- or 4-byte observed instruction")
            pc = span.start
            while pc < span.end:
                decoded = self._starts.get(pc)
                if decoded is None:
                    raise ValueError(f"unowned PC or not an instruction start: {pc:#x}")
                role, size = decoded
                if span.width is not None and (size != span.width or span.end != pc + size):
                    raise ValueError(f"observed width does not match linked CODE at {pc:#x}")
                if pc + size > span.end:
                    raise ValueError(f"span cuts an instruction at {pc:#x}")
                yield pc, role, size
                pc += size

    def profile(self, spans: Iterable[Span], *, returned: bool = False,
                iterations: Iterable[Iteration] = ()) -> Profile:
        """Count a contiguous-in-time prefix starting at the public invocation.

        `returned` is an independent capture witness, not inferred from a PC or
        region end. Pass only complete instructions and exclude the continuation.
        Optional named iteration windows use visit ordinals, not byte offsets.
        """
        if type(returned) is not bool:
            raise ValueError("returned must be a boolean capture witness")
        marks = tuple(iterations)
        keys: set[str] = set()
        last_end: int | None = 0
        for mark in marks:
            if (not isinstance(mark.key, str) or not mark.key or mark.key in keys or last_end is None
                    or type(mark.start) is not int or mark.start < last_end
                    or (mark.end is not None and (type(mark.end) is not int or mark.end <= mark.start))):
                raise ValueError("iterations must be uniquely named, ordered and non-overlapping")
            keys.add(mark.key)
            last_end = mark.end

        total: Counter = Counter()
        per_mark = [Counter() for _ in marks]
        window = seen = 0
        for pc, role, size in self._visits(spans):
            if seen == 0 and pc != self.public:
                raise ValueError("capture must begin at the public PC")
            key = role, size
            total[key] += 1
            while window < len(marks) and marks[window].end is not None and seen >= marks[window].end:
                window += 1
            if window < len(marks) and seen >= marks[window].start:
                per_mark[window][key] += 1
            seen += 1
        if returned and not seen:
            raise ValueError("a returned invocation cannot have an empty capture")

        def tally(counts, status):
            found = {r: Counts(counts[r, 2], counts[r, 4]) for r in self.roles} if status != "missing" else {}
            return Tally(status, MappingProxyType(found))

        rows = {}
        for mark, counts in zip(marks, per_mark):
            if mark.start >= seen:
                status = "missing"
            elif mark.end is None or mark.end > seen:
                status = "prefix"
            else:
                status = "complete"
            rows[mark.key] = tally(counts, status)
        return Profile(self.code_sha256, tally(total, "complete" if returned else "prefix"),
                       MappingProxyType(rows))


_MISSING = Tally("missing", MappingProxyType({}))


def _compare_tallies(parent: Tally, child: Tally) -> dict:
    delta = None
    if parent.status == child.status == "complete":
        roles = sorted(parent.by_role.keys() | child.by_role.keys())
        delta = dict(by_role={r: (child.by_role.get(r, Counts()) - parent.by_role.get(r, Counts())).as_dict()
                              for r in roles},
                     outer_exclusive=(child.outer_exclusive - parent.outer_exclusive).as_dict(),
                     inclusive=(child.inclusive - parent.inclusive).as_dict())
    return dict(parent=parent.as_dict(), child=child.as_dict(), child_minus_parent=delta)


def compare_profiles(parent: Profile | None, child: Profile | None) -> dict:
    """Join invocation and iteration rows. None is missing, not zero work.

    Deltas require two complete rows. A completed iteration within a prefix can
    still be compared. Mark corresponding iterations with the same key on both
    sides; their ordinal bounds need not coincide.
    """
    p = parent.iterations if parent is not None else {}
    c = child.iterations if child is not None else {}
    result = _compare_tallies(parent.invocation if parent is not None else _MISSING,
                              child.invocation if child is not None else _MISSING)
    result["iterations"] = {k: _compare_tallies(p.get(k, _MISSING), c.get(k, _MISSING))
                            for k in sorted(p.keys() | c.keys())}
    return result
