"""Certify the projected software history of one ordinary W25 public ID put."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

Outcome = Literal["returned", "pending", "prefix"]


class TraceError(ValueError):
    """An invalid or incomplete trace, with a zero-based event index."""

    def __init__(self, index: int, reason: str):
        self.index = index
        super().__init__(f"event {index}: {reason}")


@dataclass(frozen=True)
class Frame:
    callee: str
    caller: str
    continuation: str


@dataclass(frozen=True)
class Certificate:
    outcome: Outcome
    events_checked: int
    hart: int
    descriptor: str
    original_continuation: str | None
    open_frames: tuple[Frame, ...]
    request_store_seen: bool
    status_read_attempted: bool
    retired_status_word: int | None
    acquire_returned: bool
    bookkeeping: tuple[str, ...]
    bookkeeping_complete: bool
    cpu_release_store_seen: bool


class _EndOfTrace(Exception):
    pass


def _u32(value: object) -> bool:
    return type(value) is int and 0 <= value < (1 << 32)


def _symbol(value: object) -> bool:
    return type(value) is str and bool(value.strip())


class _Replay:
    def __init__(self, events: Sequence[Mapping[str, object]], hart: int,
                 descriptor: str, stats_enabled: bool):
        self.events = events
        self.hart = hart
        self.descriptor = descriptor
        self.stats_enabled = stats_enabled
        self.index = 0
        self.frames: list[Frame] = []
        self.links: set[str] = set()
        self.original: str | None = None
        self.request = False
        self.attempt = False
        self.status: int | None = None
        self.acquired_return = False
        self.writes: list[str] = []
        self.writes_complete = False
        self.release_store = False

    def _peek(self) -> Mapping[str, object] | None:
        if self.index == len(self.events):
            return None
        event = self.events[self.index]
        if not isinstance(event, Mapping):
            raise TraceError(self.index, "expected an event object")
        return event

    def _take(self, kind: str, *, capture: tuple[str, ...] = (),
              **fields: object) -> Mapping[str, object]:
        event = self._peek()
        if event is None:
            raise _EndOfTrace(kind)
        if event.get("kind") != kind:
            raise TraceError(self.index, f"expected {kind}, got {event.get('kind')!r}")
        expected = {"kind": kind, "hart": self.hart, **fields}
        keys = expected.keys() | set(capture)
        if set(event) != keys:
            raise TraceError(self.index, f"{kind} needs exactly {', '.join(sorted(keys))}")
        for field, want in expected.items():
            got = event[field]
            if type(got) is not type(want) or got != want:
                raise TraceError(self.index, f"{kind}.{field}: expected {want!r}, got {got!r}")
        self.index += 1
        return event

    def _active(self) -> str:
        return self.frames[-1].callee if self.frames else "caller"

    def _call(self, callee: str) -> str:
        caller = self._active()
        arg = {"descriptor": self.descriptor} if callee == "acquire" else {}
        event = self._take("call", src=caller, dst=callee, capture=("continuation",), **arg)
        link = event["continuation"]
        if not _symbol(link):
            raise TraceError(self.index - 1, "continuation must be a nonempty symbol")
        if link in self.links:
            raise TraceError(self.index - 1, "call reused a continuation symbol")
        self.links.add(link)
        self.frames.append(Frame(callee, caller, link))
        return link

    def _ret(self, a0: int) -> None:
        frame = self.frames[-1]
        self._take("return", src=frame.callee, dst=frame.caller,
                   continuation=frame.continuation, a0=a0)
        self.frames.pop()

    def _tail_release(self) -> None:
        frame = self.frames[-1]
        self._take("tail", src=frame.callee, dst="release", descriptor=self.descriptor,
                   continuation=frame.continuation)
        # No new link and no live put frame. Release inherits put's caller.
        self.frames[-1] = Frame("release", frame.caller, frame.continuation)

    def _lock_event(self, kind: str, **fields: object) -> Mapping[str, object]:
        return self._take(kind, role=self._active(), descriptor=self.descriptor, **fields)

    def _bookkeeping(self, target: str, width: int) -> None:
        self._take("bookkeeping", role=self._active(), target=target, width=width)
        self.writes.append(target)

    def replay(self) -> Literal["returned", "pending"]:
        self.original = self._call("put")
        self._call("acquire")
        self._call("hart_id")
        self._ret(self.hart)

        identity_payload = (self.hart & 0xff) << 8
        self._lock_event("request_store", width=4, word=identity_payload | 0x40)
        self.request = True
        self._lock_event("status_attempt", width=4)
        self.attempt = True

        next_event = self._peek()
        if next_event is not None and next_event.get("kind") == "pending_stop":
            self._lock_event("pending_stop")
            return "pending"

        event = self._lock_event("status_retired", width=4, capture=("word",))
        word = event["word"]
        if not _u32(word):
            raise TraceError(self.index - 1, "retired status must be a uint32 word")
        # The comparison is to the full hart ID, not to its masked port payload.
        if not (word & (1 << 16)) or ((word >> 8) & 0xff) != self.hart:
            raise TraceError(self.index - 1, "retired status needs bit 16 and the matching hart byte")
        self.status = word
        self._ret(0)
        self.acquired_return = True

        for target, width in (("table_slot", 2), ("put_total", 4), ("producer_cursor", 2)):
            self._bookkeeping(target, width)
        if self.stats_enabled:
            self._bookkeeping("stat_counter", 4)
        self.writes_complete = True

        self._tail_release()
        self._call("hart_id")
        self._ret(self.hart)
        self._lock_event("release_store", width=4, word=identity_payload)
        self.release_store = True
        self._ret(0)
        return "returned"


def certify(events: Sequence[Mapping[str, object]], *, hart: int, descriptor: str,
            stats_enabled: bool = False, allow_prefix: bool = False) -> Certificate:
    """Check one role-labelled trace against the expected fixture context.

    Require the original caller return or an explicit pending stop by default.
    In prefix mode, a clean truncation is reported only as a prefix, with no
    unobserved milestones. Contradictions and events after an endpoint still fail.
    """
    if not isinstance(events, Sequence) or isinstance(events, (str, bytes, bytearray)):
        raise TypeError("events must be a sequence of event objects")
    if not _u32(hart) or not _symbol(descriptor):
        raise ValueError("expected a uint32 hart and a nonempty descriptor symbol")
    if type(stats_enabled) is not bool or type(allow_prefix) is not bool:
        raise ValueError("stats_enabled and allow_prefix must be bools")

    replay = _Replay(events, hart, descriptor, stats_enabled)
    outcome: Outcome
    try:
        outcome = replay.replay()
    except _EndOfTrace as exc:
        if not allow_prefix:
            raise TraceError(replay.index, f"incomplete trace, expected {exc}") from None
        outcome = "prefix"
    if replay.index != len(events):
        raise TraceError(replay.index, f"unexpected event after {outcome} endpoint")

    return Certificate(
        outcome=outcome, events_checked=replay.index, hart=hart, descriptor=descriptor,
        original_continuation=replay.original, open_frames=tuple(replay.frames),
        request_store_seen=replay.request, status_read_attempted=replay.attempt,
        retired_status_word=replay.status, acquire_returned=replay.acquired_return,
        bookkeeping=tuple(replay.writes), bookkeeping_complete=replay.writes_complete,
        cpu_release_store_seen=replay.release_store,
    )
