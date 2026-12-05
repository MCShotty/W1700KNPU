"""Offline oracle for the receive service's ordered, logical batch effects.

Model one invocation with an independently specified Fixture. No packet bytes,
addresses, runtime hooks, or device operations are part of this interface.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal, TypeAlias, cast

Ring: TypeAlias = Literal[0, 1]
Band: TypeAlias = Literal[0, 1]

SOURCE_SIZE = 1024
BAND_SIZES = (512, 1024)  # Logical cursor moduli from s4:19 and 154-164.
BATCH_SIZE = 8
MAX_BUDGET = 128
UINT32_MAX = (1 << 32) - 1

# Field order is also the JSON array format. See README.md for the projection.
Forward: TypeAlias = tuple[Literal["forward"], int, int, int]  # source, band, slot used
NoId: TypeAlias = tuple[Literal["no_id"], int]  # source
RxIndex: TypeAlias = tuple[Literal["rx_index"], int, int]  # ring, last attempted slot
Publish: TypeAlias = tuple[Literal["publish"], int, int]  # band, count argument
BandIndex: TypeAlias = tuple[Literal["band_index"], int, int]  # band, published next slot
Finish: TypeAlias = tuple[Literal["finish"], int, int, int, int]  # next source, next 0, next 1, return
Event: TypeAlias = Forward | NoId | RxIndex | Publish | BandIndex | Finish
_EVENT_WIDTHS = {"forward": 4, "no_id": 2, "rx_index": 3, "publish": 3, "band_index": 3, "finish": 5}


def _check_uint(name: str, value: object, maximum: int) -> None:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"{name} must be an integer in [0, {maximum}]")


@dataclass(frozen=True, slots=True)
class Fixture:
    """Supply a contiguous ready prefix and a fixed supply of replacement IDs.

    ready_bands gives the logical band each packet would select if handed off,
    in source order starting at source_start. Only attempted slots are modeled;
    the service may stop before the end of the ready prefix. The two band_starts
    are *next* outgoing slots, in band order 0, 1.
    """

    ring: Ring
    source_start: int
    band_starts: tuple[int, int]
    ready_bands: tuple[Band, ...]
    budget: int
    free_ids: int

    def __post_init__(self) -> None:
        _check_uint("ring", self.ring, 1)
        _check_uint("source_start", self.source_start, SOURCE_SIZE - 1)
        _check_uint("budget", self.budget, UINT32_MAX)
        _check_uint("free_ids", self.free_ids, UINT32_MAX)
        if not isinstance(self.band_starts, tuple) or len(self.band_starts) != 2:
            raise ValueError("band_starts must be a tuple of two cursors")
        for band, (start, size) in enumerate(zip(self.band_starts, BAND_SIZES)):
            _check_uint(f"band_starts[{band}]", start, size - 1)
        if not isinstance(self.ready_bands, tuple) or len(self.ready_bands) > SOURCE_SIZE:
            raise ValueError(f"ready_bands must be a tuple of at most {SOURCE_SIZE} bands")
        for i, band in enumerate(self.ready_bands):
            _check_uint(f"ready_bands[{i}]", band, 1)


def predict(fixture: Fixture) -> tuple[Event, ...]:
    """Predict the complete event projection for a well-formed invocation."""
    events: list[Event] = []
    source = fixture.source_start
    band_next = list(fixture.band_starts)
    remaining = min(fixture.budget, MAX_BUDGET)
    ids_left = fixture.free_ids
    last_band: Band = 0  # One out byte per invocation, not one per band or batch.
    batch_attempts = batch_successes = 0
    attempted = False

    def checkpoint(last_slot: int) -> None:
        events.append(("rx_index", fixture.ring, last_slot))
        # s1:68-75,89-103: full batches call unconditionally; short tails
        # call only if at least one handoff succeeded in that batch.
        if batch_attempts == BATCH_SIZE or batch_successes != 0:
            events.append(("publish", last_band, batch_successes))
            events.append(("band_index", last_band, band_next[last_band]))

    for selected in fixture.ready_bands:
        no_id = ids_left == 0
        if no_id:
            # Counts as an attempt but neither calls handoff nor touches the byte.
            events.append(("no_id", source))
        else:
            ids_left -= 1
            slot = band_next[selected]
            band_next[selected] = (slot + 1) % BAND_SIZES[selected]
            last_band = selected
            batch_successes += 1
            events.append(("forward", source, selected, slot))

        attempted = True
        batch_attempts += 1
        if batch_attempts == BATCH_SIZE:
            checkpoint(source)
            batch_attempts = batch_successes = 0
        source = (source + 1) % SOURCE_SIZE
        if no_id:
            break
        # Native post-attempt decrement, not a pre-loop test (s2:176-178).
        remaining = (remaining - 1) & UINT32_MAX
        if remaining == 0:
            break

    if batch_attempts:
        checkpoint((source - 1) % SOURCE_SIZE)
    events.append(("finish", source, band_next[0], band_next[1], int(attempted)))
    return tuple(events)


class TraceMismatch(AssertionError):
    """First disagreement, with None denoting the end of one sequence."""

    def __init__(self, position: int, expected: Event | None, observed: Event | None) -> None:
        self.position = position
        self.expected = expected
        self.observed = observed
        want = "<end>" if expected is None else repr(expected)
        got = "<end>" if observed is None else repr(observed)
        super().__init__(f"event {position}: expected {want}, observed {got}")


def _read_event(raw: object, position: int) -> Event:
    if not isinstance(raw, (list, tuple)) or not raw:
        raise ValueError(f"observed[{position}] must be a nonempty event array or tuple")
    tag = raw[0]
    if type(tag) is not str or tag not in _EVENT_WIDTHS:
        raise ValueError(f"observed[{position}]: unknown event tag {tag!r}")
    width = _EVENT_WIDTHS[tag]
    if len(raw) != width or any(type(value) is not int for value in raw[1:]):
        raise ValueError(f"observed[{position}]: {tag!r} requires {width - 1} integer fields")
    return cast(Event, tuple(raw))  # Tag, arity, and exact field types checked above.


def validate_observed(fixture: Fixture, observed: Sequence[object]) -> None:
    """Compare a submitted sequence in order; do not sort or group events.

    Return None on an exact match. Raise TraceMismatch on a disagreement
    (including missing and extra events) or ValueError on malformed input.
    Numeric observation fields are compared as submitted, with no coercion or
    wrapping: an incorrect integer value is a mismatch, not a schema error.
    """
    if not isinstance(observed, Sequence) or isinstance(observed, (str, bytes, bytearray)):
        raise ValueError("observed must be an event sequence")
    expected = predict(fixture)
    for pos, raw in enumerate(observed):
        got = _read_event(raw, pos)
        want = expected[pos] if pos < len(expected) else None
        if got != want:
            raise TraceMismatch(pos, want, got)
    if len(observed) < len(expected):
        pos = len(observed)
        raise TraceMismatch(pos, expected[pos], None)


def validate_document(document: object) -> None:
    """Validate a decoded JSON submission with keys 'fixture' and 'observed'."""
    if not isinstance(document, dict) or document.keys() != {"fixture", "observed"}:
        raise ValueError("submission must contain exactly 'fixture' and 'observed'")
    raw = document["fixture"]
    keys = {"ring", "source_start", "band_starts", "ready_bands", "budget", "free_ids"}
    if not isinstance(raw, dict) or raw.keys() != keys:
        raise ValueError(f"fixture must contain exactly: {', '.join(sorted(keys))}")
    fields = dict(raw)
    for key in ("band_starts", "ready_bands"):
        if not isinstance(fields[key], list):
            raise ValueError(f"fixture.{key} must be a JSON array")
        fields[key] = tuple(fields[key])
    observed = document["observed"]
    if not isinstance(observed, list):
        raise ValueError("observed must be a JSON array")
    validate_observed(Fixture(**fields), observed)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def main(argv: Sequence[str] | None = None) -> int:
    """Validate a JSON submission from a path or stdin; return an exit status."""
    parser = argparse.ArgumentParser(description="Validate an offline mixed-band observation")
    parser.add_argument("submission", nargs="?", default="-", help="JSON file (default: stdin)")
    args = parser.parse_args(argv)
    try:
        if args.submission == "-":
            document = json.load(sys.stdin, object_pairs_hook=_unique_object)
        else:
            with open(args.submission, encoding="utf-8") as stream:
                document = json.load(stream, object_pairs_hook=_unique_object)
        validate_document(document)
    except TraceMismatch as exc:
        print(f"mismatch: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"invalid submission: {exc}", file=sys.stderr)
        return 2
    print("match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
