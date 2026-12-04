"""Pure comparison of passive record metadata; not a GDMA capture decoder.

This schema is for an independently sourced, explicitly tagged event stream.
None of s1–s7 supplies such a stream. The comparator does not authenticate it or
infer tags from register words, addresses, reported CPU metadata, or STOP.
"""

from dataclasses import dataclass, fields
from typing import Iterable


_BITS = ("ct0_enable", "bus_busy", "done_bit")


def _token(value):
    return isinstance(value, str) and bool(value) and value == value.strip()


def _index(value):
    return type(value) is int and value >= 0


@dataclass(frozen=True)
class Lane:
    capture: str
    engine_instance: str
    channel: int

    def __post_init__(self):
        if not (_token(self.capture) and _token(self.engine_instance) and _index(self.channel)):
            raise ValueError("lane needs explicit capture, engine instance and channel")


@dataclass(frozen=True)
class Ticket:
    # Together with Lane these are all of the identity components. Generation
    # is the engine's observed generation, not the coordinator's STOP epoch.
    owner: str
    boot: str
    session: str
    hart: int
    generation: int
    ticket_id: str

    def __post_init__(self):
        if not (all(_token(x) for x in (self.owner, self.boot, self.session, self.ticket_id))
                and _index(self.hart) and _index(self.generation)):
            raise ValueError("ticket needs all explicit identity fields")


@dataclass(frozen=True)
class Record:
    lane: Lane
    ordinal: int  # ordered within this capture only; not a timestamp
    kind: str  # programmed, engine_completion, or one of _BITS
    ticket: Ticket | None = None
    value: bool | None = None

    def __post_init__(self):
        if not (isinstance(self.lane, Lane) and _index(self.ordinal)):
            raise ValueError("record needs a lane and capture-local ordinal")
        if self.kind in _BITS:
            if type(self.value) is not bool or self.ticket is not None:
                raise ValueError("raw bit samples carry a value, not a ticket")
        elif self.kind in ("programmed", "engine_completion"):
            if self.value is not None or (self.ticket is not None and not isinstance(self.ticket, Ticket)):
                raise ValueError("event carries an explicit ticket or no tag, not a bit value")
        else:
            raise ValueError("unsupported record kind")


def _identity_differences(program, completion):
    difference = [f.name for f in fields(Lane)
                  if getattr(program.lane, f.name) != getattr(completion.lane, f.name)]
    if program.ticket is not None and completion.ticket is not None:
        difference.extend(f.name for f in fields(Ticket)
                          if getattr(program.ticket, f.name) != getattr(completion.ticket, f.name))
    return difference


def compare_window(program: Record, records: Iterable[Record], *, through: int,
                   complete_event_coverage: bool = False) -> dict:
    """Compare records in (program.ordinal, through] of the program's capture.

    `program` is a separate observed programming record, not inferred from
    other samples. `records` omits that record; positions must be unique within
    each capture. Supplied full tags must be attributable to the corresponding
    events and unique per command in the named engine generation. We also check
    for observable reuse. Raw bits are lane samples, not transaction tags.

    `complete_event_coverage` is an independent statement by the caller about
    capture of the lane's completion events for that bounded interval. It is
    never inferred from the sample count, bit levels, STOP, or ordinals. Even
    complete coverage can establish only absence *in that window*.
    """
    if not isinstance(program, Record) or program.kind != "programmed":
        raise ValueError("an observed programming record is required")
    if not _index(through) or through <= program.ordinal or type(complete_event_coverage) is not bool:
        raise ValueError("need a later capture-local upper bound and an explicit coverage boolean")

    capture = program.lane.capture
    seen = {(capture, program.ordinal)}
    samples = {kind: [] for kind in _BITS}
    rejected = []
    matches = []
    untagged_programs = []
    reused = untagged_completion = foreign_identity = False
    for row in records:
        if not isinstance(row, Record):
            raise ValueError("expected a passive Record")
        position = (row.lane.capture, row.ordinal)
        if position in seen:
            raise ValueError("ambiguous record order: duplicate capture-local ordinal")
        seen.add(position)
        same_capture = row.lane.capture == capture
        same_lane = row.lane == program.lane
        in_window = same_capture and program.ordinal < row.ordinal <= through
        if row.kind in _BITS:
            if same_lane and in_window:
                samples[row.kind].append({"ordinal": row.ordinal, "value": row.value})
            continue
        same_tag = same_lane and program.ticket is not None and row.ticket == program.ticket
        if row.kind == "programmed":
            reused |= same_tag and row.ordinal <= through
            if same_lane and in_window and row.ticket is None:
                untagged_programs.append(row.ordinal)
            continue

        diag = {"capture": row.lane.capture, "ordinal": row.ordinal}
        if same_capture and not in_window:
            reused |= same_tag and row.ordinal < program.ordinal
            rejected.append({**diag, "reason": "outside_program_window"})
            continue
        difference = _identity_differences(program, row)
        if difference:
            foreign_identity |= program.ticket is not None and row.ticket is not None
            rejected.append({**diag, "reason": "identity_mismatch", "different_fields": difference})
        elif row.ticket is None or program.ticket is None:
            untagged_completion = True
            rejected.append({**diag, "reason": "no_explicit_tag_on_both_events"})
        else:
            matches.append(row.ordinal)

    matched_ordinal = None
    if program.ticket is None:
        state, reason = "ambiguous", "programming event has no explicit identity"
    elif reused or len(matches) > 1:
        state, reason = "ambiguous", "the key is reused or has multiple matching completion records"
    elif untagged_programs and (not matches or min(untagged_programs) < matches[0]):
        state, reason = "ambiguous", "another untagged programming event could affect attribution"
    elif matches:
        state, reason = "matched", "same explicit full key on a later completion in this capture"
        matched_ordinal = matches[0]
    elif untagged_completion or any(s["value"] for s in samples["done_bit"]):
        state, reason = "ambiguous", "an untagged completion indication cannot identify this command"
    elif foreign_identity:
        state, reason = "identity_mismatch", "supplied tagged candidates disagree; this is not proof of absence"
    elif complete_event_coverage:
        state, reason = "absent_in_covered_window", "no matching completion event in the explicitly covered interval"
    else:
        state, reason = "ambiguous", "not observed; completion event coverage is not established"

    for rows in samples.values():
        rows.sort(key=lambda row: row["ordinal"])
    rejected.sort(key=lambda row: (row["capture"], row["ordinal"]))  # diagnostic order, not a cross-capture timeline
    return {
        "command_programmed": True,
        "programming_ordinal": program.ordinal,
        "window_through_ordinal": through,
        "lane_samples_not_bound_to_ticket": samples,  # Empty means unobserved, not false.
        "matching_engine_ticket": matched_ordinal is not None,
        "matching_completion_ordinal": matched_ordinal,
        "ticket_status": state,
        "reason": reason,
        "rejected_completion_records": rejected,
        "physical_retirement_proven": False,
        "all_five_drain_domains_protected_proven": False,
        "reclaim_or_restart_authorized": False,
    }
