#!/usr/bin/env python3
"""Check an isolated CDM4 test burst from two saved tx8_counter_snapshot.sh outputs.

Warm up a bound flow before the first read. Use one boot, quiet queues and
the exact byte count at the NPU handoff. These samples cannot establish RF
delivery, the boot identity or which device originally produced the files.
"""

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
import re

DIRECTIONS = ("wired-to-wifi", "wifi-to-wifi")
ROW = re.compile(
    r"ppe_slot=([0-9a-fA-F]{5}) (?:place=([0-9]|1[0-5]) )?path=(wired-to-wifi|wifi-to-wifi) kind=(bridge|routed) "
    r"slot=([0-9]{1,3}) lease=([1-9][0-9]{0,9}) "
    r"packets=([1-9][0-9]{0,19}) bytes=([1-9][0-9]{0,19}) source=npu-cdm4"
)
STATE = re.compile(
    r"ppe cdm4=active mode=([12]) capacity=(128|512) active=([0-9]+) wifi=([0-9]+) "
    r"bridge=([0-9]+) full=([0-9]+) errors=([0-9]+) rejects=([0-9]+) retry=([0-9]+)"
)
LIMIT = re.compile(r"ppe cdm4_limit=([0-9]+) limited=([0-9]+)")
LAYOUT = re.compile(r"ppe cdm4_layout=(3) alternate=([0-9]+) spill=([0-9]+) allow_spill=([01])")
EVENTS = re.compile(
    r"ppe cdm4_seen=([0-9]+) invalid=([0-9]+) unmatched=([0-9]+) changed=([0-9]+) failed=([0-9]+)"
)


@dataclass(frozen=True)
class Reading:
    direction: str
    kind: str
    slot: int
    lease: int
    packets: int
    size: int
    place: int | None


def one(pattern, lines):
    data = [m for line in lines if (m := pattern.fullmatch(line))]
    if len(data) != 1 or any(len(n) > 10 or int(n) >= 2**32 for n in data[0].groups()):
        raise ValueError("One active CDM4 status and one complete event record are required")
    return tuple(map(int, data[0].groups()))


def parse(text):
    lines = text.splitlines()
    state = one(STATE, lines)
    capacity = state[1]
    if any(line.startswith("ppe cdm4_limit=") for line in lines):
        limit, limited = one(LIMIT, lines)
        if limit > capacity or not limit or state[2] > limit:
            raise ValueError("Inconsistent CDM4 enrollment budget")
        state += (limit, limited)
    layout = None
    if any(line.startswith("ppe cdm4_layout=") for line in lines):
        layout = one(LAYOUT, lines)
        if capacity != 512 or not any(line.startswith("ppe cdm4_limit=") for line in lines):
            raise ValueError("Missing or incompatible CDM4 placement budget")
        if layout[2] and not layout[3]:
            raise ValueError("Indexed counters are disabled")
        state += layout
    selectors = {}
    events = one(EVENTS, lines)
    rows = {}
    slots, leases = set(), set()
    for line in lines:
        if not line.startswith("ppe_slot=") or not any(f" path={d} " in line for d in DIRECTIONS):
            continue
        match = ROW.fullmatch(line)
        if not match:
            raise ValueError("An egress row is unavailable or incomplete. Warm up before sampling")
        index, place, path, kind, *numbers = match.groups()
        h = int(index, 16)
        if (place is None) != (layout is None):
            raise ValueError("CDM4 placement requires matching status and row formats")
        place = int(place) if place is not None else None
        row = Reading(path, kind, *map(int, numbers), place)
        if place is None:
            home = (h ^ (h >> 5) ^ (h >> 10)) & 31 if capacity == 128 else (h ^ (h >> 7)) & 127
            valid_place = row.slot // 4 == home
        else:
            home = (h ^ (h >> 8)) & 127
            if place == 0:
                valid_place = row.slot // 4 == home
            elif place == 15:
                # Direct placement can use any vacant counter. Its exact
                # ID and lease must be stable across both snapshots.
                valid_place = True
            else:
                valid_place = (
                    row.slot // 4 == ((h ^ (9 * place)) & 127)
                    and selectors.setdefault(h & 127, place) == place
                )
        if (
            h >= 32768
            or row.slot >= capacity
            or not valid_place
            or row.lease >= 2**32
            or max(row.packets, row.size) >= 2**64
        ):
            raise ValueError("Invalid CDM4 key, lease or counter value")
        if h in rows or row.slot in slots or row.lease in leases:
            raise ValueError("A flow, slot or lease appears twice")
        rows[h] = row
        slots.add(row.slot)
        leases.add(row.lease)
    if layout and layout[1:3] != (
        sum(0 < r.place < 15 for r in rows.values()),
        sum(r.place == 15 for r in rows.values()),
    ):
        raise ValueError("CDM4 placement totals disagree with the table")
    if state[2:5] != (
        len(rows),
        sum(r.direction == "wifi-to-wifi" for r in rows.values()),
        sum(r.kind == "bridge" for r in rows.values()),
    ):
        raise ValueError("The table and active counters disagree. Repeat during a quiet interval")
    return state, events, rows


def check(before, after, index, direction, packets, size):
    state, events, rows = parse(before)
    end, final, other = parse(after)
    if index not in rows or rows[index].direction != direction:
        raise ValueError("The selected hash and direction must be present before the test")
    if rows.keys() != other.keys() or state != end:
        raise ValueError("Binding set, mode or driver diagnostics changed during the test")
    if events[1:] != final[1:] or final[0] < events[0]:
        raise ValueError("A handoff was missed or failed, or the event counters reset or wrapped")
    if packets <= 0 or size < 14 * packets or size > 4095 * packets:
        raise ValueError("Expected counts are outside the CDM4 handoff length range")
    for h, old in rows.items():
        new = other[h]
        if (old.place, old.slot, old.lease, old.kind, old.direction) != (
            new.place,
            new.slot,
            new.lease,
            new.kind,
            new.direction,
        ):
            raise ValueError("A slot, lease, direction or flow type changed")
        delta = new.packets - old.packets, new.size - old.size
        if min(delta) < 0:
            raise ValueError("A packet or byte counter moved backwards")
        if h != index and delta != (0, 0):
            raise ValueError("Another Wi-Fi egress flow advanced during the isolated burst")
        if h == index and delta != (packets, size):
            raise ValueError(
                f"Observed {delta[0]} handoffs and {delta[1]} bytes on the selected flow"
            )
    if final[0] - events[0] != packets:
        raise ValueError("Total NPU handoffs disagree with the isolated packet count")
    return dict(
        direction=direction,
        kind=rows[index].kind,
        packets=packets,
        bytes=size,
        mode=state[0],
        stable_flows=len(rows),
        isolated_match=True,
        rf_verified=False,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument(
        "--flow", required=True, help="Five-digit ppe_slot from a redacted snapshot"
    )
    parser.add_argument("--direction", choices=DIRECTIONS, required=True)
    parser.add_argument("--packets", type=int, required=True)
    parser.add_argument("--bytes", type=int, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-fA-F]{5}", args.flow):
        parser.error("Use the five-digit hexadecimal ppe_slot")
    try:
        result = check(
            args.before.read_text(),
            args.after.read_text(),
            int(args.flow, 16),
            args.direction,
            args.packets,
            args.bytes,
        )
    except (OSError, ValueError) as error:
        parser.exit(1, f"Unverified interval. {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
