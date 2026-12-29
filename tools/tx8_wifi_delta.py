#!/usr/bin/env python3
"""Check an isolated burst or a whole CDM4 pool from two tx8_counter_snapshot.sh outputs.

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
LAYOUT = re.compile(
    r"ppe cdm4_layout=([34]) alternate=([0-9]+) spill=([0-9]+) allow_spill=([01]) "
    r"exclusive=([0-9]+) index_first=([01])"
)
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
            home = (h ^ (h >> 8)) & 127 if layout[0] == 3 else (h ^ (h >> 4) ^ (h >> 7)) & 127
            if place == 0:
                valid_place = row.slot // 4 == home
            elif place == 15:
                # Direct placement can use any vacant counter. Its exact
                # ID and lease must be stable across both snapshots.
                valid_place = True
            else:
                last_set = layout[0] == 4 and place > 11
                if last_set:
                    group = h ^ (9 * (place - 11))
                elif layout[0] == 4:
                    group = h ^ (h >> 8) ^ (13 * place)
                else:
                    group = h ^ (9 * place)
                valid_place = (
                    row.slot // 4 == group & 127
                    and selectors.setdefault((h & 127, last_set), place) == place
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
    if layout:
        local = {h & 127 for h, r in rows.items() if r.place != 15}
        exclusive = sum((h & 127) not in local for h in rows)
        if (
            layout[1:3]
            != (
                sum(0 < r.place < 15 for r in rows.values()),
                sum(r.place == 15 for r in rows.values()),
            )
            or layout[4] != exclusive
        ):
            raise ValueError("CDM4 placement totals disagree with the table")
        if (exclusive >= 256 and not layout[5]) or (exclusive <= 128 and layout[5]):
            raise ValueError("Inconsistent CDM4 lookup order")
    if state[2:5] != (
        len(rows),
        sum(r.direction == "wifi-to-wifi" for r in rows.values()),
        sum(r.kind == "bridge" for r in rows.values()),
    ):
        raise ValueError("The table and active counters disagree. Repeat during a quiet interval")
    return state, events, rows


def interval(before, after):
    state, events, rows = parse(before)
    end, final, other = parse(after)
    if rows.keys() != other.keys() or state != end:
        raise ValueError("Binding set, mode or driver diagnostics changed during the test")
    if events[1:] != final[1:] or final[0] < events[0]:
        raise ValueError("A handoff was missed or failed, or the event counters reset or wrapped")
    deltas = {}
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
        if not 14 * delta[0] <= delta[1] <= 4095 * delta[0]:
            raise ValueError("Measured bytes are outside the CDM4 handoff length range")
        deltas[h] = delta
    if final[0] - events[0] != sum(n for n, _ in deltas.values()):
        raise ValueError("Total NPU handoffs disagree with the measured packet counts")
    return state, rows, deltas


def check_pool(before, after, expected):
    """Demand progress on every requested lease and reconcile the overall packet count."""
    state, rows, deltas = interval(before, after)
    if not 1 <= expected <= state[1] or len(rows) != expected:
        raise ValueError(f"Expected {expected} active counters and observed {len(rows)}")
    if any(n == 0 for n, _ in deltas.values()):
        raise ValueError("At least one active counter failed to advance")
    return {
        "stable_flows": len(rows),
        "wired_to_wifi": len(rows) - state[3],
        "wifi_to_wifi": state[3],
        "bridges": state[4],
        "alternate": sum(r.place is not None and 0 < r.place < 15 for r in rows.values()),
        "spill": sum(r.place == 15 for r in rows.values()),
        "packets": sum(n for n, _ in deltas.values()),
        "bytes": sum(size for _, size in deltas.values()),
        "mode": state[0],
        "all_advanced": True,
        "rf_verified": False,
    }


def check(before, after, index, direction, packets, size):
    state, rows, deltas = interval(before, after)
    if index not in rows or rows[index].direction != direction:
        raise ValueError("The selected hash and direction must be present before the test")
    if packets <= 0 or size < 14 * packets or size > 4095 * packets:
        raise ValueError("Expected counts are outside the CDM4 handoff length range")
    for h, delta in deltas.items():
        if h != index and delta != (0, 0):
            raise ValueError("Another Wi-Fi egress flow advanced during the isolated burst")
        if h == index and delta != (packets, size):
            raise ValueError(
                f"Observed {delta[0]} handoffs and {delta[1]} bytes on the selected flow"
            )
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
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--flow", help="Five-digit ppe_slot from a redacted snapshot")
    mode.add_argument(
        "--all-active",
        type=int,
        metavar="COUNT",
        help="Require this many stable leases, each with packet and byte progress",
    )
    parser.add_argument("--direction", choices=DIRECTIONS)
    parser.add_argument("--packets", type=int)
    parser.add_argument("--bytes", type=int)
    args = parser.parse_args()
    burst = (args.direction, args.packets, args.bytes)
    if args.flow is not None:
        if not re.fullmatch(r"[0-9a-fA-F]{5}", args.flow) or None in burst:
            parser.error("Use the five-digit ppe_slot with --direction, --packets and --bytes")
    elif any(v is not None for v in burst):
        parser.error("Use the per-flow arguments only with --flow")
    try:
        before, after = args.before.read_text(), args.after.read_text()
        if args.all_active is not None:
            result = check_pool(before, after, args.all_active)
        else:
            result = check(before, after, int(args.flow, 16), *burst)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Unverified interval. {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
