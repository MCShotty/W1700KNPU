"""Offline W27 secondary-return receipt checker. See TRACE_FORMAT.md."""

import argparse
import json
from pathlib import Path

N = 0x4000
U32 = 1 << 32
ENTRY, ACQUIRE_CALL, ACQUIRE, ACQUIRE_RETURN = (
    0x84004D0E, 0x84004D1E, 0x840064B4, 0x84004D22
)
PREWRAP, CURSOR, TAIL, RELEASE = 0x84004D5A, 0x84004D6E, 0x84004D7C, 0x8400651C
SCHEMA = "w27-secondary-return-v1"
FIELDS = set("schema capture path gp held resident held_back ram sites events end".split())


class Invalid(ValueError):
    """The receipt is out of scope or contradicts the expected observation."""


def need(ok, message):
    if not ok:
        raise Invalid(message)


def uint(value, limit, name):
    need(type(value) is int and 0 <= value < limit, f"invalid {name}")
    return value


def pc(value):
    need(uint(value, U32, "PC") % 2 == 0, "unaligned PC")
    return value


def exact(row, expected):
    return type(row) is list and len(row) == len(expected) and all(
        type(a) is type(b) and a == b for a, b in zip(row, expected)
    )


def ram_ranges(records):
    need(type(records) is dict, "ram must be an object")
    need(set("table table_ptr cursor total stats_ptr regular consumer".split()) <= records.keys(),
         "missing required RAM range")
    ranges = {}
    for name, row in records.items():
        need(type(row) is list and len(row) == 3, f"invalid range {name}")
        addr = uint(row[0], U32, f"{name} address")
        need(all(type(text) is str for text in row[1:]), f"expected hex images for {name}")
        try:
            before, after = (bytes.fromhex(text) for text in row[1:])
        except ValueError as e:
            raise Invalid(f"invalid hex image for {name}") from e
        need(0 < len(before) == len(after) <= U32 - addr, f"invalid extent for {name}")
        ranges[name] = addr, before, after
    end = 0
    for addr, before, _ in sorted(ranges.values(), key=lambda r: r[0]):
        need(addr >= end, "RAM ranges overlap")
        end = addr + len(before)
    return ranges


def verify(receipt):
    """Check one normalized capture and return a CPU-only result or raise Invalid."""
    need(type(receipt) is dict and receipt.keys() == FIELDS, "invalid receipt fields")
    need(receipt["schema"] == SCHEMA, "unknown receipt schema")
    capture, path = receipt["capture"], receipt["path"]
    need(type(capture) is str and bool(capture.strip()), "missing capture identifier")
    need(path in ("native", "w27"), "unknown return path")
    gp = uint(receipt["gp"], U32, "entry gp")
    events = receipt["events"]
    need(type(events) is list and bool(events), "missing observations")
    entry = events[0]
    need(type(entry) is list and len(entry) == 4 and entry[:2] == ["entry", ENTRY],
         "expected ordinary public entry")
    raw, caller = uint(entry[2], N, "raw return ID"), pc(entry[3])
    need(uint(receipt["held"], N, "CPU-held ID") == raw, "returned ID is not CPU-held")
    ram = ram_ranges(receipt["ram"])

    def word(name, address, size):
        start, before, _ = ram[name]
        need(start == address and start % size == 0 and len(before) == size,
             f"wrong {name} address, alignment or width")
        return int.from_bytes(before, "little")

    base = word("table_ptr", gp + 0x7E0, 4)
    old = uint(word("cursor", gp + 0x7D8, 2), N, "producer cursor")
    total = word("total", gp + 0x7E4, 4)
    stats = word("stats_ptr", 0x3E901F08, 4)
    need(("stat" in ram) == bool(stats), "stat range must match optional pointer")
    stat = word("stat", stats + 0x18, 4) if stats else None

    start, table, _ = ram["table"]
    offset = base - start
    need(base % 2 == 0 and offset >= 2 and offset + 2 * N + 2 <= len(table),
         "need all 16384 table entries and guard bytes on both sides")
    residents = receipt["resident"]
    need(type(residents) is list, "resident must list occupied slots")
    slots = [uint(i, N, "resident slot") for i in residents]
    if receipt["held_back"] is not None:
        slots.append(uint(receipt["held_back"], N, "held-back slot"))
    need(len(set(slots)) == len(slots) < N - 1 and old not in slots,
         "resident slots must be distinct with a free producer slot and spare capacity")
    ids = {int.from_bytes(table[offset + 2*i:offset + 2*i + 2], "little") for i in slots}
    need(len(ids) == len(slots) and all(i < N for i in ids), "invalid resident token set")
    need(raw not in ids, "return duplicates a resident token")

    body = {"table": 0x84004D44, "total": 0x84004D4C}
    if stats:
        body.update(stat_read=0x84004D54, stat=0x84004D58)
    attributed = {"status", "release"} | (body.keys() if path == "w27" else set())
    supplied = receipt["sites"]
    need(type(supplied) is dict and supplied.keys() == attributed, "wrong attributed sites")
    supplied = {name: pc(value) for name, value in supplied.items()}
    if path == "w27":
        need(all(0x8405981C <= supplied[name] < 0x84059C00 for name in body),
             "critical operation outside the W27 C body")
    sites = {**body, **supplied, "cursor": CURSOR, "caller": caller}
    need(len(set(sites.values())) == len(sites), "observation sites must be distinct")

    # Rules, not observations. A before-cut excludes the named row itself.
    plan = [
        (None, ["entry", ENTRY, raw, caller], None),
        (None, ["acquire-call", ACQUIRE_CALL, ACQUIRE], None),
        ("status", ["status-read", sites["status"]], None),
        (None, ["acquired", ACQUIRE_RETURN, 0], None),
    ]

    def store(phase, offset, size, value):
        plan.append((phase, ["store", sites[phase], ram[phase][0] + offset, size, value],
                     (phase, offset, value.to_bytes(size, "little"))))

    store("table", offset + 2 * old, 2, raw)
    store("total", 0, 4, (total + 1) % U32)
    if stat is not None:
        plan.append((None, ["load", sites["stat_read"], stats + 0x18, 4, stat], None))
        store("stat", 0, 4, (stat + 1) % U32)
    plan.append((None, ["prewrap", PREWRAP, old + 1], None))
    store("cursor", 0, 2, 0 if old + 1 == N else old + 1)
    plan += [
        (None, ["release-tail", TAIL, RELEASE], None),
        ("release", ["release-store", sites["release"]], None),
        ("caller", ["return", caller], None),
    ]
    cuts = {phase: i for i, (phase, _, _) in enumerate(plan) if phase is not None}
    end = receipt["end"]
    complete = exact(end, ["complete"])
    before = None
    if complete:
        count = len(plan)
    else:
        need(type(end) is list and len(end) == 3 and end[0] == "before"
             and type(end[1]) is str and end[1] in cuts, "unsupported end boundary")
        before = end[1]
        need(pc(end[2]) == sites[before], f"wrong pre-instruction PC for {before}")
        count = cuts[before]

    need(len(events) == count, "wrong observation count for boundary")
    expected_ram = {name: bytearray(initial) for name, (_, initial, _) in ram.items()}
    writes = []
    for i, (actual, (phase, expected, patch)) in enumerate(zip(events, plan[:count])):
        need(exact(actual, expected), f"observation {i}: expected {phase or expected[0]}")
        if patch is not None:
            name, offset, data = patch
            expected_ram[name][offset:offset + len(data)] = data
            writes.append(phase)
        elif phase == "release":
            writes.append("release")
    for name, (_, _, after) in ram.items():
        need(expected_ram[name] == after, f"unexpected end image: {name}")

    return dict(capture=capture, path=path, kind="complete" if complete else "prefix",
                before=before, status_reads=int(count > cuts["status"]),
                acquire_return_observed=count > cuts["status"] + 1,
                writes=writes, release_store_observed="release" in writes,
                returned=True if complete else None, stats_present=bool(stats),
                producer_before=old, producer_at_end=int.from_bytes(ram["cursor"][2], "little"),
                wrapped=old == N - 1 and "cursor" in writes)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipts", type=Path, nargs="+")
    args = parser.parse_args(argv)
    reports = []
    for path in args.receipts:
        try:
            with path.open(encoding="utf-8") as source:
                reports.append(verify(json.load(source)))
        except (ValueError, OSError) as e:
            parser.exit(1, f"{path}: {e}\n")
    print(json.dumps(reports, indent=2))


if __name__ == "__main__":
    main()
