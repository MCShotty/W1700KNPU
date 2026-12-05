"""Offline isolation checks for the pinned W27 single-return captures (ACTUAL.md)."""

import hashlib
import json
import os
import re
from collections import namedtuple
from pathlib import Path
import struct


N, R = 0x4000, 0x7000
PAD, SMALL_MAP, REG_MAP = 0x100, 0x9000, 0xF000
RAM, SEM, GP = 0x3E900000, 0x1EC03000, 0x3E9013A8
CURSOR, TABLE, TOTAL = GP + 0x7D8, GP + 0x7E0, GP + 0x7E4
CONSUMER, REG_CURSOR = 0x3E901BA4, GP + 0x7EC
STATS_PTR, STATS = 0x3E901F08, 0x3E904000
SEC_STAT, REG_STAT = STATS + 0x18, STATS + 0x4C
PLACEMENTS = ((0x46240000, 0x46280000), (0x46280000, 0x46240000))
BASES = (RAM, SEM, *PLACEMENTS[0])
CASES = {"empty": (33, 1, 0), "middle": (16, 7, 257),
         "last": (N - 1, 5, N - 1), "last-room": (N - 2, N - 1, N - 2)}
HARTS = (0, 1, 2, 3, 4, 7)
PAIR_SHA = "383c7f15e0180b6d2f443a006e8fe09e595a773747313f91d84fee52ea7cc9a3"
CODE = {
    "parent": "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a",
    "child": "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71",
}
_Expected = namedtuple("_Expected", "small_base regular_base payload ram stores final_secondary")


class CheckError(ValueError):
    """A capture disagreed with the receipt or with a checked invariant."""


def _need(ok, reason):
    if not ok:
        raise CheckError(reason)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _photos(root, refs, cache):
    _need(set(refs) == {hex(base) for base in BASES}, "wrong photograph region keys")
    regions = {}
    for base in BASES:
        pin = refs[hex(base)]
        _need(isinstance(pin, str) and re.fullmatch(r"[0-9a-f]{64}", pin), "bad blob pin")
        if pin not in cache:
            data = (root / "blobs" / pin).read_bytes()
            _need(_sha(data) == pin, "photograph SHA-256 mismatch: " + pin)
            cache[pin] = data
        regions[base] = cache[pin]
    return regions


def _ram_value(regions, address, width):
    ram = regions[RAM]
    offset = address - RAM
    _need(0 <= offset and offset + width <= len(ram), "RAM field outside photograph")
    return int.from_bytes(ram[offset:offset + width], "little")


def _expect(before, row, placement, statistics):
    """Build a byte expectation from the actual, shared preimage, not a seed oracle."""
    sb, rb = PLACEMENTS[placement]
    _need((row["small"], row["regular"]) == (sb + PAD, rb + PAD), "wrong table placements")
    _need(set(before) == set(BASES), "wrong capture regions")
    _need(len(before[sb]) == SMALL_MAP and len(before[rb]) == REG_MAP,
          "table mapping is missing payload or guard/padding bytes")
    spans = sorted((base, base + len(buf)) for base, buf in before.items())
    _need(all(base < end <= 1 << 32 for base, end in spans)
          and all(left[1] <= right[0] for left, right in zip(spans, spans[1:])),
          "empty or overlapping capture mappings")

    slot, occupied, held = row["slot"], row["occupied"], row["held"]
    _need(0 <= slot < N and 0 < occupied < N and 0 <= held < N,
          "invalid secondary slot, occupancy or held ID")
    consumer = (slot - occupied) % N
    _need((_ram_value(before, TABLE, 4), _ram_value(before, CURSOR, 2),
           _ram_value(before, CONSUMER, 2)) == (sb + PAD, slot, consumer),
          "secondary pointer, producer or consumer disagrees with the fixture")
    rslot = row["regular_slot"]
    _need(0 <= rslot < R and _ram_value(before, REG_CURSOR, 2) == rslot,
          "regular producer disagrees with the fixture")
    _need(_ram_value(before, STATS_PTR, 4) == (STATS if statistics else 0),
          "wrong optional statistics pointer")

    payload = before[sb][PAD:PAD + 2 * N]
    tokens = struct.unpack(f"<{N}H", payload)
    # Check the resident arc, including its held-back entry. Stale slots are not
    # resident and no fill word is assumed for them or for any guard byte.
    _need(all(tokens[(consumer + i) % N] == (held + 1 + i) % N for i in range(occupied)),
          "resident arc does not match the checked fixture or excludes the wrong ID")
    _need(tokens[slot] != held, "designated halfword already holds the returned ID")
    offset = 2 * slot
    wanted = payload[:offset] + held.to_bytes(2, "little") + payload[offset + 2:]

    next_slot = (slot + 1) % N
    total = (_ram_value(before, TOTAL, 4) + 1) & 0xFFFFFFFF
    stat = (_ram_value(before, SEC_STAT, 4) + int(statistics)) & 0xFFFFFFFF
    ram_stores = [(TOTAL, 4, total)]
    if statistics:
        ram_stores.append((SEC_STAT, 4, stat))
    ram_stores.append((CURSOR, 2, next_slot))
    ram = bytearray(before[RAM])
    for address, width, value in ram_stores:
        off = address - RAM
        ram[off:off + width] = value.to_bytes(width, "little")
    stores = ((sb + PAD + offset, 2, held), *ram_stores)
    return _Expected(sb, rb, wanted, bytes(ram), stores, [next_slot, total, held, stat])


def _check_image(side, before, after, expected, detail):
    _need(set(after) == set(before) and all(len(after[b]) == len(before[b]) for b in before),
          "after photograph changes mapping extent")
    sb, rb = expected.small_base, expected.regular_base
    end = PAD + 2 * N
    _need(after[sb][:PAD] == before[sb][:PAD], "secondary leading guard changed")
    _need(after[sb][end:] == before[sb][end:], "secondary trailing guard/padding changed")
    _need(after[sb][PAD:end] == expected.payload, "wrong complete secondary payload")
    _need(after[rb] == before[rb], "regular mapping changed (payload or guard/padding)")
    _need(after[RAM] == expected.ram, "RAM differs from exact secondary field updates")

    # The photographs can't detect a wider or transient write that preserves the
    # other bytes. Separately check the observed non-semaphore stores, with widths.
    stores = []
    for pc, mode, address, width, value in detail:
        _need(mode in ("r", "w") and width in (1, 2, 4) and 0 <= value < 1 << (8 * width)
              and 0 <= pc < 1 << 32 and pc % 2 == 0, "invalid PC-bearing access")
        owners = [b for b, buf in before.items() if b <= address and address + width <= b + len(buf)]
        _need(len(owners) == 1, "access outside one complete mapped region")
        if mode == "w" and owners[0] != SEM:
            stores.append((pc, address, width, value))
    _need(tuple(e[1:] for e in stores) == expected.stores, "unexpected non-semaphore write(s)")
    lo, hi = (0x84004D26, 0x84004D5A) if side == "parent" else (0x8405981C, 0x84059854)
    _need(lo <= stores[0][0] < hi and stores[-1][0] == 0x84004D6E,
          "unexpected table-store or native cursor-store PC")


def _check_case(root, cache, row, receipt, placement, statistics):
    _need(row["ops"] == "S" and row["stop"] is None and receipt["halts"] == [None, None],
          "not a complete single return")
    _need(row["before"] == receipt["before"] and set(row["raw"]) == set(CODE),
          "wrong preimage pin or missing image")
    before = _photos(root, row["before"], cache)
    expected = _expect(before, row, placement, statistics)
    _need(receipt["final_secondary"] == expected.final_secondary, "secondary receipt mismatch")
    # Check the addressed regular fields. No regular total offset is needed for
    # the full RAM comparison, which also protects its other unchanged bytes.
    rslot = row["regular_slot"]
    roff = PAD + 2 * rslot
    rv = receipt["final_regular"]
    _need(len(rv) == 4 and (rv[0], rv[2], rv[3]) == (
        rslot, int.from_bytes(before[expected.regular_base][roff:roff + 2], "little"),
        _ram_value(before, REG_STAT, 4)), "regular receipt mismatch")

    for side, record in row["raw"].items():
        detail = record["detail"]
        refs = record["after"]
        _need(record["halt"] is None and refs == receipt["after"]
              and record["stages"] == [[len(detail), refs]]
              and receipt["returns"] == [{"events": len(detail), "regions": refs}],
              side + ": final and returned-stage pins disagree")
        _need(record["program"] == receipt["program"] and record["marks"] == receipt["marks"]
              and record["marks"][-1][:2] == ["S", "returned"]
              and record["source"] == receipt[side + "_source"], side + ": return metadata mismatch")
        # Drop PCs only for the receipt join; keep and use the original detail.
        _need([event[1:] for event in detail] == receipt["events"], side + ": access receipt mismatch")
        try:
            _check_image(side, before, _photos(root, refs, cache), expected, detail)
        except CheckError as error:
            raise CheckError(f"{side}: {error}") from error


def check():
    """Check all 24 healthy singles in W27_HERE/W27_REPLAY; return a small report."""
    _need(os.environ.get("W27_HERE") and os.environ.get("W27_REPLAY"),
          "W27_HERE and W27_REPLAY are required for actual capture checks")
    here, root = Path(os.environ["W27_HERE"]), Path(os.environ["W27_REPLAY"])
    pair_bytes = (here / "PAIR.json").read_bytes()
    _need(_sha(pair_bytes) == PAIR_SHA, "not the pinned W27 pair")
    pair = json.loads(pair_bytes)
    _need(pair["physical"] is False and
          (pair["build"]["parent_code"], pair["build"]["code"]) == (CODE["parent"], CODE["child"]),
          "wrong published CODE identities")
    hashed_code = {}
    for side, pin in CODE.items():
        path = os.environ.get("W27_" + side.upper() + "_CODE")
        if path:
            _need(_sha(Path(path).read_bytes()) == pin, side + ": CODE SHA-256 mismatch")
        hashed_code[side] = bool(path)

    histories = json.loads((here / "HISTORIES.json").read_bytes())
    returns = json.loads((here / "RETURN.json").read_bytes())
    _need(histories["pair"] == returns["pair"] == PAIR_SHA and histories["physical"] is False
          and returns["physical"] is False and returns["device_owned_ids"] == 0
          and returns["modeled_callees"] == [] and returns["kind"] == "return"
          and returns["capacity"] == {"secondary": N, "regular": R}, "wrong history/return scope")
    index_bytes = (root / "index.json").read_bytes()
    _need(_sha(index_bytes) == histories["index"], "replay index SHA-256 mismatch")
    index = json.loads(index_bytes)
    _need({k: len(v) for k, v in index.items()} == histories["cases"] ==
          {"return": 24, "prefix": 12, "dual": 12}, "wrong history index coverage")
    names = {f"h{hart}:{kind}" for hart in HARTS for kind in CASES}
    _need(set(index["return"]) == set(returns["cases"]) == names, "wrong single-case keys")

    cache, counts = {}, [0, 0]
    for hart in HARTS:
        for i, (kind, params) in enumerate(CASES.items()):
            name = f"h{hart}:{kind}"
            placement, statistics = bool(i % 2), bool((hart + i) % 2)
            row, receipt = index["return"][name], returns["cases"][name]
            _need(receipt["hart"] == hart and receipt["placement"] is placement
                  and receipt["statistics"] is statistics
                  and (row["slot"], row["occupied"], row["held"]) == params
                  == (receipt["old_slot"], receipt["resident"], receipt["held_id"]),
                  name + ": wrong single-case metadata")
            try:
                _check_case(root, cache, row, receipt, placement, statistics)
            except CheckError as error:
                raise CheckError(f"{name}: {error}") from error
            counts[placement] += 1

    return {
        "cases": sum(counts), "index_sha256": histories["index"], "pair_sha256": PAIR_SHA,
        "images": {side: {"cases": sum(counts), "code_sha256": pin,
                          "code_file_hashed": hashed_code[side]} for side, pin in CODE.items()},
        "placements": [{"small": hex(s + PAD), "regular": hex(r + PAD), "cases": count}
                       for (s, r), count in zip(PLACEMENTS, counts)],
        "table_bytes": {"secondary": 2 * N, "regular": 2 * R,
                        "leading_guard": PAD, "trailing_guard_and_padding": SMALL_MAP - PAD - 2 * N},
        "physical": False, "device_owned_ids": 0,
        "scope": ("Pinned single-return photos and captured stores: exact secondary halfword, "
                  "both full table mappings and unchanged RAM outside named secondary updates. "
                  "Nonzero harts use modeled mhartid. Prefix/dual contents, hardware and redirected "
                  "packet paths are not tested."),
    }
