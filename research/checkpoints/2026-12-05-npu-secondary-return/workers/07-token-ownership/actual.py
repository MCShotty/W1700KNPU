"""Offline ownership check of W27's captured single secondary returns.

Consumes the pinned replay index, public records and content-addressed photos.
The producer/consumer words define the initial resident arc; table words
outside that arc are stale for ownership purposes. No guest code is run.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import struct

N, R = 0x4000, 0x7000
PAD, SMALL_MAP, REGULAR_MAP = 0x100, 0x9000, 0xF000
RAM, SEM, GP = 0x3E900000, 0x1EC03000, 0x3E9013A8
CURSOR, TABLE, TOTAL = GP + 0x7D8, GP + 0x7E0, GP + 0x7E4
CONSUMER, REGULAR_CURSOR = 0x3E901BA4, GP + 0x7EC
STATS_PTR, STATS = 0x3E901F08, 0x3E904000
STAT = STATS + 0x18
PUBLISH_PC = 0x84004D6E
SIDES = ("parent", "child")
SINGLES = {f"h{h}:{k}" for h in (0, 1, 2, 3, 4, 7)
           for k in ("empty", "middle", "last", "last-room")}
PARENT = "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a"
CHILD = "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71"


def _need(ok, reason):
    if not ok:
        raise ValueError(reason)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _word(ram, addr, width):
    off = addr - RAM
    _need(0 <= off and off + width <= len(ram), "RAM word outside photo")
    return int.from_bytes(ram[off:off + width], "little")


def _photos(root, refs, bases, cache):
    _need(set(refs) == {hex(b) for b in bases}, "wrong region bases")
    image = {}
    for base in bases:
        pin = refs[hex(base)]
        _need(isinstance(pin, str) and re.fullmatch(r"[0-9a-f]{64}", pin),
              "invalid region digest")
        if pin not in cache:
            data = (root / "blobs" / pin).read_bytes()
            _need(_sha(data) == pin, "region blob SHA-256 mismatch")
            cache[pin] = data
        image[base] = cache[pin]
    return image


def _prove(before, after, row):
    """Prove the endpoint transition and return the allowed non-semaphore stores."""
    small, regular = row["small"], row["regular"]
    sb, rb = small - PAD, regular - PAD
    bases = {RAM, SEM, sb, rb}
    _need(len(bases) == 4 and before.keys() == after.keys() == bases,
          "missing or aliased regions")
    _need(all(0 <= b < b + len(before[b]) <= 2**32 and
              len(before[b]) == len(after[b]) for b in bases), "region extent changed")
    ordered = sorted(bases)
    _need(all(b + len(before[b]) <= c for b, c in zip(ordered, ordered[1:])),
          "overlapping region extents")
    _need(len(before[sb]) == SMALL_MAP and len(before[rb]) == REGULAR_MAP,
          "not the complete padded table mappings")

    first, last = before[RAM], after[RAM]
    slot = _word(first, CURSOR, 2)
    consumer = _word(first, CONSUMER, 2)
    held = row["held"]
    _need(_word(first, TABLE, 4) == small and slot == row["slot"] and
          0 <= slot < N and 0 <= consumer < N, "invalid secondary table or cursors")
    _need(0 <= held < N, "held ID outside secondary namespace")
    _need(_word(first, REGULAR_CURSOR, 2) == row["regular_slot"] < R,
          "wrong regular producer")
    count = (slot - consumer) % N
    _need(0 < count < N and count == row["occupied"], "bad initial resident distance")
    old_slots = tuple((consumer + i) % N for i in range(count))
    old_table, new_table = before[sb], after[sb]
    old_words = struct.unpack_from(f"<{N}H", old_table, PAD)
    old_ids = tuple(old_words[i] for i in old_slots)
    # Scan every resident, including any token withheld from reads.
    _need(held not in old_ids, "held ID is already resident before return")
    _need(all(i < N for i in old_ids) and len(set(old_ids)) == count,
          "invalid or duplicate ID in initial resident arc")

    target = PAD + 2 * slot
    end = PAD + 2 * N
    _need(old_table[:PAD] == new_table[:PAD] and old_table[end:] == new_table[end:],
          "secondary guard bytes changed")
    _need(old_table[PAD:target] == new_table[PAD:target] and
          old_table[target + 2:end] == new_table[target + 2:end],
          "secondary non-target words changed")
    _need(before[rb] == after[rb], "regular table mapping (including guards) changed")

    new_slot = _word(last, CURSOR, 2)
    _need(new_slot == (slot + 1) % N and _word(last, CONSUMER, 2) == consumer,
          "not a one-slot publish at the unchanged consumer")
    after_count = (new_slot - consumer) % N
    # The bounded append from N-1 yields N, not zero. Cursor equality alone
    # would not establish this; the old arc and the append are checked here.
    if after_count == 0 and count == N - 1:
        after_count = N
    new_slots = tuple((consumer + i) % N for i in range(after_count))
    _need(new_slots == old_slots + (slot,) and slot not in old_slots,
          "resident slot set did not gain just the old producer slot")
    new_words = struct.unpack_from(f"<{N}H", new_table, PAD)
    _need(tuple(new_words[i] for i in new_slots) == old_ids + (held,),
          "resident values did not gain just the held ID")

    ptr = _word(first, STATS_PTR, 4)
    _need(ptr in (0, STATS), "unexpected statistics pointer")
    updates = [(TOTAL, 4, (_word(first, TOTAL, 4) + 1) & 0xFFFFFFFF)]
    if ptr:
        updates.append((STAT, 4, (_word(first, STAT, 4) + 1) & 0xFFFFFFFF))
    updates.append((CURSOR, 2, new_slot))
    prev = 0
    for addr, width, want in sorted(updates):
        off = addr - RAM
        _need(first[prev:off] == last[prev:off], "RAM outside secondary fields changed")
        _need(_word(last, addr, width) == want, "wrong secondary field update")
        prev = off + width
    _need(first[prev:] == last[prev:], "RAM outside secondary fields changed")

    result = dict(held_id=held, consumer=consumer, old_slot=slot, new_slot=new_slot,
                  resident_before=count, resident_after=after_count, statistics=bool(ptr))
    return result, [(small + 2 * slot, 2, held)] + updates


def _detail(before, detail, published, allowed):
    """Cross-check the captured events, retaining PCs for the cursor-store check."""
    nonsem_writes = []
    for pc, mode, addr, width, value in detail:
        _need(type(pc) is int and mode in ("r", "w") and width in (1, 2, 4, 8) and
              0 <= value < 1 << (8 * width), "invalid non-stack event")
        regions = [b for b, data in before.items() if b <= addr and addr + width <= b + len(data)]
        _need(len(regions) == 1, "event outside photographed regions")
        if mode == "w" and regions[0] != SEM:
            nonsem_writes.append((pc, addr, width, value))
    # Dropping PC is solely a comparison to RETURN.json's event representation.
    _need([event[1:] for event in detail] == published, "events differ from RETURN.json")
    _need([w[1:] for w in nonsem_writes] == allowed,
          "unexpected non-semaphore stores or store order")
    _need(nonsem_writes[-1][0] == PUBLISH_PC, "cursor store not at the native SH PC")


def _case(root, row, record, cache):
    _need(row["ops"] == "S" and row["stop"] is None and set(row["raw"]) == set(SIDES),
          "not a complete single secondary return")
    _need((row["slot"], row["occupied"], row["held"]) ==
          (record["old_slot"], record["resident"], record["held_id"]),
          "single-return parameters differ from RETURN.json")
    _need(row["before"] == record["before"] and record["halts"] == [None, None],
          "before photos or stop metadata differ")
    bases = {RAM, SEM, row["small"] - PAD, row["regular"] - PAD}
    before = _photos(root, row["before"], bases, cache)
    for side in SIDES:
        raw = row["raw"][side]
        refs, detail = raw["after"], raw["detail"]
        _need(refs == record["after"] and raw["halt"] is None and
              raw["stages"] == [[len(detail), refs]] and
              record["returns"] == [{"events": len(detail), "regions": refs}],
              "after photos not at the sole recorded caller return")
        _need(raw["marks"] == record["marks"] and raw["program"] == record["program"] and
              raw["source"] == record[side + "_source"], "run provenance differs")
        after = _photos(root, refs, bases, cache)
        result, allowed = _prove(before, after, row)
        _need(result["statistics"] is record["statistics"] and record["final_secondary"] ==
              [result["new_slot"], _word(after[RAM], TOTAL, 4), result["held_id"],
               _word(after[RAM], STAT, 4)], "secondary photo fields differ from RETURN.json")
        _detail(before, detail, record["events"], allowed)
    # Both sides passed, and both sets of after refs matched the same record.
    return result


def check():
    """Return a compact JSON-serializable review of all 24 actual single cases."""
    here, root = Path(os.environ["W27_HERE"]), Path(os.environ["W27_REPLAY"])
    pair_bytes = (here / "PAIR.json").read_bytes()
    pair, pair_pin = json.loads(pair_bytes), _sha(pair_bytes)
    histories = json.loads((here / "HISTORIES.json").read_bytes())
    returns = json.loads((here / "RETURN.json").read_bytes())
    _need(pair["build"]["parent_code"] == PARENT and pair["build"]["code"] == CHILD and
          histories["pair"] == returns["pair"] == pair_pin, "wrong W27 pair binding")
    _need(returns["kind"] == "return" and returns["capacity"] == {"secondary": N, "regular": R}
          and histories["physical"] is False and returns["physical"] is False and
          returns["device_owned_ids"] == 0, "unexpected fixture scope")
    index_bytes = (root / "index.json").read_bytes()
    index_pin = _sha(index_bytes)
    _need(index_pin == histories["index"], "replay index SHA-256 mismatch")
    index = json.loads(index_bytes)
    _need({k: len(v) for k, v in index.items()} == histories["cases"] ==
          {"return": 24, "prefix": 12, "dual": 12}, "unexpected index case counts")
    _need(set(index["return"]) == set(returns["cases"]) == SINGLES, "wrong single-case coverage")
    cases, cache = {}, {}
    for key in sorted(SINGLES):
        try:
            record = returns["cases"][key]
            _need(record["hart"] == int(key.split(":")[0][1:]), "wrong recorded hart")
            cases[key] = _case(root, index["return"][key], record, cache)
        except (ValueError, KeyError, OSError, TypeError) as exc:
            raise ValueError(f"{key}: {exc}") from exc
    return dict(index_sha256=index_pin, kind="return", case_count=len(cases),
                sides=list(SIDES), cases=cases, physical=False, device_owned_ids=0,
                residency_basis="Counts derived from the full before arc (including held-back) "
                                "and the observed one-slot append, not from cursor equality alone.",
                scope="Pinned single-return photos and captured non-stack events only. "
                      "Both table guards and siblings checked, not semaphore invariance. "
                      "The verifier runs no guest code and checks neither pop/readability, "
                      "other histories, nor hardware behavior.")
