"""Read-only W27 role 08 check of host-recorded passive secondary-return cuts.

PREFIX_FULL has independent completed single-S controls. The replay index has
PC-bearing passive histories and content-addressed non-stack snapshots. No
firmware, guest code, capture generator, or device interface is used here.
"""

import hashlib
import json
import os
from pathlib import Path
import re


class EvidenceError(ValueError):
    """Missing, inconsistent, or out-of-scope evidence."""


PAIR_PIN = "383c7f15e0180b6d2f443a006e8fe09e595a773747313f91d84fee52ea7cc9a3"
COUNTS = {"return": 24, "prefix": 12, "dual": 12}
SIDES = ("parent", "child")
# Counts are events *before* the named memory instruction, not through it.
CUTS = {"status": 2, "table": 7, "total": 8, "stat": 10, "cursor": 11, "release": 13}
RAM, SEM, GP = 0x3e900000, 0x1ec03000, 0x3e9013a8
CURSOR, TABLE, TOTAL = GP + 0x7d8, GP + 0x7e0, GP + 0x7e4
REG_CURSOR = GP + 0x7ec
CONSUMER, DESC, STAT_PTR = 0x3e901ba4, 0x3e901ba8, 0x3e901f08
STATS, STAT = 0x3e904000, 0x3e904018
CAP, REG_CAP = 0x4000, 0x7000
U32 = 0xffffffff
# The observed semaphore offsets for these two scenes only.
PORTS = {0: (0x74, 0x274), 7: (0xc74, 0xe74)}
REQ = SEM + 0x1f4
LINK = 0x46510010
MARKS = [
    ["S", "public", 0x84004d0e, LINK],
    ["S", "acquire", 0x840064b4, 0x84004d22],
    ["S", "acquired", 0x84004d22, 0x84004d22],
    ["S", "release", 0x8400651c, LINK],
]
SOURCE = [["S", 0x8405981c, 0x8405980c]]
HEX_SHA = re.compile(r"[0-9a-f]{64}")


def _need(ok, where, message):
    if not ok:
        raise EvidenceError(f"{where}: {message}")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _is_sha(value):
    return isinstance(value, str) and HEX_SHA.fullmatch(value) is not None


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "JSON", f"duplicate key {key!r}")
        result[key] = value
    return result


def _json(path):
    data = path.read_bytes()
    try:
        document = json.loads(data, object_pairs_hook=_unique)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"{path.name}: invalid JSON") from exc
    _need(isinstance(document, dict), path.name, "expected an object")
    return _sha(data), document


def _layout(row, where):
    small, regular = row["small"], row["regular"]
    _need(all(type(n) is int and 0x100 <= n <= U32 and n % 0x1000 == 0x100
              for n in (small, regular)), where, "invalid table data starts")
    layout = {RAM: None, SEM: None, small - 0x100: 0x9000, regular - 0x100: 0xf000}
    _need(len(layout) == 4, where, "region bases collide")
    return layout


class _Photos:
    def __init__(self, root):
        self.root = root
        self.cache = {}

    def load(self, refs, layout, where):
        _need(isinstance(refs, dict) and set(refs) == {hex(b) for b in layout},
              where, "not the four complete region references")
        result = {}
        for base, size in sorted(layout.items()):
            pin = refs[hex(base)]
            _need(_is_sha(pin), where, f"invalid digest for region {base:#x}")
            if pin not in self.cache:
                data = (self.root / pin).read_bytes()
                _need(_sha(data) == pin, where, f"blob digest mismatch for {base:#x}")
                self.cache[pin] = data
            data = self.cache[pin]
            _need(len(data) > 0 and len(data) % 0x1000 == 0
                  and (size is None or len(data) == size)
                  and base + len(data) <= U32 + 1, where, f"bad extent at {base:#x}")
            _need(all(prior + len(buf) <= base for prior, buf in result.items()),
                  where, "overlapping regions")
            result[base] = data
        return result


def _locate(regions, address, width, where):
    for base, data in regions.items():
        off = address - base
        if 0 <= off and off + width <= len(data):
            return data, off
    raise EvidenceError(f"{where}: out-of-region access at {address:#x} width {width}")


def _read(regions, address, width, where):
    data, off = _locate(regions, address, width, where)
    return int.from_bytes(data[off:off + width], "little")


def _pins(regions):
    return {hex(b): _sha(data) for b, data in regions.items()}


def _apply(before, detail, where):
    """Check observed reads and apply only observed writes to private copies."""
    _need(isinstance(detail, list), where, "no ordered event list")
    memory = {base: bytearray(data) for base, data in before.items()}
    for i, event in enumerate(detail):
        ctx = f"{where}, event {i}"
        _need(isinstance(event, list) and len(event) == 5, ctx, "not a PC-bearing event")
        pc, mode, address, width, value = event
        _need(all(type(n) is int for n in (pc, address, width, value))
              and 0 < pc <= U32 and pc % 2 == 0 and 0 <= address <= U32
              and mode in ("r", "w") and width in (2, 4) and 0 <= value < 1 << (8 * width),
              ctx, "invalid event fields")
        data, off = _locate(memory, address, width, ctx)
        payload = value.to_bytes(width, "little")
        if mode == "r":
            _need(data[off:off + width] == payload, ctx, "observed read differs from snapshot plus prior writes")
        else:
            data[off:off + width] = payload
    return {base: bytes(data) for base, data in memory.items()}


def _scene(row, public, control, before, hart, where):
    _need(public["hart"] == hart and public["placement"] is bool(hart)
          and public["statistics"] is True, where, "wrong prefix scene")
    _need(row["ops"] == "S" and row["stop"] == where.split(":")[1], where, "not the named passive S cut")
    slot, occupied, held = row["slot"], row["occupied"], row["held"]
    _need(all(type(n) is int for n in (slot, occupied, held))
          and (slot, occupied, held) == (CAP - 1, 5, CAP - 1)
          and (slot, occupied, held) == (public["old_slot"], public["resident"], public["held_id"]),
          where, "wrong secondary ring metadata")
    _need(_is_sha(control["program"]) and public["program"] == control["program"],
          where, "wrong completed caller program")
    _need(_read(before, TABLE, 4, where) == row["small"]
          and _read(before, CURSOR, 2, where) == slot
          and _read(before, STAT_PTR, 4, where) == STATS,
          where, "secondary fixture not backed by the before bytes")
    reg_slot = row["regular_slot"]
    _need(type(reg_slot) is int and 0 <= reg_slot < REG_CAP
          and _read(before, REG_CURSOR, 2, where) == reg_slot,
          where, "wrong regular sibling cursor")
    consumer = _read(before, CONSUMER, 2, where)
    _need(0 <= consumer < CAP and (slot - consumer) % CAP == occupied,
          where, "wrong resident arc")
    residents = {_read(before, row["small"] + 2 * ((consumer + i) % CAP), 2, where)
                 for i in range(occupied)}
    _need(len(residents) == occupied and held not in residents and all(n < CAP for n in residents),
          where, "the held ID is not separate from valid resident IDs")


def _ports(hart):
    return tuple(SEM + offset for offset in PORTS[hart])


def _check_control(ctrl, row, before, hart):
    """Validate cut semantics against the complete measured event streams."""
    where = f"PREFIX_FULL h{hart}"
    status, release = _ports(hart)
    table_store = row["small"] + 2 * row["slot"]
    shapes = [
        ("r", DESC, 4), ("w", REQ, 4), ("r", status, 4),
        ("r", TABLE, 4), ("r", CURSOR, 2), ("r", TOTAL, 4), ("r", STAT_PTR, 4),
        ("w", table_store, 2), ("w", TOTAL, 4), ("r", STAT, 4), ("w", STAT, 4),
        ("w", CURSOR, 2), ("r", DESC, 4), ("w", release, 4),
    ]
    _need(set(ctrl["cuts"]) == set(CUTS), where, "wrong control cut set")
    for side in SIDES:
        ctx = f"{where} {side}"
        detail = ctrl[side]
        after = _apply(before, detail, ctx)
        _need([tuple(e[1:4]) for e in detail] == shapes, ctx, "full S access order or widths differ")
        # These checks constrain measured values; no event (including the
        # completed status read) is inserted into any passive stream.
        expected = {
            0: 0x1d, 1: (hart << 8) | 0x40, 2: 0x10000 | (hart << 8),
            7: row["held"], 8: (detail[5][4] + 1) & U32,
            10: (detail[9][4] + 1) & U32, 11: (row["slot"] + 1) % CAP,
            12: 0x1d, 13: hart << 8,
        }
        _need(all(detail[i][4] == value for i, value in expected.items()),
              ctx, "inconsistent normal acquisition, publication, or release values")
        _need((detail[2][0], detail[11][0], detail[13][0])
              == (0x840064f4, 0x84004d6e, 0x84006554), ctx, "wrong native status/cursor/release site")
        _need(_pins(after) == ctrl["after"], ctx, "observed writes do not account for the full after hashes")
        for name, count in CUTS.items():
            cut = ctrl["cuts"][name]
            _need(type(cut["events"]) is int and cut["events"] == count
                  and cut[f"{side}_next"] == detail[count], ctx, f"wrong completed cut record for {name}")
    _need([e[1:] for e in ctrl["parent"]] == [e[1:] for e in ctrl["child"]],
          where, "completed observable accesses differ by side")


def _same_before(index_refs, public_refs, control_refs, where):
    _need(index_refs == public_refs == control_refs, where,
          "before hashes differ; cannot use this as an exact same-scene control")


def _compare_cut(detail, halt, full, count, where):
    _need(0 <= count < len(full), where, "no next instruction in the completed control")
    _need(isinstance(detail, list) and len(detail) == count,
          where, "wrong event count before the cut")
    _need(detail == full[:count], where, "not the exact PC-bearing prefix")
    _need(type(halt) is int and halt == full[count][0],
          where, "halt is not at the next unexecuted memory instruction")


def _passive(row, public, ctrl, before, layout, photos, hart, phase, where):
    count = CUTS[phase]
    status, release = _ports(hart)
    halt_pcs, status_reads, completed_photos = {}, [], []
    _need(set(row["raw"]) == set(SIDES) and public["returns"] == [],
          where, "wrong sides or a published passive return")
    for i, side in enumerate(SIDES):
        ctx = f"{where} {side}"
        raw = row["raw"][side]
        detail, halt = raw["detail"], raw["halt"]
        _need(raw["program"] == ctrl["program"], ctx, "caller program hash differs")
        _compare_cut(detail, halt, ctrl[side], count, ctx)
        _need(halt == public["halts"][i] and [e[1:] for e in detail] == public["events"],
              ctx, "recorded halt or observed accesses disagree with PREFIX.json")
        marks = MARKS[:2 if phase == "status" else 4 if phase == "release" else 3]
        source = SOURCE if side == "child" and phase != "status" else []
        _need(raw["marks"] == public["marks"] == marks
              and raw["source"] == public[f"{side}_source"] == source and raw["stages"] == [],
              ctx, "wrong logical marks, body entry, or passive return stage")
        seen_status = any(e[1:4] == ["r", status, 4] for e in detail)
        _need(seen_status == (phase != "status") and not any(e[1:3] == ["w", release] for e in detail),
              ctx, "status or release access on the wrong side of the stop")
        _need(raw["after"] == public["after"], ctx, "after references disagree with PREFIX.json")
        after = photos.load(raw["after"], layout, ctx)
        _need(_apply(before, detail, ctx) == after, ctx, "passive photos differ beyond observed stores")
        final = [_read(after, at, width, ctx) for at, width in (
            (CURSOR, 2), (TOTAL, 4), (row["small"] + 2 * row["slot"], 2), (STAT, 4)
        )]
        _need(final == public["final_secondary"], ctx, "secondary fields disagree with the bytes")
        halt_pcs[side] = hex(halt)
        status_reads.append(seen_status)
        completed_photos.append(raw["after"] == ctrl["after"])
    return {
        "control": f"h{hart}", "events_per_side": count, "halt_pc": halt_pcs,
        "status_read": all(status_reads), "release_helper_entered": phase == "release",
        "release_write_observed": False, "caller_returned": False,
        "photos_equal_completed": all(completed_photos),
    }


def _check(here, replay):
    pair_pin, _ = _json(here / "PAIR.json")
    _need(pair_pin == PAIR_PIN, "PAIR.json", "not the published pair")
    _, manifest = _json(here / "HISTORIES.json")
    index_pin, index = _json(replay / "index.json")
    _need(manifest["pair"] == pair_pin and manifest["index"] == index_pin
          and manifest["physical"] is False, "HISTORIES.json", "pair/index pin or scope mismatch")
    _need(set(index) == set(COUNTS) and all(isinstance(bucket, dict) for bucket in index.values()),
          "index.json", "wrong history buckets")
    inventory = {kind: len(rows) for kind, rows in index.items()}
    _need(inventory == manifest["cases"] == COUNTS, "index.json", "wrong history inventory")

    prefix_pin, prefix = _json(here / "PREFIX.json")
    full_pin, full = _json(here / "PREFIX_FULL.json")
    _need(prefix["pair"] == full["pair"] == pair_pin and full["prefix"] == prefix_pin,
          "PREFIX_FULL.json", "pair/prefix binding differs")
    _need(prefix["kind"] == "prefix" and prefix["physical"] is False and full["physical"] is False
          and full["resumed"] is False and prefix["modeled_callees"] == []
          and type(prefix["device_owned_ids"]) is int and prefix["device_owned_ids"] == 0
          and prefix["capacity"] == {"secondary": CAP, "regular": REG_CAP},
          "prefix records", "fixture scope or capacities differ")
    keys = {f"h{hart}:{phase}" for hart in PORTS for phase in CUTS}
    controls = full["controls"]
    _need(set(index["prefix"]) == set(prefix["cases"]) == keys
          and set(controls) == {f"h{hart}" for hart in PORTS}, "prefix records", "wrong case/control keys")

    photos = _Photos(replay / "blobs")
    results = {}
    for hart in PORTS:
        ctrl = controls[f"h{hart}"]
        for phase in CUTS:
            key = f"h{hart}:{phase}"
            row, public = index["prefix"][key], prefix["cases"][key]
            _same_before(row["before"], public["before"], ctrl["before"], key)
            layout = _layout(row, key)
            before = photos.load(row["before"], layout, key)
            _scene(row, public, ctrl, before, hart, key)
            if phase == "status":  # once per scene, using the same verified before bytes
                _check_control(ctrl, row, before, hart)
            results[key] = _passive(row, public, ctrl, before, layout, photos, hart, phase, key)
    return {
        "checked_cases": len(results), "controls": sorted(controls), "cases": results,
        "index_inventory": inventory,
        "inputs_sha256": {"PAIR.json": pair_pin, "PREFIX.json": prefix_pin,
                          "PREFIX_FULL.json": full_pin, "index.json": index_pin},
        "comparison": "Each side is an exact PC-bearing prefix of its completed single-S control, "
                      "with equal caller-program and four verified before-region hashes.",
        "physical": False, "device_owned_ids": 0, "resumed": False,
        "scope": "Offline, non-stack observations only; other index buckets inventoried, not verified. "
                 "Full-control after hashes were checked against its measured writes. "
                 "No status read at the status cut; no passive caller returned. "
                 "Only read-only mhartid is modeled for the nonzero hart.",
    }


def check():
    """Check the twelve hosted cuts; return a compact JSON-serializable report."""
    here, replay = os.environ.get("W27_HERE"), os.environ.get("W27_REPLAY")
    _need(bool(here and replay), "environment", "W27_HERE and W27_REPLAY are required")
    try:
        return _check(Path(here), Path(replay))
    except (OSError, KeyError, TypeError, IndexError) as exc:
        raise EvidenceError(f"missing or malformed local evidence: {exc}") from exc
