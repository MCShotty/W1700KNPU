"""Read-only audit of the W27 dual-return photographs and PC-bearing detail.

Uses the recorder's public receipts and private local evidence, not its oracle.
No firmware, emulator, or device I/O is needed.
"""

import hashlib
import json
import os
import re
import struct
from dataclasses import dataclass
from pathlib import Path


RAM, SEM, GP = 0x3e900000, 0x1ec03000, 0x3e9013a8
STATS_PTR, STATS = 0x3e901f08, 0x3e904000
S_CONSUMER, R_CAPACITY = 0x3e901ba4, 0x3e900bc0
CALLER, ACQUIRE, RELEASE = 0x46510000, 0x840064b4, 0x8400651c
S_SELECT, S_JOIN, S_PUBLISH = 0x84059800, 0x84004d5a, 0x84004d6e
STATUS_PC, HELPER_END = 0x840064f4, 0x8400655c
SIDES = ("parent", "child")
BANK = {0: 0, 2: 0x800, 7: 0xc00}
COUNTS = {"return": 24, "prefix": 12, "dual": 12}
IMAGES = {
    "parent": "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a",
    "child": "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71",
}


@dataclass(frozen=True)
class Pool:
    capacity: int
    producer: int
    pointer: int
    total: int
    lock: int
    descriptor: int
    stat_offset: int
    public: int
    site: int
    body: int
    body_link: int


# S addresses from ACTUAL/INTERFACES and secondary_run; R fields, protocol
# addresses and public links are the corresponding measured fields in DUAL.
S = Pool(0x4000, GP+0x7d8, GP+0x7e0, GP+0x7e4, GP+0x800, 29, 0x18,
         0x84004d0e, 0x84004d22, 0x8405981c, 0x8405980c)
R = Pool(0x7000, GP+0x7ec, GP+0x7dc, GP+0x808, GP+0x81c, 20, 0x4c,
         0x84004b96, 0x84004baa, 0x84058c18, 0x84058c0c)
POOL = {"S": S, "R": R}
S_BODY_BYTES = 56


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _sha(buf):
    return hashlib.sha256(buf).hexdigest()


def _digest(s):
    return isinstance(s, str) and re.fullmatch(r"[0-9a-f]{64}", s) is not None


def _indexed(replay, pin):
    buf = (replay / "index.json").read_bytes()
    _need(_digest(pin) and _sha(buf) == pin, "index.json does not match HISTORIES.json")
    return json.loads(buf)


class _Photos:
    def __init__(self, replay):
        self.blobs = replay / "blobs"
        self.cache = {}

    def read(self, refs, layout, where):
        _need(set(refs) == {hex(at) for at in layout}, where + ": photo bases")
        out = {}
        for at, size in layout.items():
            pin = refs[hex(at)]
            _need(_digest(pin), where + ": invalid region digest")
            if pin not in self.cache:
                buf = (self.blobs / pin).read_bytes()
                _need(_sha(buf) == pin, where + ": region blob digest mismatch")
                self.cache[pin] = buf
            buf = self.cache[pin]
            _need(len(buf) > 0 and len(buf) % 0x1000 == 0 and
                  (size is None or len(buf) == size), where + ": region extent")
            out[at] = buf
        bases = sorted(out)
        _need(all(lo+len(out[lo]) <= hi for lo, hi in zip(bases, bases[1:])) and
              len(out[RAM]) >= STATS+0x50-RAM and len(out[SEM]) >= 0xe78,
              where + ": incomplete or overlapping regions")
        return out


def _span(photo, at, width):
    for base, buf in photo.items():
        if base <= at and at+width <= base+len(buf):
            return base, at-base
    raise ValueError(f"Access outside photographed regions: {at:#x}/{width:#x}")


def _read(photo, at, width):
    base, off = _span(photo, at, width)
    return int.from_bytes(photo[base][off:off+width], "little")


def _table(photo, data, capacity):
    base, off = _span(photo, data, capacity*2)
    return struct.unpack_from(f"<{capacity}H", photo[base], off)


def _resident(photo, small, count, where):
    consumer = _read(photo, S_CONSUMER, 2)
    producer = _read(photo, S.producer, 2)
    n = S.capacity
    # Equal cursors at a full boundary are not evidence of an empty queue.
    # The extent starts at the verified initial distance and is advanced
    # only after observing the actual put to the prior producer slot.
    _need(consumer < n and 0 < count <= n and (consumer+count) % n == producer,
          where + ": secondary resident extent")
    slots = _table(photo, small, n)
    ids = (slots+slots)[consumer:consumer+count]
    _need(len(set(ids)) == count and all(i < n for i in ids),
          where + ": invalid or duplicate resident secondary ID")
    return ids


def _marks(ops):
    out = []
    for i, op in enumerate(ops, 1):
        p, link = POOL[op], CALLER+16*i
        out.extend([[op, "public", p.public, link],
                    [op, "acquire", ACQUIRE, p.site],
                    [op, "acquired", p.site, p.site],
                    [op, "release", RELEASE, link],
                    [op, "returned", link, link]])
    return out


def _pc_ok(pc, role, op, side):
    if role == "acq":
        return ACQUIRE <= pc < RELEASE and pc != STATUS_PC
    if role == "status":
        return pc == STATUS_PC
    if role == "rel":
        return RELEASE <= pc < HELPER_END
    if op == "S":
        if role == "cursor":
            return pc == S_PUBLISH
        if side == "child":
            return S.body <= pc < S.body+S_BODY_BYTES
        return S.site < pc < S_JOIN
    # For R only a public-routine/C-path range check; the exact shared
    # R detail is also compared across images and across orders.
    return R.public <= pc < S.public or R.body_link-12 <= pc < S_SELECT


def _phase(events, before, after, row, hart, op, side, occupied, where):
    p = POOL[op]
    table, slot, ticket = ((row["small"], row["slot"], row["held"]) if op == "S"
                           else (row["regular"], row["regular_slot"], row["regular_ticket"]))
    _need(0 <= ticket < p.capacity and 0 <= slot < p.capacity and
          _read(before, p.pointer, 4) == table and _read(before, p.producer, 2) == slot and
          _read(before, p.lock, 4) == p.descriptor, where + ": entry fields")
    stat_ptr = _read(before, STATS_PTR, 4)
    _need(stat_ptr in (0, STATS), where + ": statistics pointer")
    stat_at = stat_ptr+p.stat_offset if stat_ptr else None
    cell = table+2*slot
    old_cell = _read(before, cell, 2)
    _need(old_cell != ticket, where + ": destination already has the returned ID")
    total = _read(before, p.total, 4)
    new_slot = (slot+1) % p.capacity
    bump = lambda v: (v+1) & 0xffffffff
    h = hart << 8
    req = SEM+0x180+4*p.descriptor
    status = SEM+BANK[hart]+4*p.descriptor
    # Expected access constraints, not a replacement for the event stream.
    # Only the recorded events are replayed against the prior photograph.
    expect = [
        ("acq", "r", p.lock, 4, p.descriptor), ("acq", "w", req, 4, h|0x40),
        ("status", "r", status, 4, 0x10000|h),
    ]
    if op == "R":
        expect += [("body", "r", p.producer, 2, slot),
                   ("body", "r", R_CAPACITY, 4, R.capacity),
                   ("body", "r", p.pointer, 4, table)]
    else:
        expect += [("body", "r", p.pointer, 4, table), ("body", "r", p.producer, 2, slot)]
    expect += [("body", "r", p.total, 4, total), ("body", "r", STATS_PTR, 4, stat_ptr),
               ("body", "w", cell, 2, ticket), ("body", "w", p.total, 4, bump(total))]
    cursor = ("cursor", "w", p.producer, 2, new_slot)
    if op == "R":
        expect.append(cursor)
    if stat_at is not None:
        stat = _read(before, stat_at, 4)
        expect += [("body", "r", stat_at, 4, stat), ("body", "w", stat_at, 4, bump(stat))]
    if op == "S":
        expect.append(cursor)
    expect += [("rel", "r", p.lock, 4, p.descriptor), ("rel", "w", status+0x200, 4, h)]
    _need(len(events) == len(expect), where + ": phase access count at return cut")
    live = {base: bytearray(buf) for base, buf in before.items()}
    written = set()
    stores = 0
    for i, ((pc, mode, at, width, value), (role, *want)) in enumerate(zip(events, expect)):
        _need([mode, at, width, value] == want and _pc_ok(pc, role, op, side),
              f"{where}: wrong access/value/PC at phase event {i}")
        base, off = _span(live, at, width)
        if mode == "r":
            _need(int.from_bytes(live[base][off:off+width], "little") == value,
                  f"{where}: read disagrees with photographed/replayed bytes at event {i}")
        else:
            live[base][off:off+width] = value.to_bytes(width, "little")
            written.update(range(at, at+width))
            stores += 1
    _need(live == after, where + ": access replay does not reproduce complete return photo")

    old_s = _resident(before, row["small"], occupied, where)
    new_count = occupied + (op == "S")
    if op == "S":
        _need(ticket not in old_s and occupied < S.capacity, where + ": no room or ID already resident")
    _need(_read(after, S_CONSUMER, 2) == _read(before, S_CONSUMER, 2) and
          _resident(after, row["small"], new_count, where) == old_s + ((ticket,) if op == "S" else ()),
          where + ": secondary inventory did not retain just the expected append")
    old_r = _table(before, row["regular"], R.capacity)
    new_r = _table(after, row["regular"], R.capacity)
    # The schema gives a regular producer and a physical slot vector, not
    # a regular resident count. Do not treat stale slots as owned IDs.
    want_r = old_r[:slot] + (ticket,) + old_r[slot+1:] if op == "R" else old_r
    _need(new_r == want_r, where + ": regular slot inventory")
    effect = {
        "op": op, "stores": stores, "secondary_resident": new_count,
        "slot_change": [slot, old_cell, _read(after, cell, 2)],
        "producer": _read(after, p.producer, 2), "total": _read(after, p.total, 4),
        "stat": None if stat_at is None else [_read(before, stat_at, 4), _read(after, stat_at, 4)],
    }
    return effect, written


def _final(photo, p, table, slot):
    return [_read(photo, p.producer, 2), _read(photo, p.total, 4),
            _read(photo, table+2*slot, 2), _read(photo, STATS+p.stat_offset, 4)]


def _case(name, public, row, photos):
    hart_s, placement_s, ops = name.split(":")
    hart, placement = int(hart_s[1:]), placement_s == "1"
    _need(public["hart"] == hart and public["placement"] is placement and
          public["statistics"] is placement and public["halts"] == [None, None], name + ": scenario")
    _need(row["ops"] == ops and row["stop"] is None and set(row["raw"]) == set(SIDES),
          name + ": dual schedule must run to both returns on both images")
    s0 = (S.capacity-1, 5, S.capacity-1) if placement else (S.capacity-2, S.capacity-1, S.capacity-2)
    small, regular = (0x46240100, 0x46280100)[::(-1 if placement else 1)]
    _need((row["small"], row["regular"], row["regular_slot"], row["regular_ticket"]) ==
          (small, regular, R.capacity-(2 if placement else 1), R.capacity-1) and
          (row["slot"], row["occupied"], row["held"]) == s0 ==
          (public["old_slot"], public["resident"], public["held_id"]), name + ": fixture metadata")
    _need(_digest(public["program"]) and row["before"] == public["before"], name + ": public input pins")
    layout = {RAM: None, SEM: None, small-256: 0x9000, regular-256: 0xf000}
    before = photos.read(row["before"], layout, name+" before")
    shape = {at: len(buf) for at, buf in before.items()}
    _need(_read(before, STATS_PTR, 4) == (STATS if placement else 0), name + ": measured stats selection")
    _need(row["held"] not in _resident(before, small, s0[1], name), name + ": held ID already resident")
    sides = {}
    for side in SIDES:
        where = f"{name}/{side}"
        obs = row["raw"][side]
        _need(obs["halt"] is None and obs["program"] == public["program"], where + ": halt or caller digest")
        _need(obs["marks"] == public["marks"] == _marks(ops), where + ": wrong caller marks/resume links")
        source = [[op, POOL[op].body, POOL[op].body_link] for op in ops if side == "child" or op == "R"]
        _need(obs["source"] == public[side+"_source"] == source, where + ": wrong compiled entry/link")
        stages, detail = obs["stages"], obs["detail"]
        _need(len(stages) == 2 and all(len(st) == 2 and type(st[0]) is int for st in stages),
              where + ": need two actual return photographs")
        _need(0 < stages[0][0] < stages[1][0] == len(detail), where + ": noncontiguous return cuts")
        _need(stages == [[r["events"], r["regions"]] for r in public["returns"]] and
              obs["after"] == public["after"], where + ": public return/photo mismatch")
        _need(all(isinstance(e, list) and len(e) == 5 and all(type(e[i]) is int for i in (0, 2, 3, 4)) and
                  e[0] % 2 == 0 and e[1] in ("r", "w") and e[3] in (2, 4) and
                  e[2] % e[3] == 0 and 0 <= e[4] < 1 << (8*e[3]) for e in detail), where + ": malformed detail")
        _need([e[1:] for e in detail] == public["events"], where + ": detail projection differs from DUAL")
        snaps = [photos.read(refs, shape, where+" return") for _, refs in stages]
        final = photos.read(obs["after"], shape, where+" after")
        _need(snaps[-1] == final and stages[-1][1] == obs["after"], where + ": final is not the second return")
        _need(_final(final, S, small, s0[0]) == public["final_secondary"] and
              _final(final, R, regular, row["regular_slot"]) == public["final_regular"], where + ": final fields")
        occupied, prior, start = s0[1], before, 0
        effects, segments, footprints = [], {}, {}
        for i, op in enumerate(ops):
            end = stages[i][0]
            segments[op] = detail[start:end]
            effect, footprints[op] = _phase(segments[op], prior, snaps[i], row, hart, op, side,
                                             occupied, where+"/"+op)
            effect.update(event_end=end, resume=obs["marks"][5*i+4][2])
            effects.append(effect)
            occupied, prior, start = effect["secondary_resident"], snaps[i], end
        _need(footprints["S"].isdisjoint(footprints["R"]), where + ": overlapping write inventories")
        sides[side] = (snaps, segments, effects)
    a, b = (sides[side] for side in SIDES)
    _need(a[0] == b[0] and a[2] == b[2] and a[1]["R"] == b[1]["R"], name + ": cross-image effects")
    _need(a[1]["S"][:3] == b[1]["S"][:3] and a[1]["S"][-3:] == b[1]["S"][-3:],
          name + ": secondary native acquisition/cursor/release detail changed")
    return before, sides, {"program": public["program"], "phases": a[2]}


def check():
    """Qualify the 12 dual schedules on both recorded image lanes, or raise."""
    here, replay = (Path(os.environ[name]) for name in ("W27_HERE", "W27_REPLAY"))
    receipt = json.loads((here / "HISTORIES.json").read_bytes())
    dual = json.loads((here / "DUAL.json").read_bytes())
    pair_bytes = (here / "PAIR.json").read_bytes()
    build = json.loads(pair_bytes)["build"]
    pair_pin = _sha(pair_bytes)
    _need(receipt["pair"] == dual["pair"] == pair_pin, "receipt pair pins differ")
    body = build["sections"][".put_text"]
    _need(build["parent_code"] == IMAGES["parent"] and build["code"] == IMAGES["child"] and
          (body["pc"], body["bytes"]) == (S.body, S_BODY_BYTES), "published image identity/body")
    _need(receipt["cases"] == COUNTS and receipt["physical"] is False and dual["physical"] is False and
          dual["kind"] == "dual" and dual["device_owned_ids"] == 0 and dual["modeled_callees"] == [] and
          dual["capacity"] == {"secondary": S.capacity, "regular": R.capacity}, "receipt scope")
    index = _indexed(replay, receipt["index"])
    _need(set(index) == set(COUNTS) and all(isinstance(index[k], dict) and len(index[k]) == n
                                          for k, n in COUNTS.items()), "index coverage")
    groups = [f"h{h}:{p}:" for h in BANK for p in (0, 1)]
    names = {g+ops for g in groups for ops in ("SR", "RS")}
    _need(set(index["dual"]) == set(dual["cases"]) == names, "missing/extra dual case")
    photos = _Photos(replay)
    cases, programs = {}, {}
    for name in sorted(names):
        row = index["dual"][name]
        cases[name] = _case(name, dual["cases"][name], row, photos)
        sig = (row["ops"], row["held"], row["regular_ticket"])
        digest = cases[name][2]["program"]
        _need(programs.setdefault(sig, digest) == digest, name + ": caller digest for identical schedule/IDs")
    _need(len(set(programs.values())) == len(programs), "different caller schedules/IDs have one digest")
    for group in groups:
        before_sr, sr, summary_sr = cases[group+"SR"]
        before_rs, rs, summary_rs = cases[group+"RS"]
        _need(before_sr == before_rs and summary_sr["program"] != summary_rs["program"], group+"order inputs/caller")
        for side in SIDES:
            stages_sr, phases_sr, _ = sr[side]
            stages_rs, phases_rs, _ = rs[side]
            _need(stages_sr[0] != stages_rs[0] and stages_sr[-1] == stages_rs[-1] and phases_sr == phases_rs,
                  group+side+": order-dependent phase or final bytes")
    report = {
        "pair": pair_pin, "index": receipt["index"], "recorded_code": dict(IMAGES),
        "schedules": len(cases), "image_histories": 2*len(cases), "returns": 4*len(cases),
        "commuting_pairs_per_image": len(groups), "cases": {k: v[2] for k, v in cases.items()},
        "scope": "Fully allocated CPU-owned fixtures; full non-stack photos and recorded detail for dual only.",
        "continuity": "One caller digest and two linked returns per image/schedule, with the first return photo serving as the second phase input. The reviewed recorder uses one execution in a fresh VM per (schedule, image); SR and RS are separate replays from common initial bytes. VM identity is not recorded.",
        "return_limits": "The recorder checks return transfer, zero result and preserved ABI before marking; raw register histories are not supplied.",
        "inventory_limits": "Secondary resident arc includes held-back entries; regular verification is positional slot inventory, not a claim about stale-slot residency.",
        "modeled_input": "Read-only hart identity for nonzero harts only.",
        "physical": False, "device_owned_ids": 0,
    }
    _need(len(json.dumps(report, separators=(",", ":")).encode()) < 12*1024, "report exceeds budget")
    return report
