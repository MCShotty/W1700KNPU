"""Observe W26's direct reset -> W25 put caller in the canonical offline replay.

Importing this module needs only the standard library and w26_handoff. The
optional actual_inputs() path trusts the local canonical replay and CPU VM,
not a supplied 'same_guest' flag, a pair of snapshots, or a historical digest.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from importlib import import_module
import json
import os
from pathlib import Path
from struct import pack, unpack_from
import sys
from unittest.mock import patch

from w26_handoff import EvidenceError, HALFWORDS, U32

N, R = HALFWORDS["secondary"], HALFWORDS["regular"]
BOOT_LOOPS = (("small", "secondary", N, 0x84004EDE, 0x8A, 0x84004ECA),
              ("regular", "regular", R, 0x84004F02, 0x12, 0x84004EEE),
              ("zero", "scratch", R, 0x84004F28, 0x1D, 0x84004F2C))


def _need(ok, message):
    if not ok:
        raise EvidenceError(message)


def _sha(data):
    return sha256(data).hexdigest()


@lru_cache(maxsize=3)
def _fill(key):
    n = {"small": N, "regular": R, "zero": R}[key]
    values = range(n) if key != "zero" else (0,) * n
    ordered = sha256()
    for i, value in enumerate(values):
        ordered.update(pack("<IH", 2 * i, value))
    return pack(f"<{n}H", *values), ordered.hexdigest()


@dataclass(frozen=True)
class _Table:
    base: int
    pointer: int
    consumer: int
    producer: int
    entries: int
    mapped_bytes: int

    @property
    def mapping(self):
        return self.base - 0x100, self.mapped_bytes


@dataclass(frozen=True)
class _Plan:
    caller: int
    reset: int
    put: int
    acq: int
    rel: int
    put_link: int                    # put's internal acquire return, not the public link
    secondary: _Table
    regular: _Table
    ram: int
    sem: int
    limit_word: int
    total_word: int
    old_producer: int
    ticket: int
    code: bytes                     # original six caller instructions, no sentinel

    @property
    def ranges(self):
        return ((self.ram, 0x5000), (self.sem, 0x1000),
                self.secondary.mapping, self.regular.mapping)

    @property
    def path(self):
        c = self.caller
        return (c, c + 4, self.reset, c + 8, c + 12, c + 16, c + 20, self.put, c + 24)

    def marks(self):
        c = self.caller
        a, b = 0x84004E2C, 0x84004E38
        return [["reset", self.reset, c + 8], ["acquire-A", self.acq, a], ["acquired-A", a, a],
                ["acquire-B", self.acq, b], ["acquired-B", b, b], ["release-A", self.rel, 0x84004E66],
                ["release-B", self.rel, c + 8], ["reset-return", c + 8, 0], ["put", self.put, c + 24],
                ["acquire-put", self.acq, self.put_link], ["release-put", self.rel, c + 24],
                ["put-return", c + 24, 0]]


def _ticket_code(ticket):
    hi = (ticket + 0x800) & 0xFFFFF000
    lo = (ticket - hi) & 0xFFF
    return pack("<II", hi | (10 << 7) | 0x37, (lo << 20) | (10 << 15) | (10 << 7) | 0x13)


@dataclass(frozen=True)
class _Sample:
    pc: int
    ra: int
    a0: int
    abi: tuple
    ram: dict                       # copied fixture RAM with immutable values
    event_index: int


class _DirectCaller:
    """One start, one fixed guest reader, one ordered stream of live hook visits.

    Only public and caller PCs are retained. All instructions from reset's
    actual resume up to put's public entry must be the four caller words.
    """

    def __init__(self, plan, read, registers):
        _need(len(plan.code) == 24 and plan.code[8:16] == _ticket_code(plan.ticket),
              "not the direct caller with a guest-loaded ticket")
        spans = sorted((a, a + n) for a, n in plan.ranges)
        _need(all(0 <= a < b <= U32 for a, b in spans) and
              all(b <= c for (_, b), (c, _) in zip(spans, spans[1:])), "overlapping fixture mappings")
        for table, n in ((plan.secondary, N), (plan.regular, R)):
            _need(table.entries == n and table.base % 2 == 0 and 0x100 + 2 * n <= table.mapped_bytes,
                  "wrong role span for the fixture")
        self.plan, self._read, self._regs = plan, read, registers
        self._path = plan.path
        self._index = self._events = self._bridge_writes = 0
        self._started = self._finished = self._bad_path = False
        self._samples: list[_Sample] = []

    def start(self):
        _need(not self._started, "one VM execution per witness")
        self._started = True

    @property
    def in_bridge(self):
        return 4 <= self._index <= 7

    def fixture_event(self):
        self._events += 1
        _need(self._events <= N + 256, "fixture event budget exceeded")

    def guest_store(self):
        if self.in_bridge:
            self._bridge_writes += 1
            raise EvidenceError("guest store in direct caller bridge")

    def visit(self, pc, width):
        try:
            self._visit(pc, width)
        except Exception:
            self._bad_path = True
            raise

    def _visit(self, pc, width):
        i, p = self._index, self.plan
        _need(self._started and not self._finished and i < len(self._path), "execution outside witness")
        if i in (3, 8) and pc != self._path[i]:  # inside one of the two calls
            _need(pc not in (p.reset, p.put) and not p.caller <= pc < p.caller + 4096,
                  "out-of-order public entry or caller resume")
            return
        _need(pc == self._path[i], "unexpected instruction in direct caller path")
        if i in (0, 1, 3, 4, 5, 6):
            off = pc - p.caller
            _need(width == 4 and bytes(self._read(pc, 4)) == p.code[off:off + 4], "caller instruction mismatch")
        if i in (2, 3, 4, 5, 7, 8):
            ra, a0, abi = self._regs()
            if i in (2, 3, 4, 5):
                _need(ra == p.caller + 8, "wrong reset public link/resume")
            else:
                _need(ra == p.caller + 24, "wrong put public link/resume")
            if i in (3, 8):
                _need(a0 == 0, "missing ordinary public return")
            if i in (4, 5, 7):
                hi = (p.ticket + 0x800) & 0xFFFFF000
                _need(a0 == (hi if i == 4 else p.ticket), "wrong guest-loaded held token")
            if i in (2, 3, 7, 8):
                ram = {a: bytes(self._read(a, n)) for a, n in p.ranges}
                _need(all(len(ram[a]) == n for a, n in p.ranges), "short fixture snapshot")
                self._samples.append(_Sample(pc, ra, a0, tuple(abi), ram, self._events))
        self._index += 1

    def finish(self):
        _need(self._started and not self._finished, "no single observed replay to finish")
        self._finished = True


class _GuestProbe:
    """Narrow proxy around the canonical VM. Adds read-only hooks, never maps new RAM.

    Canonical callbacks get the same guest proxy, so all their setup writes go
    through it as well. No host memory writes/remaps are available after start.
    """

    def __init__(self, raw, runtime, plan, hart):
        self._raw, self._runtime, self._hart = raw, runtime, hart

        def regs():
            def read(i):
                return raw.reg_read(runtime.X[i]) & U32
            return read(1), read(10), tuple(read(i) for i in runtime.w25.ABI)

        self.journal = _DirectCaller(plan, raw.mem_read, regs)
        # Installed before the canonical hooks, including its final emu_stop hook.
        raw.hook_add(runtime.UC_HOOK_CODE, lambda vm, pc, n, _: self.journal.visit(pc, n), begin=1, end=0)
        raw.hook_add(runtime.UC_HOOK_MEM_WRITE, lambda *args: self.journal.guest_store(), begin=1, end=0)

    def hook_add(self, kind, fn, *, begin, end):
        r = self._runtime
        # s10 installs exactly these combined hooks on the same fixture ranges
        # for its ordered event list; its stack is outside that event list.
        logged = kind == (r.UC_HOOK_MEM_READ | r.UC_HOOK_MEM_WRITE)

        def relay(_vm, *args):
            if logged:
                self.journal.fixture_event()
            return fn(self, *args)

        return self._raw.hook_add(kind, relay, begin=begin, end=end)

    def mem_map(self, *args):
        _need(not self.journal._started, "host remap after guest start")
        return self._raw.mem_map(*args)

    def mem_write(self, *args):
        _need(not self.journal._started, "host memory patch after guest start")
        return self._raw.mem_write(*args)

    def mem_read(self, *args):
        return self._raw.mem_read(*args)

    def reg_read(self, reg):
        return self._raw.reg_read(reg)

    def reg_write(self, reg, value):
        if self.journal._started:
            # Only allow the register-only mhartid model already used by s10.
            r = self._runtime
            pc = r.p.prev.HARTID
            _need(self.journal._index in (3, 8) and self._hart != 0 and self.reg_read(r.PC) == pc and
                  (reg, value) in ((r.X[10], self._hart), (r.PC, pc + 4)), "unexpected live register override")
        return self._raw.reg_write(reg, value)

    def emu_start(self, begin, end, *, count):
        _need(begin == self.journal.plan.caller and end == 0 and 0 < count <= 350000, "unexpected execution bounds")
        self.journal.start()
        self._raw.emu_start(begin, end, count=count)
        self.journal.finish()

    def emu_stop(self):
        return self._raw.emu_stop()


def _word(ram, address, width):
    for base, data in ram.items():
        i = address - base
        if 0 <= i <= len(data) - width:
            return int.from_bytes(data[i:i + width], "little")
    raise EvidenceError("fixture word outside snapshot")


def _body(ram, table):
    return ram[table.mapping[0]][0x100:0x100 + 2 * table.entries]


def _cursors(ram, table):
    return [_word(ram, table.consumer, 2), _word(ram, table.producer, 2)]


def _span_writes(rows, table):
    start, end = table.base, table.base + 2 * table.entries
    return [(i, row) for i, row in enumerate(rows)
            if row[0] == "w" and row[1] < end and row[1] + row[2] > start]


def verify_continuous_handoff(witness, trace, before):
    """Check one runtime observation against one canonical compare() result.

    The observer is trusted in-process, not a serialization format. A trace
    dictionary and snapshots alone cannot manufacture this witness.
    """
    _need(type(witness) is _DirectCaller, "need one direct-caller observation, not standalone snapshots")
    _need(not witness._bad_path and not witness._bridge_writes, "invalid observed caller path or bridge store")
    _need(witness._finished and witness._index == len(witness._path) and len(witness._samples) == 4,
          "missing sequential public completion in one execution")
    p = witness.plan
    entry, middle, put_entry, final = witness._samples
    _need(all(s.abi == entry.abi for s in witness._samples), "public ABI changed")
    _need(trace["marks"] == p.marks() and trace["ret"] == 0 and trace["halt"] is None,
          "missing ordinary public/helper links or returns in canonical trace")
    _need(before == entry.ram and trace["stages"] == [middle.ram] and trace["after"] == final.ram,
          "canonical snapshots differ from same-VM samples")
    _need(middle.ram == put_entry.ram, "exact intermediate bytes changed before put entry")
    rows = trace["events"]
    cut = middle.event_index
    _need(type(rows) is list and entry.event_index == 0 and 0 < cut < len(rows) <= N + 256 and
          cut == put_entry.event_index and final.event_index == len(rows), "events not partitioned by the true resumes")
    _need(all(type(row) is list and len(row) == 4 and row[0] in ("r", "w") and
              all(type(v) is int for v in row[1:]) and 0 <= row[1] <= U32 and row[2] in (1, 2, 4) and
              0 <= row[3] < 1 << (8 * row[2]) for row in rows), "invalid ordered memory event")
    reset_rows, put_rows = rows[:cut], rows[cut:]
    sec, reg = p.secondary, p.regular
    for table in (sec, reg):
        _need(all(_word(s.ram, table.pointer, 4) == table.base for s in witness._samples),
              "table pointer no longer binds to its role")
    sec_writes, reg_writes = _span_writes(reset_rows, sec), _span_writes(put_rows, reg)
    _need(len(sec_writes) == N and all(row == ["w", sec.base + 2 * i, 2, i]
                                     for i, (_, row) in enumerate(sec_writes)) and
          ["r", sec.pointer, 4, sec.base] in reset_rows[:sec_writes[0][0]] and
          not _span_writes(put_rows, sec) and not _span_writes(reset_rows, reg), "secondary/regular reset footprint mismatch")
    sec_at = sec.mapping[0]
    orig_sec = entry.ram[sec_at]
    sec_end = 0x100 + 2 * N
    _need(middle.ram[sec_at] == orig_sec[:0x100] + _fill("small")[0] + orig_sec[sec_end:] == final.ram[sec_at] and
          _cursors(middle.ram, sec) == _cursors(final.ram, sec) == [0, 0], "wrong secondary post-fill state")

    # The regular fixture is explicitly configured; the independent fill bound
    # alone would say nothing about its capacity or the ownership of this ID.
    _need(all(_word(s.ram, p.limit_word, 4) == R for s in witness._samples), "wrong explicit regular fixture limit")
    c, old = _cursors(put_entry.ram, reg)
    _need(old == p.old_producer and 0 <= old < R and 0 <= c < R and (old - c) % R == 4 and
          _cursors(entry.ram, reg) == [c, old], "regular pre-use cursor mismatch")
    reg_at = reg.mapping[0]
    _need(entry.ram[reg_at] == middle.ram[reg_at], "reset touched the separate regular mapping")
    resident = [unpack_from("<H", _body(put_entry.ram, reg), 2 * ((c + i) % R))[0] for i in range(4)]
    _need(resident == [0, 1, 2, 3] and 0 <= p.ticket < R and p.ticket not in resident and put_entry.a0 == p.ticket,
          "ticket is not the fixture's held CPU ID")
    slot = reg.base + 2 * old
    old_value = _word(put_entry.ram, slot, 2)
    _need(old_value != p.ticket and len(reg_writes) == 1 and reg_writes[0][1] == ["w", slot, 2, p.ticket] and
          ["r", reg.pointer, 4, reg.base] in put_rows[:reg_writes[0][0]], "wrong held-token write to old producer slot")
    at = slot - reg_at
    prior = put_entry.ram[reg_at]
    producer = (old + 1) % R
    _need(final.ram[reg_at] == prior[:at] + pack("<H", p.ticket) + prior[at + 2:] and
          _cursors(final.ram, reg) == [c, producer], "regular slot, cursor or guard changed unexpectedly")
    _need([_word(s.ram, p.total_word, 4) for s in witness._samples] == [U32, U32, U32, 0], "wrong fixture total")

    points = dict(zip(("reset_entry", "reset_resume", "put_entry", "put_resume"), witness._samples))
    return {"status": "observed_same_guest", "same_guest": True, "external_drain": "not_assessed",
            "caller_pcs": list(p.path),
            "public": [{"call": k, "entry": a.pc, "link": a.ra, "resumed_at": b.pc, "return": b.a0}
                       for k, a, b in (("reset", entry, middle), ("put", put_entry, final))],
            "continuity": {"exact_boundary_equal": True, "canonical_intermediate_matches": True,
                           "bridge_events": put_entry.event_index - cut, "guest_bridge_writes": 0,
                           "host_memory_patches": 0,
                           "snapshot_sha256_by_range": {key: {hex(a): _sha(data) for a, data in s.ram.items()}
                                                        for key, s in points.items()}},
            "tables": {role: {"pointer_slot": t.pointer, "base": t.base, "halfwords": t.entries,
                              "cursor_slots": {"consumer": t.consumer, "producer": t.producer},
                              "cursors": {key: _cursors(s.ram, t) for key, s in points.items()},
                              "sha256": {key: _sha(_body(s.ram, t)) for key, s in points.items()}}
                       for role, t in (("secondary", sec), ("regular", reg))},
            "secondary_stores": len(sec_writes), "regular_stores": len(reg_writes),
            "regular_put": {"fixture_limit": R, "old_producer": old, "new_producer": producer,
                            "slot_address": slot, "old_slot_value": old_value, "new_slot_value": p.ticket,
                            "held_id": p.ticket, "resident_before": 4, "readable_before": 3,
                            "resident_after": 5, "readable_after": 4},
            "event_counts": {"reset": cut, "put": len(rows) - cut, "total": len(rows)}}


def _boot_sequence(loops, reads):
    fields = [["store", name, 4, value] for name, value in (
        ("secondary-pop-selector", 0x1C), ("secondary-pop-companion", 0),
        ("secondary-put-selector", 0x1D), ("secondary-put-companion", 0),
        ("regular-pop-selector", 0x13), ("regular-pop-companion", 0),
        ("regular-put-selector", 0x14), ("regular-put-companion", 0))]
    def fill(key):
        return ["fill", key, loops[key]["halfwords"], loops[key]["ordered"]]
    return fields + [
        ["getter", 0x8A, 0x84004ECA], ["store", "secondary-pointer", 4, "8a"], fill("small"),
        ["store", "secondary-consumer", 2, 0], ["store", "secondary-producer", 2, 0],
        ["getter", 0x12, 0x84004EEE], ["store", "regular-pointer", 4, "12"], fill("regular"),
        ["resident", *reads[0]],
        *(event for read in reads[1:] for event in (["wait", 100, 0x84004F16], ["resident", *read])),
        fill("zero"), ["getter", 0x1D, 0x84004F2C], ["store", "last-pointer", 4, "1d"],
        ["store", "regular-consumer", 2, 0], ["store", "regular-producer", 2, 0]]


def _cold_report(boot, pair_hash, view_hashes, build):
    """Verify the s9 export, never rerun cold boot or issue a live owner record."""
    _need(boot.get("schema") == "w26-pool-cold/v1" and boot.get("pair") == pair_hash and
          boot.get("scope") == "two-loader-resets/normal-cold/pre-use-pool-initialization" and
          all(boot.get(k) is False for k in ("physical", "forced_ready", "observer_writes")), "wrong cold PAIR or scope")
    summaries, sequences = {}, []
    symbols = build["symbols"]
    for side in ("parent", "child"):
        pre = boot["cohorts"][side]["pre"]
        _need(tuple(pre[k]["sha256"] for k in ("code", "runtime_data")) == view_hashes[side], "wrong cold image view")
        row = boot["initializer"][side]
        _need(row["public"] == [["entry", 0, 0x84004E76, 0x84000170], ["returned", 0, 0x84000170, 0]] and
              row["reinit_public_entries"] == 0 and row["pointer_publications_match"] is True,
              "cold builder has no verified public completion/publication")
        ids_links = [[gid, link] for *_, gid, link in BOOT_LOOPS]
        getters = row["getters"]
        _need(len(getters) == 3 and [g[:2] for g in getters] == ids_links and
              all(len(g) == 3 and type(g[2]) is int and 0 < g[2] <= U32 and g[2] % 16 == 0 for g in getters),
              "wrong cold getter order, links or ABI")
        reads, waits = row["resident_reads"], row["wait_entries"]
        _need(type(waits) is int and 1 <= waits <= 4096 and reads ==
              [[0x84004F0A, False]] + [[0x84004F16, False]] * (waits - 1) + [[0x84004F16, True]] and
              all(type(read[1]) is bool for read in reads), "wrong cold resident wait chronology")
        loops = row["loops"]
        _need(set(loops) == {"small", "regular", "zero"} and row["rejoin_order"] == ["small", "regular", "zero"],
              "wrong cold loop order")
        sources = row["sources"]
        _need(len(sources) == (3 if side == "child" else 0), "wrong cold source invocation count")
        roles = {}
        for i, (key, role, n, resume, _, _) in enumerate(BOOT_LOOPS):
            loop = loops[key]
            data, ordered = _fill(key)
            _need(loop["halfwords"] == n and loop["rejoin"] == resume and loop["all_registers_matched"] is True and
                  loop["ordered"] == ordered and loop["contents"] == _sha(data), f"cold {role} pass mismatch")
            pcs = loop["store_pcs"]
            if side == "child":
                src, route = symbols["w26_zero_fill" if key == "zero" else "w26_index_fill"], symbols[f"w26_{key}_route"]
                s = sources[i]
                _need(s["loop"] == key and s["count"] == n and s["entry"] == src["pc"] and
                      route["pc"] <= s["link"] - 4 < s["link"] <= route["pc"] + route["bytes"] and
                      0 < len(pcs) <= src["bytes"] // 2 and all(src["pc"] <= pc < src["pc"] + src["bytes"] for pc in pcs),
                      f"missing cold source call/stores for {role}")
            else:
                _need(pcs == [build["loops"][key]["site"]], f"wrong native cold store site for {role}")
            roles[role] = {"stores": n, "rejoin": resume, "contents_sha256": loop["contents"],
                           "ordered_sha256": ordered}
        sequence = row.get("sequence")
        stores = None
        if "sequence" in row:
            _need(sequence == _boot_sequence(loops, reads), "cold fixed-field/loop chronology mismatch")
            stores = sum(e[0] == "store" for e in sequence)
            _need(stores == 15, "wrong cold fixed-field store count")
        sequences.append(sequence)
        summaries[side] = {"public": row["public"], "getter_ids": [g[0] for g in getters], "passes": roles,
                           "resident_reads": len(reads), "wait_entries": waits, "fixed_field_stores": stores,
                           "pointer_publications_match": True, "reinit_public_entries": 0}
    _need(sequences[0] == sequences[1] and summaries["parent"] == summaries["child"], "cold builder traces disagree")
    return {"origin": "archived-cold-builder", "live_owner_link_to_replay": False,
            "pointer_bases_exported": False, "fixed_field_chronology": "verified" if sequences[0] is not None else
            "unavailable_in_record", "images": summaries}


def _read(path, bound=1 << 20):
    with path.open("rb") as f:
        data = f.read(bound + 1)
    _need(len(data) <= bound, f"oversized local input: {path.name}")
    return data


def _views(p):
    # The canonical cache is normal. Also accept its documented export layout
    # when both explicitly supplied CODE paths point into the same export.
    cache = p.CACHE
    supplied = {key: Path(os.environ[f"W26_{key.upper()}_CODE"]).resolve()
                for key in ("parent", "child") if f"W26_{key.upper()}_CODE" in os.environ}
    if not (cache / "child" / "CODE").is_file() and len(supplied) == 2:
        export = supplied["child"].parent.parent
        if all(path == export / key / "CODE" for key, path in supplied.items()):
            cache = export
    for side in ("selected", "parent", "child"):
        for name in ("CODE", "DATA"):
            size = (cache / side / name).stat().st_size
            _need(0 < size <= 8 << 20, "canonical view exceeds input bounds")
    images = p.views() if cache == p.CACHE else p.views(cache)
    for key, path in supplied.items():
        _need(_read(path, 8 << 20) == images[key][0], f"supplied {key} CODE is not the canonical loaded view")
    return images


def _pair_build(pair, previous, images, p):
    b = pair["build"]
    parent, child = images["parent"][0], images["child"][0]
    _need(pair.get("physical") is False and pair.get("production_selected") is False and
          b["parent"] == _sha(previous) and (_sha(parent), _sha(child)) == (b["parent_code"], b["code"]),
          "wrong W25/W26 PAIR")
    if "W26_ELF" in os.environ:
        _need(_sha(_read(Path(os.environ["W26_ELF"]), 8 << 20)) == b["elf"], "wrong linked W26 ELF")
    sections = b["sections"]
    _need(set(sections) == {".pool_routes", ".pool_text", *(f".hook_{key}" for key in p.LOOPS)}, "wrong PAIR sections")
    for name, row in sections.items():
        at, n = row["pc"], row["bytes"]
        i = at - p.BASE
        _need(n > 0 and 0 <= i <= len(child) - n and _sha(child[i:i + n]) == row["sha256"],
              f"wrong PAIR section bytes: {name}")
    _need(b["loops"] == {key: dict(site=site, join=join, old_word=old, halfwords=n)
                          for key, (site, join, old, n) in p.LOOPS.items()}, "wrong PAIR loop metadata")
    for key, (site, _, old, _) in p.LOOPS.items():
        hook = sections[f".hook_{key}"]
        off = site - p.BASE
        _need(hook["pc"] == site and hook["bytes"] == 4 and parent[off:off + 4].hex() == old, "wrong native store site")
    syms = b["symbols"]
    route_names = {f"w26_{k}_route" for k in p.LOOPS}
    _need(set(syms) == route_names | {"w26_index_fill", "w26_zero_fill"}, "wrong PAIR symbols")
    for name, s in syms.items():
        sec = sections[".pool_routes" if name in route_names else ".pool_text"]
        _need(p.START <= sec["pc"] <= s["pc"] < s["pc"] + s["bytes"] <= sec["pc"] + sec["bytes"] <= p.END,
              f"out-of-range PAIR symbol: {name}")
    return b


def _plan(r, s):
    w = r.w25
    code = r.caller_bytes(r.p.RESET)[:8] + _ticket_code(s.ticket) + r.caller_bytes(r.p.prev.PUBLIC)[:8]
    return _Plan(r.CALLER, r.p.RESET, r.p.prev.PUBLIC, r.p.prev.ACQUIRE, r.p.prev.RELEASE, r.p.prev.SITE,
                 _Table(s.small, r.STAB, r.SCON, r.SPROD, N, 0x9000),
                 _Table(s.regular, w.TAB, w.CONS, w.PROD, R, 0xF000), r.RAM, r.SEM,
                 w.LIMIT, w.COUNT, s.old_regular, s.ticket, code)


def actual_inputs():
    """Return a bounded, JSON-ready witness from the opt-in local W26 sandbox."""
    _need(os.environ.get("W26_ACTUAL") == "1", "set W26_ACTUAL=1 in the canonical offline sandbox")
    _need(all(k in os.environ for k in ("W26_ROOT", "W26_HERE", "W25_HERE")), "missing canonical checkout paths")
    root, here, w25 = (Path(os.environ[k]).resolve(strict=True) for k in ("W26_ROOT", "W26_HERE", "W25_HERE"))
    _need(here.is_relative_to(root) and w25.is_relative_to(root), "checkpoint paths outside W26_ROOT")
    with patch.object(sys, "path", [str(here), str(w25), *sys.path]):
        p = import_module("pool_pair")
        r = import_module("pool_reset")
        _need(Path(p.__file__).resolve() == here / "pool_pair.py" and Path(r.__file__).resolve() == here / "pool_reset.py" and
              p.HERE.resolve() == here and p.W25.resolve() == w25 and p.ROOT.resolve() == root and r.p is p,
              "not the canonical local pool modules")
        raw_pair = _read(here / "PAIR.json")
        pair_hash = _sha(raw_pair)
        images = _views(p)
        build = _pair_build(json.loads(raw_pair), _read(w25 / "PAIR.json"), images, p)
        cold = _cold_report(json.loads(_read(here / "BOOT.json")), pair_hash,
                            {side: tuple(map(_sha, images[side])) for side in ("parent", "child")}, build)
        checkpoint = json.loads(_read(here / "HANDOFF.json"))
        _need(checkpoint["pair"] == pair_hash and checkpoint["kind"] == "handoff" and checkpoint["physical"] is False and
              checkpoint["secondary_entries"] == N and checkpoint["regular_fixture_limit"] == R and
              checkpoint["device_owned_ids"] == 0 and checkpoint["modeled_callees"] == [], "wrong handoff checkpoint or scope")
        cases = {}
        for hart in (0, 2, 7):
            for swapped, stats, last in ((False, False, True), (True, True, False)):
                scene = r.Scene(hart, swapped, stats, last)
                plan = _plan(r, scene)
                factory, probes = r.Uc, []

                def observed_vm(*args):
                    _need(len(probes) < 2, "unexpected additional guest in paired replay")
                    vm = _GuestProbe(factory(*args), r, plan, hart)
                    probes.append(vm)
                    return vm

                with patch.object(r, "Uc", observed_vm):
                    a, b, before = r.compare(images, scene, build["symbols"], stop=None, chain=True)
                _need(len(probes) == 2, "expected one direct caller per image")
                parent, child = (verify_continuous_handoff(vm.journal, trace, before)
                                 for vm, trace in zip(probes, (a, b)))
                key = f"h{hart}:{int(swapped)}"
                row = r.describe(a, b, before, scene)
                row["same_guest"] = child["same_guest"]
                row["mid_state"] = child["continuity"]["snapshot_sha256_by_range"]["reset_resume"]
                _need(row == checkpoint["cases"][key], "fresh replay differs from matching HANDOFF record: " + key)
                cases[key] = {"hart": hart, "swapped_address_order": swapped, "independent_parent_child_vms": True,
                              "ordered_access_sha256": row["ordered"], "reset_status_reads": row["status_reads"],
                              "child_sources": row["sources"], "parent": parent, "child": child}
        _need(set(cases) == set(checkpoint["cases"]), "wrong handoff case set")
    return {"schema": "w26-actual-handoff/v1", "scope": "offline-cpu-only-synthetic-pre-use", "pair": pair_hash,
            "cold_builder": cold, "boot_to_fixture": {"status": "independent", "same_owner": False, "composed": False},
            "cases": cases, "physical": False, "external_drain": "not_assessed"}


if __name__ == "__main__":
    print(json.dumps(actual_inputs(), indent=2, sort_keys=True))
