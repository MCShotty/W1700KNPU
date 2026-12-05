"""Check the access/mark projection of canonical, sandboxed W26 replays.

No project/runtime imports until actual_inputs() is explicitly enabled. The
projection is not a retired-instruction stream for validate_history().
"""
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from importlib import import_module
import json
import os
from pathlib import Path
import sys

from w26_locks import (
    A, B, ACQUIRE, RELEASE, REINIT, STATUS_LOAD, RELEASE_STORE, TABLE_ENTRIES,
    TABLE_PTR, CURSOR_GLOBAL, CURSOR_GP, Boundary, HistoryError,
)

_RUNS = (
    (None, Boundary.CALLER_RETURN),
    ("status-A", Boundary.BEFORE_STATUS_A),
    ("status-B", Boundary.BEFORE_STATUS_B),
    ("release-A", Boundary.BEFORE_RELEASE_A),
    ("release-B", Boundary.BEFORE_RELEASE_B),
)
_BOOT_FILLS = {"small": 0x4000, "regular": 0x7000, "zero": 0x7000}
_BOOT_STORES = {
    **{f"{name}-selector": (4, value) for name, value in (
        ("secondary-pop", 0x1C), ("secondary-put", 0x1D),
        ("regular-pop", 0x13), ("regular-put", 0x14),
    )},
    **{f"{pool}-{use}-companion": (4, 0) for pool in ("secondary", "regular")
       for use in ("pop", "put")},
    "secondary-pointer": (4, "8a"), "regular-pointer": (4, "12"),
    "last-pointer": (4, "1d"),
    **{f"{pool}-{cursor}": (2, 0) for pool in ("secondary", "regular")
       for cursor in ("consumer", "producer")},
}


def _need(ok, reason):
    if not ok:
        raise HistoryError(reason)


@dataclass(frozen=True, slots=True)
class _ReplayFixture:
    hart: int
    caller_pc: int
    table: int
    a_word: int
    b_word: int


class _AccessLog:
    def __init__(self, rows):
        _need(isinstance(rows, list) and len(rows) <= TABLE_ENTRIES + 13,
              "expected bounded pool_reset access log")
        self.rows = rows
        self.i = 0

    @property
    def done(self):
        return self.i == len(self.rows)

    def take(self, op, addr, width, value=None, *, label):
        _need(not self.done, f"missing {label} at access {self.i}")
        row = self.rows[self.i]
        _need(isinstance(row, list) and len(row) == 4, f"invalid access row {self.i}")
        kind, at, n, seen = row
        _need(kind == op and type(at) is int and at == addr and type(n) is int and n == width
              and type(seen) is int and 0 <= seen < 1 << (8 * width)
              and (value is None or seen == value), f"wrong {label} at access {self.i}")
        self.i += 1
        return seen


def _project(f, row):
    """Recognize a boundary from observed accesses, then reconcile native marks.

    The requested stop is intentionally not an input. In s11 the acquire
    continuation marks attest zero result and real links; release entry marks
    attest descriptor arguments and links. The two logs are not interleaved.
    """
    log = _AccessLog(row["events"])
    marks = [["reset", REINIT, f.caller_pc]]
    requests, status_reads = [], []
    release_entries, release_stores = [], []
    pointer_reads = table_stores = cursor_clears = 0
    locks = (("A", A, f.a_word), ("B", B, f.b_word))
    tag, bank = f.hart << 8, (f.hart & 3) << 10

    def finish(boundary, halt):
        returned = boundary is Boundary.CALLER_RETURN
        if returned:
            marks.append(["reset-return", f.caller_pc, 0])
        _need(row["marks"] == marks, "native entry/continuation/caller marks do not match accesses")
        _need(row["halt"] == halt and row["ret"] == (0 if returned else None)
              and len(row["stages"]) == int(returned), "not the observed passive or caller boundary")
        # s11 does not mark the A release continuation. On the pinned public
        # path the true B tail entry follows it; B itself needs the caller mark.
        release_returns = (["A"] if "B" in release_entries else []) + (["B"] if returned else [])
        return dict(boundary=boundary.value, hart=f.hart, events=log.i,
                    requests=requests, matching_status_reads=status_reads,
                    acquire_returns=[name for name in ("A", "B")
                                     if any(m[0] == "acquired-" + name for m in row["marks"])],
                    table_pointer_reads=pointer_reads, table_stores=table_stores,
                    cursor_clears=cursor_clears, release_entries=release_entries,
                    release_stores=release_stores, release_returns=release_returns,
                    caller_returned=returned, next_pc=f.caller_pc if returned else halt)

    for (name, desc, word), link, before_status in zip(
        locks, (0x84004E2C, 0x84004E38), (Boundary.BEFORE_STATUS_A, Boundary.BEFORE_STATUS_B),
    ):
        marks.append(["acquire-" + name, ACQUIRE, link])
        lane = (log.take("r", desc, 4, word, label=f"{name} acquire descriptor") & 31) << 2
        log.take("w", 0x1EC03180 | lane, 4, tag | 0x40, label=f"{name} request")
        requests.append(name)
        if log.done:
            return finish(before_status, STATUS_LOAD)
        status = log.take("r", 0x1EC03000 | bank | lane, 4, label=f"{name} status")
        _need((status & 0x10000) and ((status >> 8) & 0xFF) == f.hart,
              f"{name} status is not normal and matching")
        status_reads.append(name)
        marks.append(["acquired-" + name, link, link])

    # No intervening accesses are accepted: both matching status reads must
    # precede even the pointer load. The validated marks require both returns.
    log.take("r", TABLE_PTR, 4, f.table, label="secondary table pointer")
    pointer_reads += 1
    for index in range(TABLE_ENTRIES):
        log.take("w", f.table + 2 * index, 2, index, label="ordered table halfword")
        table_stores += 1
    for addr in (CURSOR_GLOBAL, CURSOR_GP):
        log.take("w", addr, 2, 0, label="secondary cursor clear")
        cursor_clears += 1

    for (name, desc, word), link, before_release in zip(
        locks, (0x84004E66, f.caller_pc), (Boundary.BEFORE_RELEASE_A, Boundary.BEFORE_RELEASE_B),
    ):
        marks.append(["release-" + name, RELEASE, link])
        release_entries.append(name)
        lane = (log.take("r", desc, 4, word, label=f"{name} release descriptor") & 31) << 2
        if log.done:
            return finish(before_release, RELEASE_STORE)
        log.take("w", 0x1EC03200 | bank | lane, 4, tag, label=f"{name} release store")
        release_stores.append(name)
    _need(log.done, "extra access after B release store")
    return finish(Boundary.CALLER_RETURN, None)


def _boot_summary(boot, pair_id, images):
    """Bind the separate cold record by s10's fields, not its versioned file hash."""
    _need(boot["schema"] == "w26-pool-cold/v1" and boot["pair"] == pair_id,
          "BOOT is not bound to this PAIR")
    _need(boot["scope"] == "two-loader-resets/normal-cold/pre-use-pool-initialization"
          and all(boot[k] is False for k in ("physical", "forced_ready", "observer_writes")),
          "not a passive cold record")
    initializers = boot["initializer"]
    parent, child = initializers["parent"], initializers["child"]
    expanded = "sequence" in parent
    _need(expanded == ("sequence" in child), "incomplete BOOT sequence evidence")
    if expanded:
        _need(parent["sequence"] == child["sequence"], "different BOOT sequences")
    for side, source_calls in (("parent", []), ("child", list(_BOOT_FILLS))):
        init = initializers[side]
        cohort = boot["cohorts"][side]
        pre = cohort["pre"]
        _need((pre["code"]["sha256"], pre["runtime_data"]["sha256"]) == images[side],
              f"BOOT {side} is for different loader bytes")
        _need((cohort["allocated_id_count"], cohort["descriptor_count"]) == (2048, 8192),
              f"wrong BOOT {side} startup counts")
        _need(init["public"] == [["entry", 0, 0x84004E76, 0x84000170],
                                  ["returned", 0, 0x84000170, 0]]
              and init["reinit_public_entries"] == 0, "wrong cold public entry/return")
        getters = [[row[0], row[1]] for row in init["getters"]]
        _need(getters == [[0x8A, 0x84004ECA], [0x12, 0x84004EEE], [0x1D, 0x84004F2C]],
              "wrong cold getter count, type or link")
        _need(init["rejoin_order"] == list(_BOOT_FILLS)
              and {k: v["halfwords"] for k, v in init["loops"].items()} == _BOOT_FILLS
              and [v["loop"] for v in init["sources"]] == source_calls
              and all(v["count"] == _BOOT_FILLS[v["loop"]] for v in init["sources"]),
              "wrong cold loop/source counts")
        _need(all(init["loops"][k]["all_registers_matched"] is True
                  and init["loops"][k]["ordered"] == parent["loops"][k]["ordered"]
                  for k in _BOOT_FILLS), "wrong cold rejoin or ordered fill")
        reads = init["resident_reads"]
        waits = init["wait_entries"]
        _need(reads and reads[-1][1] is True and any(not r[1] for r in reads[:-1])
              and waits > 0, "missing original cold wait evidence")
        if expanded:
            seq = init["sequence"]
            tags = {"store", "getter", "fill", "resident", "wait"}
            _need(all(row and row[0] in tags for row in seq), "unexpected BOOT sequence tag")
            stores = [row[1:] for row in seq if row[0] == "store"]
            _need(len(stores) == len(_BOOT_STORES)
                  and {name: (width, value) for name, width, value in stores} == _BOOT_STORES
                  and init["pointer_publications_match"] is True,
                  "wrong BOOT fixed-field stores or pointer publication")
            _need([row[1:] for row in seq if row[0] == "getter"] == getters
                  and [row[1:] for row in seq if row[0] == "fill"] == [
                      [k, n, init["loops"][k]["ordered"]] for k, n in _BOOT_FILLS.items()]
                  and [row[1:] for row in seq if row[0] == "resident"] == reads
                  and [row[1:] for row in seq if row[0] == "wait"] == [[100, 0x84004F16]] * waits,
                  "wrong BOOT sequence counts or observations")
    return dict(schema=boot["schema"], pair=pair_id, getter_calls_per_side=3,
                fill_halfwords=dict(_BOOT_FILLS), reinit_public_entries_per_side=0,
                sequence_present=expanded, fixed_field_stores_per_side=len(_BOOT_STORES) if expanded else None)


@contextmanager
def _runtime(here):
    old_path = sys.path[:]
    try:
        sys.path.insert(0, str(here))
        pair = import_module("pool_pair")
        _need(Path(pair.__file__).resolve() == here / "pool_pair.py", "not the scoped pool_pair module")
        replay = import_module("pool_reset")
        _need(Path(replay.__file__).resolve() == here / "pool_reset.py", "not the scoped pool_reset module")
        yield pair, replay
    finally:
        sys.path[:] = old_path


def _views(pair):
    # If supplied paths identify s9's export layout, let the same views()
    # verifier use that cache. Otherwise use the canonical default cache.
    p, c = (os.environ.get(k) for k in ("W26_PARENT_CODE", "W26_CHILD_CODE"))
    if p and c:
        parent, child = Path(p).absolute(), Path(c).absolute()
        cache = parent.parent.parent
        if parent == cache / "parent" / "CODE" and child == cache / "child" / "CODE":
            return pair.views(cache=cache)
    return pair.views()


def _check_native_sites(base, code):
    # Selected s2-s5 encodings, unchanged even when the paired fill is linked C.
    # In particular e72 writes x0, not ra, after the native frame restore.
    for pc, word, width in (
        (0x84004E28, 0x68C010EF, 4), (0x84004E34, 0x680010EF, 4),
        (0x84004E62, 0x6BA010EF, 4), (0x84004E66, 0x40B2, 2),
        (0x84004E70, 0x0141, 2), (0x84004E72, 0x6AA0106F, 4),
        (STATUS_LOAD, 0x431C, 2), (RELEASE_STORE, 0xC388, 2),
    ):
        offset = pc - base
        _need(0 <= offset <= len(code) - width
              and int.from_bytes(code[offset:offset + width], "little") == word,
              f"different native instruction at {pc:#010x}")


def _strict_prefix(prefix, full):
    return len(prefix) < len(full) and all(a == b for a, b in zip(prefix, full))


def actual_inputs():
    """Run bounded, healthy paired replays and return a compact JSON-ready summary."""
    _need(os.environ.get("W26_ACTUAL") == "1", "actual replay requires W26_ACTUAL=1")
    location = os.environ.get("W26_HERE")
    _need(location, "actual replay requires the scoped W26_HERE")
    here = Path(location).resolve(strict=True)
    pair_bytes = (here / "PAIR.json").read_bytes()
    record = json.loads(pair_bytes)
    pair_id = sha256(pair_bytes).hexdigest()
    build = record["build"]
    boot = json.loads((here / "BOOT.json").read_bytes())
    cases = {}

    with _runtime(here) as (pair, replay):
        images = _views(pair)
        pins = {side: tuple(map(pair.digest, images[side])) for side in ("parent", "child")}
        _need((pins["parent"][0], pins["child"][0]) == (build["parent_code"], build["code"]),
              "loader images do not match this W26 build record")
        boot_counts = _boot_summary(boot, pair_id, pins)
        for side in pins:
            _check_native_sites(pair.BASE, images[side][0])
        for hart in (0, 7):
            scene = replay.Scene(hart, hart != 0, True, True)
            for stop, expected in _RUNS:
                parent, child, before = replay.compare(images, scene, build["symbols"], stop=stop, chain=False)
                m = replay.w25.Memory(before)
                f = _ReplayFixture(hart, replay.CALLER + 8, m.read(TABLE_PTR, 4), m.read(A, 4), m.read(B, 4))
                _need((f.table, f.a_word, f.b_word) == (scene.small, 0x1D, 0x1C), "different healthy fixture")
                try:
                    summary = _project(f, parent)
                    _need(summary == _project(f, child), "parent/child lock projections differ")
                    _need(summary["boundary"] == expected.value, "replay did not reach the requested boundary")
                    if stop is None:
                        reference = parent["events"], parent["marks"], before
                    else:
                        _need(before == reference[2] and all(
                            _strict_prefix(row["events"], reference[0]) and _strict_prefix(row["marks"], reference[1])
                            for row in (parent, child)), "not an observed prefix of the same normal fixture")
                except HistoryError as exc:
                    raise HistoryError(f"h{hart}:{stop or 'normal'}: {exc}") from exc
                cases[f"h{hart}:{summary['boundary']}"] = summary

    return dict(schema="w26-locks-actual/v1", pair=pair_id, boot=boot_counts, cases=cases,
                producer="pool_pair.views / pool_reset.compare", physical=False,
                modeled_callees=[], modeled_hartid_harts=[7], resumed_prefixes=False)


if __name__ == "__main__":
    print(json.dumps(actual_inputs(), sort_keys=True))
