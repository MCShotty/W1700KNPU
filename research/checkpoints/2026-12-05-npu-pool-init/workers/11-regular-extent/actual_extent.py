"""Opt-in audit of two canonical same-VM handoffs on detached CPU fixtures.

No project/emulator imports or artifact reads occur at import time. The
adapter observes the host harness; it does not implement synchronization or
change guest code, inputs, registers, or memory during a run.
"""

import json
import os
import struct
import sys
from hashlib import sha256
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

import w26_extent as w

SIDES = ("parent", "child")
SECONDARY = 0x4000
FIXTURE_LIMIT = 0x7000  # checked in the guest's full limit word, not inferred from boot
TICKET = 0x6fff
PAD = 0x100  # s9's storage layout, not the lead guard in w26_extent.Snapshot
FILL_COUNTS = {"small": SECONDARY, "regular": w.INIT_ENTRIES, "zero": 0x7000}
GETTERS = [(0x8a, 0x84004eca), (0x12, 0x84004eee), (0x1d, 0x84004f2c)]
TAPS = ("boundary", "put", "acquired", "select", "source", "source-return", "epilogue")


def _need(ok, reason):
    if not ok:
        raise ValueError("W26 actual: " + reason)


def _verify_boot(boot, pair_id, build, images):
    """Validate s8's record against this PAIR and the verified loader views."""
    _need(boot["schema"] == "w26-pool-cold/v1" and boot["pair"] == pair_id and
          boot["scope"] == "two-loader-resets/normal-cold/pre-use-pool-initialization",
          "BOOT does not bind the current cold PAIR")
    _need(all(boot[key] is False for key in ("physical", "forced_ready", "observer_writes")),
          "BOOT is not an unforced observation")
    loops = build["loops"]
    _need({key: loops[key]["halfwords"] for key in FILL_COUNTS} == FILL_COUNTS,
          "PAIR fill sizes mismatch")
    fills, sequences = {}, {}
    for side in SIDES:
        pre = boot["cohorts"][side]["pre"]
        _need(tuple(pre[key]["sha256"] for key in ("code", "runtime_data")) ==
              tuple(sha256(buf).hexdigest() for buf in images[side]), side + " cold view mismatch")
        b = boot["initializer"][side]
        _need(b["public"] == [["entry", 0, 0x84004e76, 0x84000170],
                              ["returned", 0, 0x84000170, 0]] and
              [tuple(row[:2]) for row in b["getters"]] == GETTERS and
              b["pointer_publications_match"] is True and b["reinit_public_entries"] == 0,
              side + " cold entry, getter or publication mismatch")
        fills[side] = {key: b["loops"][key]["halfwords"] for key in FILL_COUNTS}
        _need(fills[side] == FILL_COUNTS and b["rejoin_order"] == list(FILL_COUNTS) and
              all(b["loops"][key]["rejoin"] == loops[key]["join"] for key in FILL_COUNTS),
              side + " observed fill count/order/rejoin mismatch")
        sources = [(row["loop"], row["count"], row["entry"]) for row in b["sources"]]
        wanted = [(k, n, build["symbols"]["w26_zero_fill" if k == "zero" else
                                           "w26_index_fill"]["pc"])
                  for k, n in FILL_COUNTS.items()] if side == "child" else []
        _need(sources == wanted, side + " cold source visits mismatch")
        if "sequence" in b:  # s17 predates the sequence now emitted by s8
            seq = b["sequence"]
            expected_fills = [["fill", k, n, b["loops"][k]["ordered"]]
                              for k, n in FILL_COUNTS.items()]
            _need(isinstance(seq, list) and [row for row in seq if row[0] == "fill"] == expected_fills
                  and sum(row[0] == "store" for row in seq) == 15,
                  side + " expanded fill/publication counts mismatch")
            regular = [row for row in seq if row[0] in ("getter", "fill", "store") and
                       row[1] in (0x12, "regular", "regular-pointer", "regular-consumer", "regular-producer")]
            _need(regular == [["getter", 0x12, 0x84004eee], ["store", "regular-pointer", 4, "12"],
                              expected_fills[1], ["store", "regular-consumer", 2, 0],
                              ["store", "regular-producer", 2, 0]],
                  side + " expanded regular publication order mismatch")
            sequences[side] = seq
    _need(not sequences or (len(sequences) == 2 and sequences["parent"] == sequences["child"]),
          "expanded cold sequences differ")
    return {"fill_halfwords": fills, "expanded_sequence_checked": bool(sequences)}


def _observing_factory(reset, logs):
    """Attach passive host-side probes to each VM made by s9's compare()."""
    make_vm, route = reset.Uc, reset.p.prev
    pcs = (reset.CALLER + 8, route.PUBLIC, route.SITE, route.SELECT, route.BODY,
           route.SELECT + 12, route.EPILOGUE)
    watched = (*zip(TAPS, pcs), ("unexpected-route", route.SELECT + 16),
               ("unexpected-route", route.SELECT + 20))

    def open_vm(*args, **kwargs):
        cpu = make_vm(*args, **kwargs)
        log = {"visits": [], "accesses": 0}
        logs.append(log)

        def data(_cpu, _op, addr, size, _value, _private):
            # Count the full non-stack stream, not a whitelist of body fields.
            if not (reset.STACK <= addr and addr + size <= reset.STACK + 0x3000):
                log["accesses"] += 1

        cpu.hook_add(reset.UC_HOOK_MEM_READ | reset.UC_HOOK_MEM_WRITE, data)
        for tag, at in watched:
            def visit(vm, _pc, _size, _private, tag=tag):
                log["visits"].append((tag, log["accesses"], vm.reg_read(reset.X[1]) & w.U32,
                                      vm.reg_read(reset.X[10]) & w.U32))
            cpu.hook_add(reset.UC_HOOK_CODE, visit, begin=at, end=at)
        return cpu

    return open_vm


def _cuts(log, count, caller, route):
    _need(log["accesses"] == count, "canonical events omit non-stack accesses")
    _need(tuple(v[0] for v in log["visits"]) == TAPS, "missing or extra W25 source route visit")
    boundary, put, acquired, select, source, leave, epilogue = [v[1:] for v in log["visits"]]
    _need(0 < boundary[0] == put[0] < acquired[0] == select[0] == source[0] <
          leave[0] == epilogue[0] < count, "wrong reset/put/body access boundaries")
    _need(boundary[1:] == (caller + 8, 0) and put[1:] == (caller + 24, TICKET) and
          acquired[1:] == (route.SITE, 0) and select[1:] == (route.SITE, 0) and
          source[1:] == (route.SELECT + 12, TICKET),
          "wrong public input, completed acquire, or W25 C call link")
    return boundary[0], source[0], leave[0]


def _load(buf, offset, width):
    return int.from_bytes(buf[offset:offset + width], "little")


def _overlay(buf, base, fields):
    edit = bytearray(buf)
    for addr, width, bits in fields:
        off = addr - base
        edit[off:off + width] = bits.to_bytes(width, "little")
    return bytes(edit)


def _audit_chain(reset, scene, before, result, log):
    """Use s9's raw observations, not the oracle or HANDOFF summary flags."""
    _need(result["ret"] == 0 and result["halt"] is None and len(result["stages"]) == 1,
          "no complete two-call chain with one intermediate snapshot")
    mid, after = result["stages"][0], result["after"]
    sb, rb = scene.small - PAD, scene.regular - PAD
    lengths = {w.RAM: 0x5000, reset.SEM: 0x1000, sb: 0x9000, rb: 0xf000}
    for snap in (before, mid, after):
        _need({at: len(buf) for at, buf in snap.items()} == lengths, "wrong guarded fixture layout")

    old, nxt = (0x6fff, 0) if scene.last else (0x6ffe, 0x6fff)
    consumer, stat = old - 4, w.STATS + w.STAT_OFF
    target, offset = scene.regular + 2 * old, PAD + 2 * old
    clear = [(reset.SCON, 2, 0), (reset.SPROD, 2, 0)]
    initial = [(w.LIMIT, 4, FIXTURE_LIMIT), (w.TAB, 4, scene.regular), (reset.STAB, 4, scene.small),
               (w.PROD, 2, old), (w.CONS, 2, consumer), (w.COUNT, 4, w.U32),
               (w.PTR, 4, w.STATS), (stat, 4, w.U32), (reset.SCON, 2, 71), (reset.SPROD, 2, 94)]
    ram = before[w.RAM]
    _need(all(_load(ram, at - w.RAM, n) == v for at, n, v in initial),
          "wrong initial full-word limit, pointer, cursor or wrap counter")
    resident = struct.unpack_from("<4H", before[rb], PAD + 2 * consumer)
    _need(resident == (0, 1, 2, 3) and 0 <= TICKET < FIXTURE_LIMIT and TICKET not in resident,
          "ticket is not held exclusively in this synthetic fixture")

    trace = result["events"]
    cut, start, end = _cuts(log, len(trace), reset.CALLER, reset.p.prev)
    body = [("r", w.PROD, 2, old), ("r", w.LIMIT, 4, FIXTURE_LIMIT),
            ("r", w.TAB, 4, scene.regular), ("r", w.COUNT, 4, w.U32), ("r", w.PTR, 4, w.STATS),
            ("w", target, 2, TICKET), ("w", w.COUNT, 4, 0), ("w", w.PROD, 2, nxt),
            ("r", stat, 4, w.U32), ("w", stat, 4, 0)]
    _need(list(map(tuple, trace[start:end])) == body, "wrong ordered typed W25 body accesses")

    def data_stores(rows):
        # s9 already checks the ordinary native lock trace. Remove only its
        # entire synthetic synchronization region for the data store audit.
        return [tuple(e) for e in rows if e[0] == "w" and not
                (reset.SEM <= e[1] and e[1] + e[2] <= reset.SEM + 0x1000)]

    reinit_stores = data_stores(trace[:cut])
    put_stores = data_stores(trace[cut:])
    _need(reinit_stores == [("w", scene.small + 2 * i, 2, i) for i in range(SECONDARY)] +
          [("w", *entry) for entry in clear], "reinit made missing or collateral data stores")
    _need(put_stores == [row for row in body if row[0] == "w"], "put made missing or collateral data stores")

    old_small, old_reg = before[sb], before[rb]
    indexed = struct.pack(f"<{SECONDARY}H", *range(SECONDARY))
    _need(mid[rb] == old_reg and mid[sb] == old_small[:PAD] + indexed + old_small[PAD + len(indexed):]
          and mid[w.RAM] == _overlay(ram, w.RAM, clear), "reinit snapshot or guard differs")
    reg = after[rb]
    _need(reg == old_reg[:offset] + struct.pack("<H", TICKET) + old_reg[offset + 2:] and
          after[sb] == mid[sb], "put snapshot or table guard differs")
    put_fields = [(w.COUNT, 4, 0), (w.PROD, 2, nxt), (stat, 4, 0)]
    _need(after[w.RAM] == _overlay(mid[w.RAM], w.RAM, put_fields), "put RAM snapshot differs")

    tags = [entry[0] for entry in log["visits"]]
    get = lambda at, n: _load(after[w.RAM], at - w.RAM, n)
    return dict(old_producer=old, next_producer=get(w.PROD, 2), ticket=_load(reg, offset, 2),
                fixture_limit=get(w.LIMIT, 4), consumer=get(w.CONS, 2), total=get(w.COUNT, 4),
                stat=get(stat, 4), index_stores=len(reinit_stores) - len(clear),
                regular_stores=sum(scene.regular <= row[1] < scene.regular + w.INIT_BYTES for row in put_stores),
                body_accesses=end - start, w25_source_calls=tags.count("source"),
                w25_source_returns=tags.count("source-return"))


def actual_inputs():
    """Return compact checked observations, or fail; only W26_ACTUAL=1 opts in."""
    _need(os.environ.get("W26_ACTUAL") == "1", "set W26_ACTUAL=1 in the canonical offline sandbox")
    here_env = os.environ.get("W26_HERE")
    paths = ([str(Path(here_env).resolve())] if here_env else []) + sys.path
    with patch.object(sys, "path", paths):
        pair, reset = import_module("pool_pair"), import_module("pool_reset")
        here = Path(pair.HERE).resolve()
        _need(reset.p is pair and Path(reset.__file__).resolve().parent == here and
              (not here_env or here == Path(here_env).resolve()), "use the canonical pool modules")
        pair_bytes = (here / "PAIR.json").read_bytes()
        build, pair_id = json.loads(pair_bytes)["build"], sha256(pair_bytes).hexdigest()
        images = pair.views()
        boot = _verify_boot(pair.get(here / "BOOT.json"), pair_id, build, images)
        cases = {}
        for name, last in (("penultimate", False), ("last", True)):
            scene = reset.Scene(hart=0, swapped=last, stats=True, last=last)
            logs = []
            with patch.object(reset, "Uc", _observing_factory(reset, logs)):
                parent, child, before = reset.compare(images, scene, build["symbols"], chain=True)
            _need(len(logs) == 2, "expected one observed guest per image")
            cases[name] = {side: _audit_chain(reset, scene, before, replay, log)
                           for side, replay, log in zip(SIDES, (parent, child), logs)}
    return dict(pair=pair_id, boot=boot, cases=cases, physical=False)


if __name__ == "__main__":
    print(json.dumps(actual_inputs(), sort_keys=True, indent=2))
