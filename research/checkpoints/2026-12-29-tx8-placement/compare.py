#!/usr/bin/env python3
"""Compare the two checked 512-counter firmwares under identical FE arrivals.

The placement model covers a fresh table without writers or retired slots.
Use cdm4_kernel.py for the real Kbuild allocation, teardown and race tests.
"""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import random
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tests/npu/tx8/triband"))
import cdm4 as c


def place(hashes, legacy=False):
    used, choice, leases = [0] * 128, {}, {}
    for h in hashes:
        home = (c.v2_bucket(h) if legacy else c.bucket(h)) // 4
        group, selector = home, 0
        if used[home] == 4:
            if legacy:
                continue
            residue = h & 127
            if residue not in choice:
                options = ((used[c.alternate(h, i) // 4], i) for i in range(1, 15))
                load, index = min(options)
                if load < 4:
                    choice[residue] = index
            selector = choice.get(residue, 15)
            if selector != 15:
                group = c.alternate(h, selector) // 4
            if used[group] == 4:
                group = next(i for i, n in enumerate(used) if n < 4)
                selector = 15
        leases[h] = (4 * group + used[group], selector)
        used[group] += 1
    assert len({slot for slot, _ in leases.values()}) == len(leases)
    return leases


def run(pair, hashes, legacy):
    w = c.Worker(pair)
    assert w.v2 == legacy and w.active_hook and not w.v1
    ctrl = c.HINT if legacy else c.CTL
    w.put(ctrl + 16, c.GATE)
    leases = place(hashes, legacy)
    frames = []
    for i, h in enumerate(hashes):
        band = i % 3
        route = (100 + band, int(band != 0), 12 + band)
        frames.append((h, *route, 64 + i, band % 2, 1, 7 if i % 2 else 2))
        if h in leases:
            slot, selector = leases[h]
            w.claim(slot, h, c.route(*route), i + 1, selector)

    if not legacy:
        # Reproduce the exclusive-residue markers for a cold fill.
        local = {h & 127 for h, (_, p) in leases.items() if p != 15}
        exclusive = [h for h in leases if h & 127 not in local]
        for h in exclusive:
            address = c.HINT + (h & 127)
            w.put(address, w.read(address, 1) | 15, 1)
        if len(exclusive) >= 256:
            w.put(ctrl + 16, c.INDEX_FIRST)
    total = 0

    def instruction(*_args):
        nonlocal total
        total += 1

    w.cpu.hook_add(c.UC_HOOK_CODE, instruction)
    cost = Counter()
    hits = 0
    for args in [*frames, *reversed(frames)]:
        n = w.send(*args)
        cost[args[0]] += n
        if args[0] in leases:
            hits += n
    for i, h in enumerate(hashes):
        if h in leases:
            slot, _ = leases[h]
            assert w.record(slot) == (i + 1, 2, 0, 2 * (64 + i), 0)
    assert w.calls == 2 * len(hashes)
    assert w.read(ctrl + 28) == 2 * (len(hashes) - len(leases))
    assert w.read(ctrl + 20) == (w.calls if legacy else 2 * len(leases))
    return (
        {
            "active": len(leases),
            "directory_word_reads": w.index_reads,
            "observer_per_counted_packet": hits / (2 * len(leases)),
            "observer_per_offered_packet": sum(cost.values()) / w.calls,
            "whole_rx_service_per_offered_packet": total / w.calls,
        },
        leases,
        cost,
        w.history,
    )


def compare(previous, current, hashes):
    old, covered, _, writes = run(previous, hashes, True)
    new, full, cost, actual = run(current, hashes, False)
    assert actual == writes and len(full) == len(hashes)
    new["observer_on_previous_hits"] = sum(cost[h] for h in covered) / (2 * len(covered))
    new["alternate"] = sum(0 < place < 15 for _, place in full.values())
    new["spill"] = sum(place == 15 for _, place in full.values())
    return {"previous": old, "current": new, "identical_native_descriptor_writes": len(writes)}


def all_ids(pair):
    """Exercise the least favorable route for every possible valid FOE ID.

    Force all placements through the directory in 64 successive full tables.
    The synthetic producer and completions supply credits between calls.
    """
    w = c.Worker(pair)
    w.complete = True
    w.put(c.CTL + 16, c.INDEX_FIRST)
    w.cpu.mem_write(c.HINT, bytes([15]) * 128)
    for base in range(0, 32768, 512):
        for h in range(base, base + 512):
            slot = (127 * h + 17) & 511
            if base:
                w.put(c.SLOTS + slot * 8, 0)
                w.put(c.INDEX + (h - 512) * 8, 0, 8)
            w.claim(slot, h, c.route(101, 1, 13), h + 1, 15)
        for h in range(base, base + 512):
            n = 64 + h % 1437
            slot = (127 * h + 17) & 511
            before = w.index_reads
            w.send(h, 101, 1, 13, n, h & 1)
            assert w.index_reads == before + 2
            w.send(h, 101, 1, 13, n, h & 1)
            assert w.index_reads == before + 2
            assert w.record(slot) == (h + 1, 2, 0, 2 * n, 0)
    assert w.calls == w.returned == w.read(c.CTL + 20) == 65536
    assert not any(w.cpu.mem_read(c.CTL + 24, 16))
    return {
        "full_tables": 64,
        "distinct_indices": 32768,
        "calls": w.calls,
        "cold_directory_word_reads": w.index_reads,
        "warm_directory_word_reads": 0,
        "modeled_completions": w.returned,
    }


def distribution():
    rng = random.Random(7581)
    old, direct = [], []
    for _ in range(1024):
        hashes = rng.sample(range(32768), 512)
        old.append(len(place(hashes, True)))
        leases = place(hashes)
        assert len(leases) == 512
        direct.append(sum(p == 15 for _, p in leases.values()))
    return {
        "modeled_tables": len(old),
        "seed": 7581,
        "previous_mean_active": sum(old) / len(old),
        "current_active": 512,
        "mean_direct": sum(direct) / len(direct),
        "max_direct": max(direct),
    }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("previous", type=Path)
    p.add_argument("current", type=Path)
    args = p.parse_args()
    pins = json.loads((ROOT / "firmware/tx8-r6.json").read_bytes())["checked_npu_pair"]
    for name in ("code", "data"):
        assert (
            sha256((args.current / (name.upper() + ".bin")).read_bytes()).hexdigest() == pins[name]
        )
    cases = {"sequential": list(range(512)), **c.workloads()}
    results = {
        "physical": False,
        "scope": "Two handoffs per flow in forward and reverse order. No clock or memory latency model.",
        "guest_instructions": {
            k: compare(args.previous, args.current, v) for k, v in cases.items()
        },
        "directory_sweep": all_ids(args.current),
        "placement_model": distribution(),
    }
    print(json.dumps(results, indent=2))
