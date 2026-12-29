#!/usr/bin/env python3
"""Compare the two checked 512-counter firmwares under identical FE arrivals.

The placement model assumes quiescent writers and no retired slots.
Use cdm4_kernel.py for the real Kbuild allocation, teardown and race tests.
"""

import argparse
import json
import random
import runpy
import sys
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tests/npu/tx8/triband"))
import cdm4 as c


def place(hashes, legacy=False):
    alternate = c.v3_alternate if legacy else c.alternate
    used, choice, leases = [0] * 128, {}, {}
    for h in hashes:
        home = (c.v3_bucket(h) if legacy else c.bucket(h)) // 4
        group, selector = home, 0
        if used[home] == 4:
            residue = h & 127
            sets = (range(1, 15),) if legacy else (range(1, 12), range(12, 15))
            for options in sets:
                hint = residue, options.start
                if hint not in choice:
                    load, index = min((used[alternate(h, i) // 4], i) for i in options)
                    if load < 4:
                        choice[hint] = index
                if hint in choice:
                    selector = choice[hint]
                    group = alternate(h, selector) // 4
                    if used[group] < 4:
                        break
            else:
                group = next(i for i, n in enumerate(used) if n < 4)
                selector = 15
        leases[h] = (4 * group + used[group], selector)
        used[group] += 1
    assert len({slot for slot, _ in leases.values()}) == len(leases)
    return leases


def run(pair, hashes, legacy, force=False, *, mapping=None, extra=None):
    w = c.Worker(pair)
    assert w.v3 == legacy and w.active_hook and not w.v1 and not w.v2
    ctrl = c.CTL
    w.put(ctrl + 16, c.GATE)
    leases = mapping or (
        {h: (i, 15) for i, h in enumerate(hashes)} if force else place(hashes, legacy)
    )
    assert len(leases) == len(hashes) == 512 and len({s for s, _ in leases.values()}) == 512
    frames = []
    for i, h in enumerate(hashes):
        band = i % 3
        route = (100 + band, int(band != 0), 12 + band)
        frames.append((h, *route, 64 + i, band % 2, 1, 7 if i % 2 else 2))
        slot, selector = leases[h]
        w.claim(slot, h, c.route(*route), i + 1, selector)

    # Reproduce the exclusive-residue markers, with a cold cache.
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
    cost = 0
    forwarding = 0
    if extra:
        assert len(extra) == 1024 and set(extra).isdisjoint(hashes)
        offered = [(h, *frames[i % 512][1:]) for i, h in enumerate(extra)]
        repeats = 0
    elif mapping:
        offered, repeats = frames, 1
    else:
        offered, repeats = [*frames, *reversed(frames)], 2
    samples = []
    for args in offered:
        start = total
        cost += w.send(*args)
        samples.append(total - start)
        forwarding += w.forward_insns
    for i, h in enumerate(hashes):
        slot, _ = leases[h]
        assert w.record(slot) == (i + 1, repeats, 0, repeats * (64 + i), 0)
    assert w.calls == len(offered)
    assert w.read(ctrl + 28) == len(offered) - repeats * len(hashes)
    assert w.read(ctrl + 20) == repeats * len(leases)
    assert not any(w.read(ctrl + n) for n in (24, 32, 36))
    return (
        {
            "active": len(leases),
            "counted": w.read(ctrl + 20),
            "unmatched": w.read(ctrl + 28),
            "whole_rx_service_max": max(samples),
            "whole_rx_service_p95": sorted(samples)[(95 * len(samples) - 1) // 100],
            "directory_word_reads": w.index_reads,
            "forwarding": forwarding / w.calls,
            "observer_per_offered_packet": cost / w.calls,
            "whole_rx_service_per_offered_packet": total / w.calls,
        },
        leases,
        w.history,
    )


def compare(previous, current, hashes, force=False, *, maps=(None, None), extra=None):
    old, covered, writes = run(previous, hashes, True, force, mapping=maps[0], extra=extra)
    new, full, actual = run(current, hashes, False, force, mapping=maps[1], extra=extra)
    assert actual == writes and len(full) == len(hashes)
    old["spill"] = sum(place == 15 for _, place in covered.values())
    old["alternate"] = sum(0 < place < 15 for _, place in covered.values())
    new["alternate"] = sum(0 < place < 15 for _, place in full.values())
    new["third_set"] = sum(12 <= place <= 14 for _, place in full.values())
    new["spill"] = sum(place == 15 for _, place in full.values())
    label = "whole_rx_service_per_offered_packet"
    for statistic in (label, "whole_rx_service_p95", "whole_rx_service_max"):
        assert new[statistic] < old[statistic], (statistic, old[statistic], new[statistic])
    return {
        "previous": old,
        "current": new,
        "reduction_pct": round((1 - new[label] / old[label]) * 100, 3),
        "identical_native_descriptor_writes": len(writes),
    }


def replace_table(live, incoming, legacy):
    """Exactly one vacant slot per bind. Select any qualifying local
    placement in driver order. A used selector may not change.
    """
    home = c.v3_bucket if legacy else c.bucket
    alternate = c.v3_alternate if legacy else c.alternate
    ranges = (range(1, 15),) if legacy else (range(1, 12), range(12, 15))
    for old, h in zip(list(live), incoming):
        slot, _ = live.pop(old)
        group = slot // 4
        selector = 0 if home(h) // 4 == group else 15
        if selector:
            near = {p for k, (_, p) in live.items() if (k ^ h) & 127 == 0}
            for choices in ranges:
                used = near.intersection(choices)
                assert len(used) <= 1
                for p in used or choices:
                    if alternate(h, p) // 4 == group:
                        selector = p
                        break
                if selector != 15:
                    break
        live[h] = slot, selector


def turnover(previous, current):
    # Use exactly the 1,024 one-at-a-time replacements from cdm4_kernel.churn.
    keys = random.Random(512).sample(range(32768), 3 * 512)
    live = tuple(place(keys[:512], legacy) for legacy in (True, False))
    report = []
    for epoch in range(3):
        batch = keys[epoch * 512 : (epoch + 1) * 512]
        if epoch:
            for i, legacy in enumerate((True, False)):
                replace_table(live[i], batch, legacy)
        report.append(
            dict(replacements=epoch * 512, **compare(previous, current, batch, maps=live))
        )
    return report


def overflow(previous, current, hashes):
    # New bindings have exhausted the 512 slots. Exercise 1,024 unrelated
    # handoffs, including false-positive hints. Every lease must stay at zero.
    extra = random.Random(6033).sample(sorted(set(range(32768)).difference(hashes)), 1024)
    return compare(previous, current, hashes, extra=extra)


def original(pair, current, cases, measured):
    """Repeat the older baseline behind the 24.3% result, including its misses."""
    archive = Path(__file__).resolve().parent.with_name("2026-12-29-tx8-placement")
    legacy = runpy.run_path(str(archive / "compare.py"))["run"]
    published = json.loads((archive / "PERFORMANCE.json").read_bytes())["guest_instructions"]
    result = {}
    label = "whole_rx_service_per_offered_packet"
    for name, ref in published.items():
        old, _, _, writes = legacy(pair, cases[name], True)
        recent, _, actual = run(current, cases[name], False)
        assert old == ref["previous"] and ref["current"][label] == measured[name]["previous"][label]
        assert actual == writes and recent[label] == measured[name]["current"][label] < old[label]
        result[name] = {
            "counted_v2": old["active"],
            "counted_v4": recent["active"],
            "v2": old[label],
            "v3": ref["current"][label],
            "v4": recent[label],
            "v4_reduction_vs_v2_pct": round(100 * (1 - recent[label] / old[label]), 3),
            "identical_native_descriptor_writes": len(writes),
        }
    return result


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
        prior = place(hashes, True)
        assert len(prior) == 512
        old.append(sum(p == 15 for _, p in prior.values()))
        leases = place(hashes)
        assert len(leases) == 512
        direct.append(sum(p == 15 for _, p in leases.values()))
    return {
        "modeled_tables": len(old),
        "seed": 7581,
        "previous_active": 512,
        "previous_mean_direct": sum(old) / len(old),
        "current_active": 512,
        "mean_direct": sum(direct) / len(direct),
        "max_direct": max(direct),
    }


def bursts(previous, current):
    """Charge exactly the same ring traffic, including partial budgets,
    warm/cold indexed lookups, clean misses and a disabled observer.
    """
    results = {}
    for mode in ("off", "miss", "home", "alternate", "spill"):
        rows = []
        for pair in (previous, current):
            w = c.Worker(pair)
            if mode != "off":
                w.put(c.CTL + 16, c.GATE)
            cost = 0

            def step(*args):
                nonlocal cost
                cost += 1

            w.cpu.hook_add(c.UC_HOOK_CODE, step)
            measurements = {}
            for group in (0, 1):
                h = 0x4152 + group
                band = group
                if mode in ("home", "alternate", "spill"):
                    slot, tag = {
                        "home": (w.home(h), 0),
                        "alternate": (w.alternate(h, 1), 1),
                        "spill": (420 + group, 15),
                    }[mode]
                    w.claim(slot, h, c.route(100 + band, group, 12 + band), group + 1, tag)
                expected, size = 0, 0
                for count in (1, 8, 32, 128):
                    old = cost
                    for length in (64, 128, 218, 1200, 1500):
                        w.send(h, 100 + band, group, 12 + band, length, group, count)
                        size += length * count
                        expected += count
                    measurements.setdefault(str(count), []).append((cost - old) / (5 * count))
                if mode not in ("off", "miss"):
                    assert w.record(slot) == (group + 1, expected, 0, size, 0)
            if mode == "miss":
                assert w.read(c.CTL + 28) == w.calls
            if mode == "off":
                assert not w.observed
            assert w.index_reads == (4 if mode == "spill" else 0)
            rows.append((measurements, w.history))
        assert rows[0][1] == rows[1][1]
        results[mode] = {}
        for count, before in rows[0][0].items():
            after = rows[1][0][count]
            assert all(b > a for b, a in zip(before, after))
            results[mode][count] = {"before": before, "after": after}
    return results


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("previous", type=Path)
    p.add_argument("current", type=Path)
    p.add_argument("--v2", type=Path, help="Also reproduce the original five comparisons")
    args = p.parse_args()
    pins = json.loads((ROOT / "firmware/tx8-r6.json").read_bytes())["checked_npu_pair"]
    for name in ("code", "data"):
        assert (
            sha256((args.current / (name.upper() + ".bin")).read_bytes()).hexdigest() == pins[name]
        )
    cases = {"sequential": list(range(512)), **c.workloads()}
    results = {
        "physical": False,
        "scope": "Two handoffs per flow in forward and reverse order for guest_instructions and forced_indexed. One per flow per turnover epoch, only unmatched traffic in overflow. No clock or memory latency model.",
        "guest_instructions": {
            k: compare(args.previous, args.current, v) for k, v in cases.items()
        },
        "forced_indexed": compare(args.previous, args.current, cases["sequential"], force=True),
        "whole_service_by_burst_and_group": bursts(args.previous, args.current),
        "turnover": turnover(args.previous, args.current),
        "overflow": {k: overflow(args.previous, args.current, v) for k, v in cases.items()},
        "directory_sweep": all_ids(args.current),
        "placement_model": distribution(),
    }
    assert results["directory_sweep"]["calls"] == 65536
    if args.v2:
        results["original_baseline"] = original(
            args.v2, args.current, cases, results["guest_instructions"]
        )
    print(json.dumps(results, indent=2))
