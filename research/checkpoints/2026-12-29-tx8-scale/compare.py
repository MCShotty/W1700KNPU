#!/usr/bin/env python3
"""Compare the merged and new checked CDM4 pairs on identical synthetic traffic.

Supply the .local/npu-pair directories from two r6 replays. Input preparation
and Linux enrollment are outside the instruction window. No time conversion.
"""

import argparse
from collections import Counter
from hashlib import sha256
import json
from math import comb
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tests/npu/tx8/triband"))
import cdm4


def index(h, old):
    if old:
        return ((h ^ (h >> 5) ^ (h >> 10)) & 31) * 4
    return cdm4.bucket(h)


def workload(pair, old, n, limit=512):
    w = cdm4.Worker(pair)
    assert w.v1 == old and w.active_hook
    ctrl = cdm4.RAM + 0x5C00 if old else cdm4.CTL
    w.put(ctrl + 16, 0x43444D34 if old else cdm4.GATE)
    sets = Counter()
    slots = {}
    frames = []
    for h in range(n):
        first = index(h, old)
        radio = h % 3
        group = int(radio != 0)
        frames.append((h, 100 + radio, group, 12 + radio, 64 + 64 * (h % 24), h % 2))
        if sets[first] == 4 or len(slots) >= limit:
            continue
        slot = first + sets[first]
        sets[first] += 1
        target = cdm4.route(100 + radio, group, 12 + radio)
        if old:
            address = cdm4.RAM + 0x4800 + 40 * slot
            w.put(address + 4, h)
            w.put(address + 8, target)
            w.put(address, h + 1)
            slots[h] = address + 20
        else:
            w.claim(slot, h, target, h + 1)
            slots[h] = cdm4.counter(slot)
    for args in frames:
        w.send(*args)
    histogram = Counter()
    for args in frames:
        histogram[w.send(*args)] += 1
    assert w.read(ctrl + 20) == 2 * n and w.read(ctrl + 28) == 2 * (n - len(slots))
    for h, addr in slots.items():
        assert w.read(addr, 8) == 2 and w.read(addr + 8, 8) == 2 * frames[h][4]
    return dict(
        registered=len(slots),
        handed_off=n,
        observer_instructions=sum(k * v for k, v in histogram.items()),
        instructions_per_handoff=sum(k * v for k, v in histogram.items()) / n,
        histogram=dict(sorted(histogram.items())),
    )


def expected(n, sets):
    # Each set gets an equal-size subset of the 32768 possible keys.
    # Expected claimed slots per set are 4 minus expected unfilled ways.
    total = 32768
    size = total // sets
    empty = sum((4 - k) * comb(size, k) * comb(total - size, n - k) for k in range(4))
    return round(sets * (4 - empty / comb(total, n)), 2)


def run(before, after):
    assert __debug__
    pins = json.loads((ROOT / "firmware/tx8-r6.json").read_bytes())["checked_npu_pair"]
    assert all(
        sha256((after / (k.upper() + ".bin")).read_bytes()).hexdigest() == v
        for k, v in pins.items()
    )
    matched = {}
    for n in (64, 128, 256, 384, 512):
        matched[n] = dict(
            previous=workload(before, True, n),
            same_budget=workload(after, False, n, 128),
            current=workload(after, False, n),
        )
    assert matched[512]["current"]["registered"] == 512
    assert matched[512]["previous"]["registered"] == 128
    return dict(
        physical=False,
        scope="Isolated RV32 hook, sequential hashes, one warmup and one measured packet per flow",
        sequential=matched,
        expected_uniform_without_replacement={
            n: dict(previous=expected(n, 32), current=expected(n, 128))
            for n in (128, 256, 384, 512, 1024)
        },
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("current", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.previous, args.current), indent=2))
