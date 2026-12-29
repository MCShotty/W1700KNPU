#!/usr/bin/env python3
"""Count instructions in the linked Ethernet object, using each checkout's harness.

Run separately against the v2 and v3 checkouts and their own pinned kernel builds.
Only the Kbuild object is metered. Kernel imports, the mt76 callback, RV32 work,
driver startup and the latency of external and MMIO accesses are outside this window.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import random
import sys
import tempfile


def run(guest, hashes, uc):
    d = guest(mode=1)
    operations = Counter()
    d.ops.clear()
    phase = "bind"

    def count(*_args):
        operations[phase] += 1

    d.u.hook_add(uc.UC_HOOK_CODE, count, begin=0x400000, end=0x4FFFFF)
    items = []
    for i, h in enumerate(hashes):
        items.append(d.bind_wifi(h, i, i % 3, i % 2, 5 if i % 4 < 2 else 0))
    active = d.info("active")
    phase = "sample"
    counted = 0
    for i, h in enumerate(hashes):
        d.send(h, i % 3, 64 + i)
        result = d.sample(h)
        if result[0]:
            assert result[2:4] == (1, 64 + i)
            counted += 1
    assert active == counted
    phase = "remove"
    for item in reversed(items):
        d.remove(item)
    assert d.info("active") == d.info("faults") == 0
    return {
        "active": active,
        "instructions_per_offered_flow": {k: v / len(hashes) for k, v in operations.items()},
        "accesses": dict(d.ops),
    }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("tree", "kernel", "mt76", "pair"):
        parser.add_argument("--" + arg, type=Path, required=True)
    a = parser.parse_args()
    tree = a.tree.resolve()
    sys.path.insert(0, str(tree / "tests/npu/tx8/triband"))
    from cdm4_kernel import Pair, air_kernel, g, PPE, SKB

    assert g.ROOT == tree
    with tempfile.TemporaryDirectory() as tmp:
        elf, addresses, digest = g.link(a.kernel, Path(tmp), ethernet=True)
        m = Path(tmp) / "radio"
        air_kernel.link(m, a.mt76)
        air_kernel.layout(m)
        radio = air_kernel.run(m, None, ppe_callback=(PPE, SKB))

        def guest(**kwargs):
            return Pair(elf, addresses, a.pair, radio, **kwargs)

        print(
            json.dumps(
                {
                    "physical": False,
                    "ethernet_object_sha256": digest,
                    "sequential": run(guest, range(512), g.uc),
                    "random": run(guest, random.Random(7581).sample(range(32768), 512), g.uc),
                },
                indent=2,
            )
        )
