"""Check the local W25 CHAIN.json receipt without running either image."""

import json
import os
from pathlib import Path
from random import Random

from w25_queue import W25Queue

_U32 = 0xFFFFFFFF
_CPU = 0  # CHAIN records a shared CPU-owned set, not per-hart claims.
_ROLES = ((0, 0), (2, 2), (2, 7), (7, 0))
_LAYOUTS = {
    # limit, starting consumer, starting readable depth, fixed script (if any)
    "empty-wrap": (8, 6, 0, "pop put pop pop put pop put pop"),
    "full-return": (8, 3, 6, "put pop put pop pop pop put pop"),
    "minimum": (2, 1, 0, "put pop pop put pop put pop"),
    "long": (16, 13, 4, None),
}


def _need(ok, where, message):
    if not ok:
        raise ValueError(f"{where}: {message}")


def replay_case(row, *, name="chain", order=None, seed=None):
    """Replay one receipt row; optionally verify its fixed or seeded inputs.

    The reference list contains all resident slots in consumer order,
    including the final held-back item. Here the IDs are fixture tokens
    from range(limit), and POP results in the receipt are RV32 bit patterns.
    """
    n = row["limit"]
    steps = row["steps"]
    resident = list(row["initial_resident"])
    _need(type(n) is int and 2 <= n <= 256 and 1 <= len(resident) < n,
          name, "invalid initial capacity")
    _need(bool(steps) and (order is None or len(steps) == len(order)),
          name, "invalid step count")
    c, p = steps[0][2:4]
    _need(0 <= c < n and p == (c + len(resident)) % n, name, "initial cursors")
    universe = set(range(n))
    live = set(resident)
    _need(len(live) == len(resident) and live <= universe, name, "initial token partition")
    owned = universe - live
    table = [0x5A5A] * n
    for i, raw in enumerate(resident):
        table[(c + i) % n] = raw
    q = W25Queue(table, producer=p, consumer=c, owners=dict.fromkeys(owned, _CPU))

    rng = Random(seed) if seed is not None else None
    puts, pops = [], []
    empty_pops = producer_wraps = consumer_wraps = 0
    for i, step in enumerate(steps):
        where = f"{name} step {i + 1}"
        _need(len(step) == 8, where, "invalid receipt step")
        op, bits, before_c, before_p, after_c, after_p, depth, _trace_digest = step
        _need(op in ("put", "pop") and all(type(x) is int for x in step[1:7]),
              where, "invalid operation or field type")
        _need((before_c, before_p) == (c, p) and q.cursors == (p, c),
              where, "incorrect input cursors")
        if order is not None:
            _need(op == order[i], where, "operation differs from fixed script")
        if rng is not None:
            if len(resident) == n:
                expected = "pop"
            elif len(resident) == 1:
                expected = "put" if rng.randrange(4) else "pop"
            else:
                expected = ("pop", "put")[rng.randrange(2)]
            _need(op == expected, where, "operation differs from seeded script")

        if op == "put":
            _need(bits in owned and len(resident) < n, where,
                  "PUT needs a CPU-owned ID and a spare slot")
            if order is not None or rng is not None:
                index = rng.randrange(len(owned)) if rng is not None else 0
                _need(bits == sorted(owned)[index], where, "wrong PUT input for script")
            q.put(_CPU, bits)
            table[p] = bits
            p = (p + 1) % n
            producer_wraps += p == 0
            resident.append(bits)  # the just-written ID is the new held-back one
            owned.remove(bits)
            puts.append(bits)
        else:
            raw = resident[0] if len(resident) > 1 else None
            wanted = _U32 if raw is None else raw
            _need(bits == wanted, where, f"wrong POP result: got {bits:#x}, expected {wanted:#x}")
            result = q.pop(_CPU)
            _need(result.raw_id == raw and (result.value & _U32) == bits,
                  where, "POP did not match the recorded item or empty result")
            if raw is None:
                empty_pops += 1  # No advance and no transfer when only H remains.
            else:
                c = (c + 1) % n
                consumer_wraps += c == 0
                owned.add(resident.pop(0))
            pops.append(bits)

        _need((after_c, after_p) == (c, p) and q.cursors == (p, c),
              where, "incorrect post-call cursor advance")
        _need(depth == len(resident) - 1 == q.depth and 0 <= depth <= q.capacity == n - 1
              and q.empty == (depth == 0) and q.full == (depth == n - 1),
              where, "incorrect readable depth or capacity")
        _need(q.table == tuple(table) and q.readable_ids == tuple(resident[:-1])
              and (q.held_back_slot, q.held_back_id) == ((c + depth) % n, resident[-1]),
              where, "wrong readable slots or held-back item")
        live = set(resident)
        _need(len(live) == len(resident) and live.isdisjoint(owned)
              and live | owned == universe and q.owners == dict.fromkeys(owned, _CPU),
              where, "lost or duplicated token ownership")

    _need(row["puts"] == puts and row["pops"] == pops, name, "inconsistent PUT/POP summaries")
    _need(row["final_resident"] == resident and row["final_cpu_owned"] == sorted(owned),
          name, "incorrect final ownership partition")
    return dict(transactions=len(steps), empty_pops=empty_pops,
                producer_wraps=producer_wraps, consumer_wraps=consumer_wraps)


def _check_receipt(receipt):
    _need(receipt.get("physical") is False and receipt.get("simultaneous_harts") is False
          and receipt.get("engine_owned_ids") == 0, "CHAIN.json", "not a serialized CPU-only receipt")
    expected = {f"h{h}-h{k}:{kind}": (h, k, kind)
                for h, k in _ROLES for kind in _LAYOUTS}
    rows = receipt["cases"]
    _need(rows.keys() == expected.keys(), "CHAIN.json", "missing or unexpected chain cases")

    totals = dict(chains=len(rows), transactions_per_image=0, empty_pops=0,
                  minimum_wrap_chains=0, long_chains=0)
    for name, (h, k, kind) in expected.items():
        row = rows[name]
        n, c, depth, script = _LAYOUTS[kind]
        order = script.split() if script is not None else None
        _need((row["put_hart"], row["pop_hart"], row["limit"]) == (h, k, n)
              and row["initial_resident"] == list(range(depth + 1)),
              name, "incorrect fixture metadata")
        steps = row["steps"]
        _need(len(steps) == (len(order) if order is not None else 96)
              and steps[0][2:4] == [c, (c + depth + 1) % n],
              name, "incorrect starting cursors or transaction count")
        seed = 1907 + 31 * h + k if kind == "long" else None
        checked = replay_case(row, name=name, order=order, seed=seed)
        totals["transactions_per_image"] += checked["transactions"]
        totals["empty_pops"] += checked["empty_pops"]
        if kind == "minimum":
            _need(checked["empty_pops"] == 1 and checked["producer_wraps"] > 0
                  and checked["consumer_wraps"] > 0, name, "missing two-slot wrap or empty boundary")
            totals["minimum_wrap_chains"] += 1
        if kind == "long":
            totals["long_chains"] += 1
    _need(totals["transactions_per_image"] == 476, "CHAIN.json", "expected 476 transactions per image")
    return totals


def actual_inputs():
    """Read only CHAIN.json in W25_HERE (or next to this module) and report counts."""
    directory = os.environ.get("W25_HERE")
    here = Path(directory) if directory else Path(__file__).resolve().parent
    with (here / "CHAIN.json").open(encoding="utf-8") as stream:
        return _check_receipt(json.load(stream))


if __name__ == "__main__":
    print(json.dumps(actual_inputs(), sort_keys=True))
