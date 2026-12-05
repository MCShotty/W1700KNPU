# W25 bounded return state checker

`w25_state.check(fixture, parent, candidate)` checks one ordinary CPU-owned ID return without executing it. It returns `None` on success and raises `StateError` (a `ValueError`) on rejection.

## Capture and fixture schema

Use two isolated copies of one fixture, each called through its normal caller. For each copy supply `Run(before, after, writes)`: read `before` at bookkeeping entry after the completed ordinary acquire, and `after` at the preserved epilogue entry. Record **every** architectural store in that interval, in order. The caller frame and synchronization outside the interval are not checked. Do not restrict writes to known destinations, coalesce writes, drop same-value stores, or construct the end snapshot from the log.

`before` and `after` map byte addresses to immutable, nonempty little-endian `bytes`. Spans must be nonoverlapping; all four snapshots must have the same span bases and lengths. The two initial snapshots must also match byte for byte. `writes` is a list or tuple of `("w", address, size_in_bytes, unsigned_stored_value)` records (tuples or lists). Record the width and value of the **observed** store, not the predicted width or the number of changed bytes.

`Fixture(layout, raw_id, ownership)` describes the common input. `raw_id` is the unsigned 32-bit caller argument before acquire. `Layout` contains addresses, not values:

| Field | Required bytes |
| --- | --- |
| `limit` | u32 table capacity |
| `table_ptr` | u32 table base |
| `producer` | aligned word: low u16 producer and preserved high u16 |
| `consumer` | preserved u16; not a proof of ownership or space |
| `total` | u32 mandatory counter |
| `stats_ptr` | u32 context pointer; zero disables the optional counter |
| nonzero context + `0x4c` | u32 optional counter, required when enabled |
| table base minus two bytes | u16 guard, `limit` u16 entries, u16 guard |

Capacity is 1 through 65,536, and the old producer must be in range. Each field and the entire guarded table must fit within one captured span. Required regions are aligned, non-aliasing and do not wrap the 32-bit address space. Extra watched bytes are allowed and checked too, for instance the dormant stats word when the context is null.

`Ownership(ticket, reserved_slot, owner, evidence)` attests that the specific ticket is held by the CPU caller and the specific old producer slot is reserved and writable in each isolated copy. Supply `owner="cpu"` and a nonblank fixture reference or explanation from a positive source, such as the synthetic allocation ledger. The checker binds `ticket` to `raw_id & 0xffff` and `reserved_slot` to the captured old producer. Matching traces, cursor arithmetic, stale table words and absence of another owner do not establish the attestation.

Example with synthetic addresses (capture variables come from a recorder):

```python
from w25_state import Fixture, Layout, Ownership, Run, check

fixture = Fixture(
    layout=Layout(limit=0x1000, table_ptr=0x1004, producer=0x1008,
                  consumer=0x100c, total=0x1010, stats_ptr=0x1014),
    raw_id=0xa5c31234,
    ownership=Ownership(ticket=0x1234, reserved_slot=2, owner="cpu",
                        evidence="case ledger: checked-out ID 0x1234, reserved slot 2"),
)
check(fixture, Run(parent_before, parent_after, parent_writes),
      Run(candidate_before, candidate_after, candidate_writes))
```

## What is checked

The expected write sequence is derived independently from the fixture and the common initial bytes:

1. Store `raw_id & 0xffff` as a halfword at `table_base + 2 * old_producer`, even on wrap.
2. Increment the total with a 32-bit store, modulo `2**32`.
3. Compute `next16 = (old_producer + 1) & 0xffff`. Store zero if `next16 == limit` (a comparison to the full u32 limit), else `next16`, as a halfword.
4. If the context is nonzero, increment its counter with a 32-bit store, modulo `2**32`.

Each log must match the contract, not merely the other log. The checker replays the validated log against **that run's** initial bytes and compares every captured end byte. This checks all other table words and guard bytes, the producer high halfword, the consumer, and any other watches. Two matching bad logs, a missing same-value store, a byte store that happens to produce the right end bytes, and forged end memory inconsistent with a valid log all fail.

## Tests and optional actual inputs

Python 3.9+ and the standard library are enough for the baseline tests. From this directory:

```sh
python3 -m unittest -v test_w25_state test_actual_table_lifetime
```

In the verified offline W25 sandbox only, with the local publications and `return_pair` / `return_run` importable:

```sh
W25_ACTUAL=1 python3 -m unittest -v test_w25_state test_actual_table_lifetime
```

`actual_table_lifetime.actual_inputs()` can also be called directly there and returns a JSON-ready summary. The adapter uses `return_pair.views()` to verify the published CODE and initialized DATA. It invokes the existing runner once per image per case, through the normal caller on a fresh CPU. A temporary process-local observer around the runner's VM constructor adds only read-only snapshot and write hooks. It reads whole control and table spans at each boundary and retains every store hook in the window, including writes outside those spans. The initial capture must match its own read-only seed. The receipt hash and both publications' CODE/DATA identities are checked again at the end. No expected writes or predicted end bytes enter the capture path.

The report gives per-image store counts, observed ID-store width, and the number of changed ID bytes, plus cursor, consumer, optional stat and canary results. Cases cover ordinary returns with stats off and on, wrap, and a decorated one-byte-change case. The latter uses an otherwise ordinary larger CPU-only pool whose held ledger contains ID `0x005a`. The reserved slot starts as `0x5a5a`, so only its high byte should change, but both image logs must show a real two-byte store. The baseline probe tests the adapter with separately supplied end bytes and write events; it does not run the host runner.

## Evidence and limits

- **s1:3–5**, **s2:12–23,36–64**, and **s16:12–23** establish the scope, widths, old-slot placement, cursor arithmetic, and counter order. **s3:57–68,111–128,188–199** and **s4:10–44** illustrate separate canary watches and observations.
- **s5:3–7**, **s6:20–23,102–108**, and **s7:40–48,69–83,129–224** describe the local qualification interface, fixture ledger and seeding, and normal runner boundaries. **s11** records prior runs of the three fixed cases; those receipts are not used as observed input to this adapter. The larger one-byte case is proposed using the seeding rule in **s7:69–77**.
- This is a byte-and-store contract for a declared window and coverage, not an ABI audit or ownership discovery mechanism. It trusts the fixture attestation, isolation, and the recorder's independent snapshots and complete log; it cannot authenticate a wholly fabricated but self-consistent capture. The adapter adds no synchronization or device bindings. It does not exercise failed or pending paths, contact hardware, infer device retirement, or authorize buffer reuse.

The proposed baseline and optional tests have not been executed here.
