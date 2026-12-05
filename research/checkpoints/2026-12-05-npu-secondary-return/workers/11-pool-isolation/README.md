# W27 CPU pool isolation audit

`isolation.py` and `test_isolation.py` are self-contained (Python 3 standard library). From this directory:

```sh
python3 -m unittest -v test_isolation
```

For supplied before/after snapshots, use `isolation.required_blocks(layout)` for the exact address-to-length map and call `isolation.evaluate(layout, before, after, ticket=..., cpu_held=...)`. Each snapshot maps block starts to immutable, little-endian bytes. The fixture manifest supplies `gp`, regular cell addresses, the reserved stats location, and the placement. The held-ID set is supplied independently; absence from the ring is not evidence of CPU ownership. The evaluator returns a `Result` or raises `ValidationError`.

The audit covers all bytes in disjoint 16,384- and 28,672-entry table allocations (including both guards and padding), the CPU metadata window, and the reserved stats envelope even with a null stats pointer. It requires exactly one changed halfword in the secondary table, at the **old** producer slot. The only other allowed changes are the secondary producer, 32-bit total, and optional 32-bit secondary stat. The regular table and sibling metadata, the secondary consumer, and neighboring stats bytes must remain byte-for-byte equal. The cyclic half-open resident span includes the held-back slot; stale slots do not count. The fixture must leave distinct cursors before and after the append and have a distinguishable preimage at the target.

`test_isolation.make_case()` authors good snapshot pairs without calling the evaluator. `test_isolation.fault_cases(case)` independently yields `(name, modified_case, diagnostic_fragment)` for wrong destinations, out-of-slot/guard/padding and sibling changes, stats faults, incomplete/aliased coverage, and invalid inventory. Tests cross both placements, cursor wrap, stats enabled/null, and inline/separate stats coverage. These are offline byte fixtures, not events or firmware runs. The tests were not executed here.

**Evidence and limits.** s1:3,9 limits this to the ordinary CPU-held secondary return and offline verification. s2:17–53 supplies the software placement, guarded footprints and held-back fixture; RAM is inferred from the descriptor shared by s2 and s4:12. The 0x7000 regular limit in s3 is scoped to the recorded software resets, not hardware capacity. s4:36–63 supplies the native net update rules. The `[consumer, producer)` inventory and canary split are fixture conventions; equal-cursor inventory is not inferred. Synthetic regular addresses and the +0x4c stats sentinel do not assert a native stats alias. This is a net snapshot audit only: no proof of execution, store widths/order, absence of transient writes, actual ownership, or physical behavior.
