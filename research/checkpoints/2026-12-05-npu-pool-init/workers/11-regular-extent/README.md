# W26 regular ID return extent

This proposal tests one ordinary CPU-owned ID return into the **regular**
table. The baseline is a byte-array model and trace auditor. The opt-in
adapter uses the existing offline CPU replay, not a device or live pool.

## Evidence and effect

- **s1, s2:81–100,114–122:** boot gets `0x12`, publishes its pointer at
  `gp+0x7dc`, and index-fills `0x7000` halfwords (`0x0000`–`0x6fff`,
  `0xe000` bytes). It later clears both regular cursors. The `0x8a` table
  at `gp+0x7e0` has `0x4000` halfwords, is distinct, and is the only table
  filled by the separate two-lock reinitializer. The `0x7000` scratch
  clear is also distinct.
- **s3:29–70:** the public put at `0x84004b96` uses the regular pointer
  but reads a separate **32-bit** limit at `gp-0x7e8`. The fill count
  does not establish that word's configured run-time value or the actual
  ID domain. Both edge suites deliberately use a synthetic `0x7000`
  limit; the baseline also demonstrates a different explicit limit in
  the same initialized extent.
- **s4:10–29, s5:14–19,27–49,96–103:** W25's large test selects
  `n=0x4000` in the regular-put harness (whose pointer is still
  `gp+0x7dc`). That fixture size does not identify the secondary table
  or establish a live limit. W26 does not re-use the `0x4000` test cap.

Post-acquire data body (native assembly reference, **s3**):

| Native PC(s) | Ordered typed effect |
|---|---|
| `84004baa`, `84004bb2`, `84004bbc`, `84004bca`, `84004be4` | `LHU` producer; `LW` limit, regular pointer, global count, optional-stat pointer |
| `84004be8` | `SH` at `table + 2*old`: low 16 bits of public `a0`, saved in `s0` at `84004b9a` |
| `84004bf4`, `84004bf8` | `SW` incremented global count, then `SH` new producer |
| `84004bfe`, `84004c02` | If stat pointer is nonzero, `LW` and `SW` increment at `ptr+0x4c` |

Both counts increment modulo `2**32`. Set `n = (old+1) & 0xffff`, then
store `0 if n == limit_word else n` as the producer. This is an equality
comparison against the **full** word, not general modulo by the limit.
There is no table pre-read or consumer access in the body. No new assembly
applies to this adapter: the existing W26 loop routes (s1, s18, s19), W25
return route, callers, and lock helpers are left unchanged.

## Standard-library baseline

```python
from w26_extent import edge_cases, predict, synthetic_boot

boot = synthetic_boot(limit=0x7000)  # detached regular post-init projection
case = edge_cases(boot)["last", True]
effect = predict(case)              # ordered accesses, after snapshot, byte deltas
```

`prepare_fresh_cpu` validates an imported or synthetic projection: the
pointer must bind the given storage, the full index fill and zero regular
cursors must be present, and the full limit word must match the requested
fixture limit (2 through `0x7000`). Preparation changes only the detached
regular cursors and counters/stat pointer, not the fill, guards, or limit.
It preserves the W25 convention of `available + 1` resident IDs (including
one not yet readable). The complement is CPU-owned **by construction**;
stale words outside the span are not evidence of ownership. Imported
projections require independently known fresh CPU ownership.

The matrix uses producer `0x6ffe`/`0x6fff` (next `0x6fff`/`0`) and
null/present stats. `a0=0xa5c36fff` tests truncation to the highest synthetic
ID. Total wraps in every case; present stats wrap, null stats leave the
backing word untouched. On the last slot the index fill already contains
`0x6fff`: the typed `SH` is required even when no table byte changes.

To audit supplied offline observations, project the RAM (`0x5000` bytes)
and guarded table (`0xf000` bytes, table starting 128 bytes in) with
`Snapshot.from_regions`. Pass the public `raw_a0`, both `Snapshot`s, and
the complete ordered non-stack body events to `audit`. Events are
`(op, address, byte_width, unsigned_bits)`. For native observations, use
body entry `0x84004baa` through arrival at epilogue `0x84004c04`; do not
filter events by a whitelist of expected field addresses. Exact event and
byte-delta comparisons check the unchanged consumer, neighboring bytes,
other slots, and both guards independently. They do not authenticate the
capture or prove anything about memory outside its windows.

Baseline (Python 3.9+, `W26_ACTUAL` unset):

```sh
python -m unittest -v test_w26_extent test_actual_extent
```

The baseline uses handwritten expectations and deliberately altered test
observations. It needs no checkout artifacts, binaries, network, or hardware.

## Opt-in canonical replay

In the project's isolated host sandbox, with canonical modules on the
import path (or through `W26_HERE`) and the checked-loader cache available:

```sh
W26_ACTUAL=1 python -m unittest -v test_actual_extent.ActualReplayTests
# Or emit the compact report directly:
W26_ACTUAL=1 python -m actual_extent
```

`actual_extent.actual_inputs()` uses `pool_pair.views()` (s7) and checks
both cold builder records against those views and the current `PAIR.json`
(s11). It checks the getter/public edges, the three observed fill counts,
and child source entries using the schema emitted by **s8**. It does not
pin a `BOOT.json` digest: if both records have the expanded sequence, it
also checks the ordered fills, the count of 15 fixed-field stores, and the
typed regular publication sequence. The legacy schema instance in **s17** is accepted
without marking the expanded sequence verified.

It then calls `pool_reset.compare(..., chain=True)` (s9) for two fresh
`Scene`s on **both** images: penultimate and last, swapping the disjoint
storage labels between scenes. Each guest runs the public secondary
reinitializer and then the public regular put in the *same VM*. The
canonical scenes independently seed a regular table of the intended
extent; these are **not** continuations of the cold builder capture and
its bytes are not the source of their limit word. Both put scenes have
stats present and use hart 0 (no modeled identity needed).

Passive host probes delimit the two calls, check the completed acquire and
observe W25's source entry and return-to-glue PCs using the sites in **s5**.
They change no guest state. In addition to `compare`'s checks, the adapter
requires the recorded reset stores and put accesses to match independent
typed expectations on each image. The intermediate and final snapshots
must match the predicted edits to the full guard-inclusive table windows
and RAM: no change to regular storage during reinit, no change to secondary
storage or cursors during put, and an unchanged regular consumer. The
report contains only counts, synthetic values and binding metadata, not
raw images, snapshots or access logs.

No live reset, unavailable lock, grant forcing, device traffic, physical
binding, or runtime capacity inference is in scope. These proposal files
were not executed, compiled or deployed here.
