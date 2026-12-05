# W27 secondary return: offline receipt checks

`python3 secondary_prefix.py receipt.json [receipt.json ...]` checks existing normalized receipts and prints one result per input. `python3 -m unittest -v test_secondary_prefix` runs the synthetic schema/functional tests. No collector, firmware, device access, or generated observation receipt is included.

## Receipt format

One JSON object per invocation. Integers below are JSON numbers (addresses in this document use hex notation).

- `schema`: `w27-secondary-return-v1`; `capture`: provenance identifier; `path`: `native` (W26 baseline) or `w27`; `gp`: observed entry register.
- `held`: the already CPU-held ID in that invocation's initial ownership record. `resident`: all other resident slot indices, excluding `held_back`, which is a resident slot index or `null`. The verifier uses IDs from the initial table, including the held-back cell. Stale data in unoccupied slots is not ownership evidence. Admitted fixtures have a free destination and at least one spare slot after the put; this does not infer consumer behavior.
- `ram`: named, nonoverlapping ranges, each `[start, entry_hex_bytes, end_hex_bytes]`. `table` includes the entire 32768-byte table at the recorded table pointer and at least two guard bytes on each side. `table_ptr`, `cursor`, `total`, `stats_ptr` are the exact little-endian cells at `gp+0x7e0`, `gp+0x7d8`, `gp+0x7e4`, `0x3e901f08`, respectively. Include the `stat` word at `stats_ptr_value+0x18` only when non-null. Include sibling witnesses `regular` and `consumer`; extra watched ranges use additional names. Both images are samples, not state extrapolated from the writes.
- `sites`: checked instruction PC attributions for the logical lock `status` read and `release` store, not IO bindings. For `w27` also supply the C-body PCs `table`, `total`, and (if statistics are present) `stat_read`, `stat`. Native body sites are fixed from s2.
- `events`: an ordered observation projection of this invocation, with the row forms below. `end`: `["before", phase, pc]` at an observed pre-instruction boundary, or `["complete"]` with an observed return row.

| In order | Observation row | Before-phase label, if supported |
|---|---|---|
| Public entry | `["entry", pc, raw_a0, caller_ra]` | |
| Native acquire transfer | `["acquire-call", pc, target]` | |
| Retired status load | `["status-read", pc]` | `status` |
| Observed matching acquire return | `["acquired", pc, a0]` (must be zero) | |
| Table halfword then total word | one `["store", pc, addr, width_bytes, value]` each | `table`, `total` |
| Optional counter load and store | `["load", pc, addr, width_bytes, value]`, then a `store` row | `stat` (before store, after load) |
| Native wrap entry | `["prewrap", pc, a5]` | |
| Producer halfword write | `store` row | `cursor` |
| Native release tail transfer | `["release-tail", pc, target]` | |
| Retired release store | `["release-store", pc]` | `release` |
| Observed return to the entry invocation's saved caller | `["return", caller_pc]` | `caller` |

A `before` capture excludes the phase's row. `before status` has zero retired status reads and no acquire return; there is no failure outcome. `before release` has the producer write and tail transfer but not the release store. `before caller` has the release store but is still a prefix (`returned: null`); a stopped PC alone cannot supply the terminal return row. Cursor wrap is credited only after the actual last-slot (`0x3fff`) cursor write to zero, with the prior `a5=0x4000` observation. Counter increments use 32-bit arithmetic.

## Evidence boundary

The verifier checks the exact ordered projection and both RAM images. It relies on the receipt's provenance: one invocation, passive samples, correct ownership and site attribution, and no omitted, substituted, or coalesced in-scope events. The projection can omit unrelated loads and private frame/ordinary lock bookkeeping; retain the specified markers, the optional counter access, and **all** other stores (including wrong or repeated stores), not just writes to expected destinations. A prefix must come from observations at its actual boundary; do not export a prefix by replaying or filling in events. No proof of allocation, ownership, site attribution, or execution is possible from a self-consistent JSON record alone. No device, engine quiescence, lifecycle, or release-to-external-completion claim is made.

s1 and the native assembly in s2 specify W27 scope and order. s3 (regular return) and s4 (pool initialization) inform the distinction between observation cuts and outcomes only; their events, statistics layout, and fixture data are not inputs or W27 measurements.
