# W27 secondary return: passive receipt verifier

Validate existing normalized observations with `python3 prefixes.py receipt.json [receipt.json ...]`. Invalid or out-of-scope records cause a nonzero exit. Run the standard-library unit tests with `python3 -m unittest -v test_prefixes`. Test data are synthetic assertions, not observation receipts. No collector, firmware, or device access is required or included.

## Receipt format

One JSON object per invocation. Integers are JSON numbers (addresses below use hex notation).

- `schema`: `w27-secondary-return-v1`; `capture`: provenance identifier; `path`: `native` (W26 baseline) or `w27`; `gp`: observed entry register.
- `held`: the already CPU-held ID in the initial ownership record. `resident`: all occupied slot indices except `held_back`, which is a resident slot index or `null`. IDs come from the initial table, including the held-back cell. Stale data in unoccupied slots is not ownership evidence. Admitted fixtures have a free destination and at least one spare slot after the put; this does not infer consumer behavior.
- `ram`: disjoint named ranges, each `[start, entry_hex_bytes, end_hex_bytes]`. `table` includes the entire 32768-byte table at the recorded pointer and at least two guard bytes on each side. `table_ptr` (4 bytes), `cursor` (2), `total` (4), `stats_ptr` (4) are the exact little-endian cells at `gp+0x7e0`, `gp+0x7d8`, `gp+0x7e4`, `0x3e901f08`. Include the `stat` word at `stats_ptr_value+0x18` only when the pointer is non-null. Include sibling witnesses `regular` and `consumer`; extra watched ranges use additional names. Both images are observed samples, not extrapolations from the writes.
- `sites`: checked instruction PC attributions for the logical lock `status` read and `release` store, not IO bindings. For `w27` also supply the C-body PCs `table`, `total`, and (if stats are present) `stat_read`, `stat`. Native body sites come from s2.
- `events`: ordered observations of this invocation, using the rows below. `end`: `["before", phase, pc]` at an observed pre-instruction boundary, or `["complete"]` with an observed return row.

| In order | Observation row | Before-phase label |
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
| Observed return to this invocation's saved caller | `["return", caller_pc]` | `caller` |

A before-cut excludes the named row. `before status` has no retired status read or acquire return and is not a failure. `before release` has the producer write and tail transfer but no release store. `before caller` has the release store but is still a prefix (`returned: null`); a stopped PC alone does not supply the terminal return row. Wrap is credited only after writing zero to the cursor from the actual last slot (`0x3fff`), with the prior `a5=0x4000` observation. Counter increments use 32-bit arithmetic.

## Evidence and limits

The checker compares the exact ordered projection and both RAM images. A trusted passive observer must establish one invocation, correct fixture ownership and allocation, correct site attributions, and a lossless scoped projection. Omit unrelated loads and ordinary private frame/lock housekeeping; retain the specified markers, the optional counter access, and **all** other stores, including wrong or repeated stores. Take observations at the stated boundary, not by replaying or filling in events. Self-consistent JSON is not capture authentication or proof of image identity. No engine or physical binding, lifecycle, or external completion claim is made.

Scope and ABI come from s1; the operation order and native sites come from the assembly in s2. s3 (regular return) and s4 (pool initialization) inform the distinction between observation cuts and outcomes, not the W27 layout or any measured result.
