# Original RRO MSDU-page producer: c9b0

## Finding from the reviewed instructions

The four startup reads can repeat **before** admission. The worker does **not** repeat those checks after admission in the same invocation. This is a local control-flow result, not a STOP/GET or DMA-retirement result.

| RV32 word load PC | Effective address | Conditional PC | Zero successor | Nonzero successor |
|---|---|---|---|---|
| `8400c9ee` | `3e901f44` | `8400c9f0` | `8400c9ee` | `8400c9f2` |
| `8400c9f2` | `3e903954` | `8400c9f4` | `8400c9ee` | `8400c9f6` |
| `8400c9f6` | `3e902ce8` | `8400c9f8` | `8400c9ee` | `8400c9fa` |
| `8400c9fa` | `3e9046ec` | `8400c9fc` | `8400c9ee` | `8400c9fe` |

These are `C.LW` to `a5` and `C.BEQZ a5` (s2:82–97). The addresses are `u32(AUIPC-PC + upper + signed-ADDI)`. A later zero restarts at the **first load**, not at the most recent load. Success means four consecutive tests saw nonzero in this order; it is not an atomic sample or a particular enable bit test. `46f0` is not on this list.

The final branch's success edge leads to the startup delay and one print. After the print, the loop starts at `8400ca72`. Each pass visits all three rings. Each ring snapshots its register at the observed pointer plus `0xc`, compares that snapshot to the local cursor, and makes at most `0x2400` helper attempts (including failures) before writing the cursor back. The worker does not use the helper's `a0` status as its loop predicate. The three local link values are part of the proof, not supplied replacements:

| Cursor address | Call | Native helper entry | Decoded link |
|---|---|---|---|
| `3e904580` | `8400ca88` | `8400bfba` | `8400ca8c` |
| `3e902ac8` | `8400cab8` | `8400c0a8` | `8400cabc` |
| `3e904598` | `8400cae8` | `8400c196` | `8400caec` |

After the third writeback, `8400cb0a` branches within the 50,000-iteration delay, and the unconditional `C.J` at `8400cb0c` targets **`8400ca72`** (s2:132–187). Neither the cursor compare nor the 16-bit budget check is an admission check. The helper `-1`, cursor-wrap and batch-byte tests (s3–s5) are not admission checks either. With well-formed addresses, intact local stack/ABI and returning calls, the repeated worker path neither returns nor reloads `46ec` as an admission flag. This does not require that `46ec` remain nonzero. It does not show liveness of a callback that fails to return.

The code checker walks mixed 16-/32-bit instruction boundaries for the whole reviewed worker and the three helpers. It includes both successors of each conditional and rejects edges out of a local interval or into another instruction's interior. Calls have explicit targets and true link-PC summary edges; only the three reviewed helper returns terminate helper CFGs. Removing any one startup nonzero edge must make **the entire post-cut region** unreachable from entry. Conversely, the forward closure from `8400c9fe` must exclude the entire startup prefix, and the `ca72` region must be closed and strongly connected. The listing predicts 120 worker instructions and 56 in that closed lap region. This covers both directions structurally, not just the warm path of a finite trace.

## Identity and predecessor evidence

The CLI checks the complete original CODE digest and length from s7:84–96 before decoding. Optional selected CODE and manifest hashes are from s8:219–220; the manifest is only digest-checked, not interpreted. A selected trace must have the same `c9b0` bytes as pristine, and any entered helper must also have pristine bytes. The checker does not reinterpret a changed selected body as the original.

The candidate xref scan searches halfwords for `JAL`, `C.JAL`, `C.J`, and adjacent `AUIPC`/`LUI` + `JALR` forms with normal link or tail semantics. It can include data or an upper halfword. A candidate or a matching saved RA does not establish a caller. For `bound-direct` or `bound-adjacent-constant`, the input must contain the actual immediately preceding transfer and entry RA from the same hart (and the actual adjacent setup if applicable). The checker decodes the edge in the **active** image, computes its target, and checks `pc+2`, `pc+4`, or preservation of RA as appropriate. A computed transfer with only a sampled source has `computed-predecessor-unresolved`; no transfer observation gives `predecessor-unobserved`. Both allow local observations, not a caller-bound admission witness. Even a bound **immediate** edge does not prove the earlier boot/guard path. An interior-only capture cannot prove entry admission with this checker.

The catalogue does not identify a verified immediate caller of `c9b0`. In particular, s8's edge `8400e37a -> 84047000` is **to the selected cold-ring gate**, not to `c9b0`; it is checked and reported separately. The s6 test traces core-5 entry to a different worker (`cb0e`) and includes modeled enables and external effects; it is neither reused nor treated as a trace of `c9b0`.

## Replay and input format

From the private deliverable directory, with Python 3, no third-party packages:

```sh
python3 -m unittest -v test_verify_rro_c9b0
python3 verify_rro_c9b0.py --original-code .local/npu-quiescence/firmware/en7581_MT7996_npu_rv32.bin
```

The CODE path above is relative to the repository (s6:15–19); adjust its prefix if the script is run elsewhere. Use `--trace path/to/observation.json` for a captured observation stream, and optionally `--selected-code "$SELECTED_CODE"` for the retained s8 CODE. With it, `--trace` selects the selected image, not the original. Optional unittest replay uses `RRO_ORIGINAL_CODE` and `RRO_SELECTED_CODE` pointing at already-retained local files. Absent optional inputs are skipped; inputs explicitly configured but unreadable or with a wrong pin are errors.

The input is one finite, contiguous invocation prefix as viewed at this interface. It must begin at `8400c9b0` and specify the **observed** aligned entry SP. The prefix does not permit starting a CPU or writing any state; the verifier reconstructs value relations in private Python state. The following illustrates the format with hypothetical data, not an actual observation:

```json
{
  "sha256": "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643",
  "entry": {"pc": "0x8400c9b0", "sp": "0x84035e00"},
  "claims": {"initial_gate_recurs": false, "local_admitted": false, "predecessor_bound": false},
  "events": [
    {"kind": "load", "pc": "0x8400c9ee", "addr": "0x3e901f44", "width": 4, "value": 0},
    {"kind": "branch", "pc": "0x8400c9f0", "next": "0x8400c9ee"}
  ]
}
```

Use unsigned RV32 JSON integers or strings such as `"0xffffffff"`. `entry.ra` is optional without a predecessor. To bind an edge, include `entry.ra` and `entry.prev` with observed `pc` and `next`, `before_ra` for a tail, `rs1_value` for a JALR, and `setup_pc` **only** when the preceding setup instruction was captured immediately before that transfer. A header with `ra` alone stays unbound.

Every event carries `kind` and `pc`. Extra fields:

| Kind | Fields / meaning |
|---|---|
| `load`, `store` | `addr`, `width` in bytes, `value`. Required for non-local-stack accesses; the pinned instructions determine width/address and expected CPU store value. External reads are observations, not inferred from an invented device model. |
| `branch`, `jump`, `return` | Observed `next`. Conditional outcomes must agree with the actual decoded comparison and value history. A helper `return` must use the link installed by its verified call. |
| `call` | `next` is helper entry; `link` is its observed return address at entry. |
| `external` | `next`, `link`, `resume`, `a0` for the observed print or allocator call **and matching return**. Internal execution of those callees is opaque; only ordinary ABI return assumptions are used. |
| `run` | At the branch PC of either reviewed stack-only delay: `taken` consecutive taken outcomes followed by one observed exit to `next`. An uninterrupted startup run is `ca22` / 99999 / `ca26`; an uninterrupted lap run is `cb0a` / 49999 / `cb0c`. Individual `branch` records instead are also supported. No compression across gate reads, helper effects or ring branches. |
| `sample` | `addr`, `width` (=4), `value` of an ambient startup-word observation at the current validation frontier, e.g. `ca72` immediately after a `cb0c` jump. It supplies **no CPU load** and changes no modeled memory or register. A later CPU event can occur after a zero sample without implying how the word changed or how long it was zero. |

Ordinary arithmetic and local stack accesses are checked from the pinned code and the private stack model. A malformed branch, skipped required observation, incorrect effective address or link, nonmatching digest, or claim that the original gate recurs is an error. A prefix may stop without reaching a gate or completing a lap; absence in a prefix is not negative hardware evidence. `branch_coverage` reports counts for each direction, including zeros, and separates these observations from static reachability. The startup delay's skip edge is structurally included but not taken given the original zeroed local counter. The tests do not force the edge reachable. The helper's post-increment zero branch is likewise not exercised by overflowed cursors.

### What counts as a CPU event

Optional per-event `stage` claims are checked, not used to derive outcomes. `helper-attempt` marks a verified call, not a queue mutation. `allocator-failed` marks the matched failure return with no slot writes. `cpu-queued` means the observed CPU ID store and all four ordered descriptor word stores on the successful allocation path; it does not assert notification. `doorbell-write` means the conditional CPU store through the ring register pointer at `+8`. `cursor-writeback` can store the unchanged cursor. The helper's success return, the batch publication store, and mailbox STOP/GET are not evidence of external ingress retirement. A `retired` label is rejected, not silently changed into a proof that the event never retired. There is no modeled IRQ, drain, READY, cache/DMA visibility, or release of a pending owner; s8's empty direct-site lists do not prove absence of arbitrary indirect or hardware activity.

## Focused checks supplied; execution status

The tests use listing-based in-memory code sketches and synthetic observations of ordinary data, or optionally run the same observation checker against retained pinned bytes. They cover the four independent zero/restart paths, retry then admission, two laps with a later zero sample, no-work cursor writeback, failed allocation, batch notification vs no notification, ring wrap, exhaustion at exactly `0x2400`, mixed-width link and JALR rules, and unknown predecessors. Negative controls include a poisoned backedge, a branch into an instruction interior, below-gate entry, stale image/link bindings, fake repeated admission, a missing descriptor store, and false retirement at call, queue and doorbell stages. Test sketches cannot pass the production CLI pins. No test or CLI run was performed here; the source excerpts, not runtime results, are the evidence for the finding above.
