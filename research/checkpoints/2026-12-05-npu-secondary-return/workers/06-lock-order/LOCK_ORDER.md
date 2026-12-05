# W27 recorded public-return checks

`w27_lock_order.py` is a Python 3 standard-library validator. It reads only
normalized offline observations, not CODE, ELF, or a target. It never runs or
resumes instructions and never supplies a status reply.

```sh
python3 w27_lock_order.py recording.json
python3 w27_lock_order.py stopped.json --against complete.json  # optional same-case comparison
python3 -m unittest -v test_w27_lock_order
```

`validate(obj)` checks control/ABI evidence and then independently checks the
ordered data footprint and snapshots. The result distinguishes an observed
caller return from a passive stop. `compare_prefix` additionally checks the
exact observed prefix against a separately supplied, validated complete record
with the same fixture and sampling pattern. It does not build either record.
The CLI exits nonzero on rejection. Tests are synthetic unit fixtures only;
no test execution or real W27 receipt validation is claimed here.

## Normalized receipt

Use observations already captured in the healthy, isolated secondary producer
case. This is a proposed intake contract, not a claim about an existing JSON
format. Normalize only what was captured; s3 digests/marks and s4 summaries
are not sufficient to reconstruct such a receipt. Files can be read from a
receipt directory such as `W27_HERE`; no environment or image is required.

- `variant`: `"native"` (unchanged path) or `"w27"` (ordinary selected path).
  `cut`: `"status"`, `"table"`, `"stat"`, `"cursor"`, `"release"`, or
  `"complete"`. `ret`: null at a cut, otherwise the observed caller `a0`
  (zero in the supported normal profile).
- `visits`: ordered `[pc, word_or_null, x_or_null]` rows, including the terminal
  **pre-instruction** visit. `word` is the sampled LE instruction as an integer;
  `x` is the sampled RV32 `x0..x31` array. Include all PC visits, from the
  explicit single `JAL` caller or observed `AUIPC/JALR` caller pair. Supply the
  word at each witnessed transfer, CSR, data access, pending access, and original
  `0x84004d22` when reached. Supply registers there and at the caller, transfer
  destinations, CSR successor, and `0x84004d5a` if reached. Unneeded samples can
  be null. For completion the last visit is the caller's actual resume PC,
  reached by a recorded return from the native release routine.
- `accesses`: ordered `[visit_index, "r"|"w", address, width, value]` rows with
  zero-based visit indices, unsigned LE values, and widths in bytes. Include
  **all non-stack data accesses**, including lock-fixture words. Only the
  separately checked private-stack traffic is omitted, as in the s4 projection.
  No row belongs to the terminal visit. `hart` is the observed integer 0–7;
  `hart_model` is null or `"mhartid"` (nonzero hart only). `modeled` is the list
  of the actual modeled CSR visit indices, empty when unmodeled. Both native
  lock helpers must observe the same hart; the CSR witness permits only an
  `a0` change. No other model or modeled completion is accepted.
- `regions`: disjoint `[base, before_hex, after_hex]` byte snapshots from the
  same invocation/cut. Cover the full secondary table, guards, named fixture
  fields and all observed accesses; extra captured data bytes are checked too.
  `guard` is the byte count on **each** side of the 32768-byte table, all within
  one region. `held_id` is the CPU-held low-halfword token; the full raw argument
  is witnessed through the ABI. `resident_slots` inventories **all** resident
  slot indices (including held-back); the old cursor must name a free slot and
  the held token must not be resident. Ownership, inventory completeness and
  separation from siblings are healthy-fixture preconditions, not inferred
  from a cursor or from snapshots.

The excluded instruction is the status load, table SH, optional stat store
(after its load), wrapped cursor SH, or release store (after entering the
native release helper and rereading the selector). Before the table store only
the four critical-path input loads are allowed after acquire. After the table
store comes the total store, then optional stat load/store, then cursor, then
release. The validator checks exact positions/widths/values and compares every
captured after byte using only observed writes. A seeded status word, plausible
end state, or even an observed release store is not evidence of caller return.

## Evidence and limits

- **s1, s2:** W27 scope, original public/selector/epilogue boundaries, and native
  access order (assembly, not decompiler ordering). The lock argument and
  original data instruction words are derived from the s2 instruction listing.
- **s4:** W25 code gives the normal generic lock fixture's status PC and word,
  request/status/release slot and bank expressions, helper links, ABI projection,
  and stop-before convention. Applying that lock profile (including caller
  `a0 == 0`) to W27 is a compatibility assumption, not a W27 observation. W25
  table order, addresses, and stat offset are **not** the W27 rules.
- **s3:** Reset receipt corroborates native helper endpoints and the limited
  hart model in another operation; counts, marks and digests aren't W27 traces.

These are consistency checks on a trusted capture, not capture authentication,
loaded-image verification, proof of recorder completeness, or hardware/engine
retirement evidence. Omitted private stack and uncaptured bytes are not replayed.
No failed-lock route, sibling execution, lifecycle, device ownership transition,
external completion, or physical endpoint is covered.
