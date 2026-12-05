# W27 recorded public-return validation

`synchronization.py` uses only the Python 3 standard library and normalized
offline observations. It reads no CODE or ELF, never runs or resumes
instructions, and never supplies a status reply.

```sh
python3 synchronization.py recording.json
python3 synchronization.py stopped.json --against complete.json  # optional
python3 -m unittest -v test_synchronization
```

`validate(obj)` checks control/ABI evidence and independently checks the
ordered access footprint and byte snapshots. `compare_prefix` additionally
checks the exact observed prefix against a separately supplied, validated
complete record of the same case. It does not generate either record. The CLI
exits nonzero on rejection. The tests are synthetic unit fixtures; neither
executed tests nor validation of a real W27 receipt is claimed.

## Receipt contract

Use only observations already captured for the healthy, isolated secondary
producer. This is a normalized intake format, not an assertion that an
existing receipt has these fields. Do not reconstruct missing observations
from counts, marks, hashes, final state, or an expected trace. The input can
live in a receipt directory such as `W27_HERE`; no environment is required.

- `variant`: `"native"` (unchanged path) or `"w27"` (ordinary selected path).
  `cut`: `"status"`, `"table"`, `"stat"`, `"cursor"`, `"release"`, or
  `"complete"`. `ret`: null at a cut, otherwise the observed caller `a0`
  (zero in the supported normal profile).
- `visits`: ordered `[pc, word_or_null, x_or_null]` rows, including the terminal
  **pre-instruction** visit. `word` is the sampled LE instruction as an integer;
  `x` is the sampled RV32 `x0..x31` array. Include all PC visits, starting with
  one explicit `JAL` or `AUIPC/JALR` caller. Supply the word at each witnessed
  transfer, CSR, observed or pending access, and original `0x84004d22` if
  reached. Supply registers there and at transfer targets, the CSR successor,
  and `0x84004d5a` if reached. Unneeded samples can be null. For a complete
  recording the terminal visit is the caller's actual resume PC, reached by a
  witnessed return from the native release routine.
- `accesses`: ordered `[visit_index, "r"|"w", address, width, value]` rows with
  zero-based indices, unsigned LE values, and widths in bytes. Include **all
  non-stack accesses** including the lock fixture. Omit only independently
  checked private-stack traffic, as in the s4 projection. No access row belongs
  to the terminal visit. `hart` is the observed integer 0–7; `hart_model` is null
  or `"mhartid"` (nonzero hart only). `modeled` lists the actual modeled CSR
  visit indices, empty when unmodeled. The native helpers see the same hart;
  the CSR witness permits only an `a0` change, not a modeled status or return.
- `regions`: disjoint `[base, before_hex, after_hex]` snapshots of the same
  invocation/cut. Cover the full secondary table, guards, named fixture fields
  and observed accesses. `guard` is the byte count on **each** side of the
  32768-byte table, all within one region. `held_id` is the CPU-held low-halfword
  token; the full raw argument is witnessed through the ABI. `resident_slots`
  inventories **all** resident slot indices, including held-back entries. The
  old cursor must name a free slot and the held token must not be resident.
  Inventory completeness, CPU ownership and distinct sibling backing are
  fixture preconditions, not inferred from the cursor or snapshots.

A cut excludes the pending status load, table SH, optional stat store (after
its load), cursor SH, or release store (after the native tail and selector
reread). Only the four critical-path input loads occur between successful
acquire and the table store. Then come the total store, optional stat
load/store, wrapped cursor store, and native release. Accesses are matched
exactly in order and position; all captured after bytes must agree with the
observed writes alone. A seeded status, a plausible end state, or even a
recorded release store does not establish caller return.

## Evidence and limits

- **s1:3–9, s2:28–67:** W27 scope, public/selector/epilogue boundaries, and
  the native data order from assembly rather than decompiler order. The
  lock argument and original access instruction words are derived from s2.
- **s4:65–67, 96–103, 135–205:** W25 source provides the normal lock-fixture
  slot/bank arithmetic, successful word and status PC, CSR helper links,
  ABI and stop-before convention. Reusing this lock profile (including the
  caller word zero) for W27 is a compatibility assumption, not a measured W27
  result. W25's regular-pool data addresses and ordering are not reused.
- **s3:8–48, 78–81, 484–491:** Reset corroborates the native helper endpoints
  and limited hart model in a different operation; its summary is not a W27
  trace and is not a receipt for this validator.

The checks detect inconsistent or unsupported progress in a trusted
recording. They do not authenticate captures, establish recorder completeness,
verify loaded images, or replay the omitted stack. No failed-lock path,
sibling execution, ownership transition, external completion, hardware, engine,
or physical endpoint is covered.
