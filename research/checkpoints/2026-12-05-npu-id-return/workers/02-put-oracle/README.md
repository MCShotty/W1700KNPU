# W25 ordinary ID-return oracle

`w25_put.py` is a typed, side-effect-free reference for one bookkeeping operation at the native public return entry `0x84004b96`. It predicts the ordered effects, complete old and new covered data, and the logical transfer of one ID from the CPU ledger into the pool. It does not execute guest code or supply a semaphore result.

## Fixture and observation

- `Snapshot` holds address-sorted, disjoint `Region(base, data)` records with immutable bytes. Addresses and backing spans may not wrap. Supply the entire table in one region with nonempty canaries on both sides. Scalar accesses must be naturally aligned; the guarded table, bookkeeping fields and used statistics context cannot alias. A non-null context needs backing through its word at `+0x4c`. Include any other bytes that must stay unchanged (for example, the consumer, bytes adjacent to fields, and a dormant stats object).
- `Fixture` supplies that preimage, `gp`, the word argument `a0`, the original `caller_link`, and explicit `slot_count` and `id_count`. The ID is the low half of `a0` and must be in `[0, id_count)`. Both the old and resulting cursor must select backed slots. `slot_count` is the table extent, not the raw word used in the equality test.
- `Ledger(cpu_exclusive, live_slots)` requires two `frozenset[int]` witnesses: IDs attested as exclusively CPU-owned, and the **complete** set of occupied pool slots. Omitting a slot from that set attests vacancy. The returned ID must be attested and the old producer slot vacant. Live IDs must be in-range, unique and disjoint from the CPU set. Vacant bytes may be stale, even copies of the returned ID. A cursor, counter, raw limit or ID absent from the table does not prove ownership or space. Missing or inconsistent witnesses raise `FixtureError`; consistency checks cannot verify ownership outside the fixture.

Use `predict(fixture)` to get `Prediction.trace` and `Prediction.ledger_after`. For comparison, supply independently collected inputs:

```python
from w25_put import Trace, validate_trace

observation = Trace(captured_before, captured_events, captured_after)
validate_trace(fixture, observation)  # None or raises at the first mismatch
```

`Access(op, addr, width, value)` uses `"r"`/`"w"`, width in bytes and the unsigned little-endian value. `Call(target, descriptor, link)` records a helper entry boundary. The validator checks both images byte-for-byte, including their region extents; it never replays observed writes to produce the expectation. Passing its prediction back as an observation is not an independent check.

The oracle's data interval starts after an independently established ordinary acquire and ends before release, with the two helper entry markers surrounding the body records. Keep **all** non-stack bookkeeping accesses, including unexpected addresses. Instruction fetch, private frame accesses and synchronization-helper internals are outside this body model. A matching marker does not prove a grant, ABI integrity, or effective release. Pending and failed transactions are not modeled.

## Ordered body effects

| Order | Record |
| --- | --- |
| 1 | Acquire entry `0x840064b4`, descriptor `0x3e901bc4`, link `0x84004baa` |
| 2 | Read unsigned producer halfword at `gp+0x7ec` (2 bytes) |
| 3 | Read raw limit word at `gp-0x7e8` (4 bytes) |
| 4 | Read table pointer at `gp+0x7dc` (4 bytes) |
| 5 | Read total at `0x3e901bb0` (4 bytes) |
| 6 | Read statistics pointer at `0x3e901f08` (4 bytes, even when null) |
| 7 | Write low half of `a0` to `table + 2 * old_producer` (2 bytes; no slot load) |
| 8 | Write total + 1 modulo `2**32` (4 bytes) |
| 9 | Write resulting producer (2 bytes) |
| 10, only if non-null | Read then write `context+0x4c` (4 bytes each); increment modulo `2**32` |
| Last | Tail release entry `0x8400651c`, same descriptor, link is the original caller continuation |

`step16 = (old_producer + 1) & 0xffff`; the result is zero if `step16 == raw_limit`, otherwise `step16`. This compares with the **whole** word, not its low half; it is neither `>=` nor modulo the backing size. No consumer access is predicted. All other slots, both table canaries, and every other covered byte outside the listed stores are unchanged. The predicted ledger marks the **old** slot occupied and removes the ticket from the CPU set.

## Offline tests (default)

Python 3.10+, standard library only; no loader files or guest runner are imported by baseline tests. From this directory, with `W25_ACTUAL` unset:

```sh
python3 -m unittest -v test_w25_put test_actual_put_oracle
```

The original tests are retained: literal known answers, 400 deterministic combinations of backed cursor boundaries, raw word patterns, clean/decorated IDs, counter edges and absent/present stats, plus rejection tests for fixtures, traces and full images. The synthetic raw-word probes are arithmetic checks with explicit ownership/vacancy, not claims about hardware configurations. Adapter unit tests use separately written byte images and guest-shaped records, not emulator outputs. They perturb widths despite correct final bytes, add a body access at a helper address, check preflight rejection, and corrupt table canaries, adjacent scalar bytes and other untouched bytes.

## Optional: audit the 24 published paired cases

In the verified offline host sandbox with its existing checked publications and importable `return_pair` and `return_run` (including their installed dependencies):

```sh
W25_ACTUAL=1 python3 -m unittest -v test_actual_put_oracle.ActualTests
```

`actual_put_oracle.actual_inputs()` can also be called directly there; it returns a compact JSON-serializable report. No build, download, raw-data substitute, or fallback is attempted. Missing or mismatched actual inputs fail the opt-in test rather than being skipped.

- **Publication and observation.** Pin W25 `PAIR.json` and its linked W24 receipt, use `return_pair.views()` to verify the loader-published CODE and initialized DATA, and bind both executed CODE images and each captured summary to `RETURN.json`. Seed matching preimages from each role's initialized DATA. Make a fresh public `put` call on each image for every `single_cases()` row, via `return_run.execute` with no prefix stop. The typed expectation does not use the runner's `Oracle`, and neither receipt rows nor predicted events stand in for observed records.
- **Ownership and space.** Treat the catalogue's `case.tokens()` as an external witness for this closed, CPU-only fixture ID domain. Its resident list includes the extra resident slot that is not yet readable; placement starts at the declared consumer. Verify that the resident IDs and the held set partition this fixture's IDs, that the SRAM/table match the resident order, and that the specified ticket is explicitly held and the old producer slot free. The fixed fixtures happen to have matching numeric ID and slot extents; this is not a rule for arbitrary images. Nothing derives entitlement from the raw limit, total counter, stale cells, or a lock status.
- **Audit.** Use actual instruction entries and helper/link records to project `detail` and `events` onto bookkeeping, without filtering by address. Validate every ordered load/store and compare every byte of the complete SRAM and guarded table pages, including both adjacent canaries, unused slots, scalar neighbors, consumer and dormant stats. The enclosing helper records and entire modeled port page are checked separately; expected page bytes are only for comparison. The retained preimage applies to the body because the verified acquire records contain no SRAM/table stores. The runner excludes private stack traffic from this data capture. No status or helper return is injected by the adapter.
- **Coverage to verify.** 24 pairs / 48 calls, 432 body accesses, 12 cases with stats present and 12 absent, 6 cursor equality wraps, 12 decorated arguments, and `0x7000` captured final data bytes per call. In the fixed real-file cases the total advances from `0xfffffffe` to `0xffffffff`; the present stat wraps to zero. The total's rollover and the 16-bit unsigned/high-word arithmetic boundaries are checked by the baseline synthetic cases, not attributed to the published runs.

**Evidence and limits.** The load order, unsigned step and branch mask, stores, statistic branch and call boundaries come from the native listing (s2:29–70), not decompiler expression order. s1:3–5 defines the ordinary caller scope and s15–s17 show the source-route structure; they are not used to generate observed effects. s6:102–108 and s10 describe the loader views; s7:26–83,129–225,248–264 describes fixtures, capture and receipt format; s11 records the paired results and pin. The prior abstract call completion in s3/s4 is not used. The stock runner observes native helper instructions with ordinary matching fixture status; hart 0 executes the CSR in the emulator and nonzero hart identities are modeled. This is not physical grant, arbitration, release effectiveness, engine retirement, or safe pending-buffer reuse evidence. No hardware, failed-lock execution, forced grants, or device-buffer reclamation are part of the proposal. No test execution, deployment, or integration by this submission is claimed.
