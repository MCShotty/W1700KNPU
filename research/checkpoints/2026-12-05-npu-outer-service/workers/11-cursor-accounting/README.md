# RX cursor, index, and return-status checker

This is an offline oracle for **returned** RX service calls on logical rings 0 and 1. It checks the RX software next cursor, the last *posted* consumed index, each band's outgoing software next cursor, the sequence of posts, and the candidate's returned integer. Passing means the supplied observations match this software contract. Neither an index write nor a returned `1` establishes engine completion, delivery, or resource release.

## Run

Use Python 3.8 or later. The module and tests use only the standard library. No device, network, credentials, build, ELF, or other fixture file is needed for the baseline tests.

```sh
python -m unittest discover -v
python rx_cursor_checker.py generate --seed 17 --extra-calls 4 > trace.json
python rx_cursor_checker.py predict trace.json > expected.json  # oracle output for inspection
python rx_cursor_checker.py check trace.json candidate.json
```

`candidate.json` must come from your independent offline candidate recorder, not from `predict`. There is no candidate runner in this package. `check` exits 0 for a match, 1 for a candidate discrepancy (with paths such as `observation[3].returned`), and 2 for malformed input fixtures, invalid JSON or file errors. The Python API is `generate(seed=0, extra_calls=12)`, `predict(trace)` and `check(trace, observed)`. The last returns a list of differences, empty on a match; invalid input fixtures raise `TraceError`. APIs accept ordinary JSON-shaped Python objects (lists, not tuples).

The generator is deterministic for a seed on the same Python runtime. It has an eight-call core with nonalternating mixed-band runs, RX and independent outgoing wraps, an empty slot after a full batch, a refusal immediately after a full batch, and a later call consuming the refusally stopped call's unread suffix. An interleaved other-ring call changes a shared logical band cursor before resumption. The optional seeded tail (`--extra-calls 0..16`, `--seed 0..4294967295`) varies bursts, budgets, and stopping reasons without depending on the oracle or reusing a used slot. Tests include hand-calculated observations, an independent per-attempt recording double for generated fixtures, and mutations to observations and stimuli. Tests were not run as part of this submission.

## Input plan

- `band_sizes` provides two independent positive logical moduli (`1..2^32`). It is not a topology description. Source cursor arithmetic is always modulo 1024.
- `initial` seeds `rx_next`, `rx_last`, and `out_next` as pairs in ring or band label order `[0, 1]`. `rx_last` may be `null` until a prior RX index is known, and otherwise denotes the inherited index observation. It is not reconstructed from `rx_next`.
- Each call has `ring` (0 or 1), `budget` (unsigned 32-bit integer), and `ready`. The list is a contiguous offered prefix from that ring's current `rx_next`, at most one source-ring traversal. A missing slot after the prefix is not ready. There are no arrivals or reoffers during a call. The unread suffix on budget stop or refusal must prefix the next call to that same ring, even across intervening other-ring calls; additional offers can be appended. For this fixture format the unread script entries are carried unchanged.
- `['ok', band]` stipulates a successful forward that sets the output byte and advances exactly that band's outgoing cursor once. `['no_id']` stipulates a ready slot for which the replacement allocation fails (no forward or band-byte write). `['refused']` stipulates that forward returns refusal and leaves the byte alone; `['refused', band]` explicitly stipulates a byte write on refusal, useful for outer-contract tests. Neither kind of refusal advances an outgoing cursor. The explicit write variant is not a claim about what the real forward does.

The oracle independently takes the budget-eligible prefix and truncates it **including** the first refusal. Positive budgets are capped at 128. A zero budget is a post-attempt unsigned decrement, so it does not impose a zero-slot limit; the finite no-reoffer snapshot bounds the call. Every consumed slot advances the RX next cursor, including the refusing slot. The consumed prefix is partitioned into groups of eight attempts and a possible shorter tail. Each group posts its **last consumed** source index before any publisher call. A group with successes supplies the current band byte and the total successes in the group (across both bands), then posts that band's **current outgoing next cursor**. It does not add the count to that cursor or post the other band just because it advanced. A refusal-only group posts only RX. Every call saves the RX next cursor, even if unchanged. Returned status is `1` if there was any RX index publication in this call, otherwise `0`; it is not a success count or a comparison of old and new cursors.

## Recording and a worked example

The observed JSON is a list with one object per invocation, in order. `state` is the end-of-call snapshot for **both** rings and **both** bands. `events` is the actual ordered projection of `['rx_index', ring, last]`, `['publish', band, count]`, `['out_index', band, next]`, and `['rx_save', ring, next]`. Capture the two kinds of index writes independently from cursor memory, publisher arguments from call entry, and `returned` from the actual status word. Track `rx_last` from actual RX writes and the inherited seed, not from `rx_next - 1`. Do not infer a write from an unchanged cursor or replace an unreturned status with `0`. Other instrumentation is outside this projection; the observation format has no completion field.

Example `mini.json` (manual fixture):

```json
{
  "band_sizes": [512, 1024],
  "initial": {"rx_next": [1023, 20], "rx_last": [null, 19], "out_next": [511, 12]},
  "calls": [
    {"ring": 0, "budget": 4, "ready": [["ok", 0], ["ok", 1], ["ok", 0], ["no_id"]]},
    {"ring": 0, "budget": 0, "ready": []}
  ]
}
```

The first call consumes source slots `1023, 0, 1, 2`, including the refusal. Both outgoing cursors advance, but only band 0 is posted. The second call is idle and preserves the previous index. Here is the corresponding hand-calculated `mini-observed.json`:

```json
[
  {
    "state": {"rx_next": [3, 20], "rx_last": [2, 19], "out_next": [1, 13]},
    "events": [["rx_index", 0, 2], ["publish", 0, 3], ["out_index", 0, 1], ["rx_save", 0, 3]],
    "returned": 1
  },
  {
    "state": {"rx_next": [3, 20], "rx_last": [2, 19], "out_next": [1, 13]},
    "events": [["rx_save", 0, 3]],
    "returned": 0
  }
]
```

Use `python rx_cursor_checker.py check mini.json mini-observed.json` to check this example.

## Evidence and limits

- **Observed:** `s1:20–24,90–97,109–191` and `s2:25–39,47–104` show the source-ring arithmetic, refusal and batching rules, the caller's mutable band byte and count, the unconditional cursor save on the normal path, and the index-based return value. `s3:233–380,494–542,594–696` records separate source/outgoing index values, idle/no-free behavior, and refusal at or after a full batch.
- **Fixture assumptions:** The single-band wraps in `s3:233–331,494–542,698–755` suggest the generator's moduli 512 and 1024. Mixed-band transitions are predictions using independent per-band increments and publication of the selected band's cursor, not measured mixed-band W24 behavior. The oracle assumes valid supplied offers and completed collaborator responses. It does not allocate resources, change admission, or infer slot availability from an index post.
- **Not covered:** `s3:766–771` explicitly records no observed engine retirement. `s4:293–310,603–663,1348–1351` includes modeled pending paths, not device completion; a pending or truncated call is outside this returned-call schema. The checker does not verify waits, descriptor fields, ID lifetimes, asynchronous arrivals, physical endpoint mapping, or effects outside the recorded projection.
- **W24 context, not a result:** The stated design keeps public ABI `0x84009da4`, places source at `0x84058800`, links to existing C forward `0x84057400` and publisher `0x84057200`, routes only normal 0/1 inputs to the C service, and leaves original caller instructions intact. This package neither modifies nor verifies that layout, dispatch, linkage, or instruction preservation. It does not contact a device.
