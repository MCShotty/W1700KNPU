# W25 sequential CPU ID pool

This models completed PUT and POP calls on a well-formed synthetic ring.
One or more harts share it and take turns at whole-call boundaries. It is
not a lock, firmware, or device simulator; there is no pending-device state.

## Observed bookkeeping

- **s2:36–64**: PUT loads producer `P` from `gp+0x7ec`, limit from
  `gp-0x7e8`, and the table base from `gp+0x7dc`. It stores the low 16 bits
  into **old** `table[P]` (`sh` at `0x84004be8`), increments the PUT total
  at `0x3e901bb0`, stores the advanced `P`, and optionally increments the
  context word at `+0x4c`. There is no capacity check in the native body.
  **s17:12–23** shows the same bookkeeping in the ordinary C path;
  **s1:3–5** identifies the ordinary CPU-return scope and unchanged POP.
- **s3:59–103**: POP loads consumer `C` from `0x3e901bb4` and compares
  **advanced** `C` with `P`. If equal, POP returns `-1` without loading a
  table item or moving `C`. Only the optional `+0x54` word is incremented.
  Otherwise POP increments the success total at `gp+0x7f0` and optional
  `+0x50` word, reads **old** `table[C]` with `lh` (`0x84004c9a`), and
  stores the advanced `C`. It does not clear the old cell. The totals and
  optional counters are 32-bit words, not depth.

## Derived live slots and ownership

Both bodies advance an index by computing `t = (index + 1) & 0xffff`,
then choosing `0` if `t == limit` and `t` otherwise. For a table of length
`N = limit` in `[1, 65536]` and indices in `[0, N)`, this equals addition
modulo `N`, including truncation at the maximum limit.

With `P` fixed, POP walks from `C` until it first encounters a slot `H`
whose successor is `P`. Thus `H = (P - 1) mod N`, and the readable arc is
the `d = (H - C) mod N` cells starting at `C`, **excluding `H`**. But `H`
is still resident in the pool. Empty means `C == H`, not `C == P`. The
pool occupies `d + 1` cells, so it is full when `d == N - 1`, equivalently
`P == C`. A one-cell ring is both empty and full: its only item is held
back and there is no legal PUT. Two cells are enough for useful turnover.

When there is space, `P` is the first cell outside the resident arc. PUT
replaces this stale cell and advances `P`. As a result, **old `H` becomes
readable and old `P` becomes the new `H`**. For example, an empty two-cell
ring `[A, stale]` with `(P, C) = (1, 0)` becomes `[A, B]` after `PUT(B)`.
The next POP yields `A`; a further POP is empty even though `C` points to
`B`. A later valid PUT is needed to expose `B` to POP.

The ownership contract is a fixture rule, not a native check. Readable
IDs, the held-back ID, and CPU-owned IDs are all distinct; stale table
bits need not be. Successful POP transfers just the old `C` item to its
calling hart and the old cell becomes stale. PUT requires an ID owned by
its calling hart and a spare slot. It transfers that ID to the new `H`
without displacing any live item. Either transition preserves the set of
managed IDs and their disjoint ownership. An empty POP transfers nothing.
A later POP can allocate a returned item to a different hart. The model's
PUT guard enforces admissibility, not a native error path.

## API and tests

- `W25Queue(table, producer=P, consumer=C, harts=(3, 7), owners={raw_id: hart})`
  takes raw halfwords; seed the held-back cell even on an empty fixture.
  Harts default to `(0,)`. `cursors` is `(P, C)`; `table` and `owners` are
  detached snapshots. `readable_ids`, `held_back_slot`, `held_back_id`,
  `depth`, `capacity`, `empty`, and `full` describe the layout.
- `put(hart, value)` uses the low halfword, including for signed inputs.
  `pop(hart)` returns `PopResult`: `raw_id` holds the exact loaded bits
  or `None`, and `value` gives the native signed result. Test `empty`,
  not `value == -1`: a successfully loaded `0xffff` also gives `-1` but
  transfers ownership.
- `totals` is `(PUT completions, successful POPs)`, seeded by `put_total`
  and `pop_total`. `stats=Stats()` (or a seeded `Stats`) enables the
  optional counters. All these words wrap modulo `2**32`.

Run from this directory with Python 3.10+ and the standard library:

```sh
python3 -m unittest -v test_w25_queue test_actual_queue_chain
```

The synthetic tests check the stored slot versus the exact POP item,
repeated empty boundaries, consecutive wrapped PUTs and ordered POPs,
signed halfwords including occupied `0xffff`, alternating hart ownership,
stale copies, and counter rollover. They cover all cursor rotations and
depths for lengths 1 through 7, and the maximum halfword cursor wrap.
The receipt tests also reject two swapped adjacent POP items even when
both the individual rows and their POP summary carry the same swap.
Every replayed PUT is owned and has space.

## Optional local CHAIN.json check

`actual_queue_chain.actual_inputs()` reads the saved **s13** receipt from
`$W25_HERE/CHAIN.json` (or next to the module if `W25_HERE` is unset) and
returns counts, not the receipt contents. To enable the real-file test:

```sh
W25_ACTUAL=1 W25_HERE=/path/to/local/w25/checkpoint \
  python3 -m unittest -v test_actual_queue_chain
```

**s8:40–48,69–77** give the initial resident halfwords and table layout.
**s9:10–16,23–46** give the four hart pairs, fixed scripts, seeded long
scripts and recorded columns: operation, PUT input or POP result,
pre/post `(C, P)`, readable depth, and an event digest. Replay checks
all of those functional fields against the slot model and the scripted
inputs. It also checks the exact resident order including `H`, the
CPU-owned partition, and the final and operation summary arrays. The
receipt records CPU ownership as a single set, so replay uses one logical
CPU owner while checking the executing hart roles in each case's metadata.
It does not infer individual hart ownership from that receipt.

The check requires 16 chains and `4 * (8 + 8 + 7 + 96) = 476` recorded
transactions per image, including no-progress empty POPs, four two-slot
wrap cases, and four 96-step chains. The count is per image because the
receipt producer compares both images before recording a shared step
(**s9:40–46**). The adapter checks the serialized functional data; it does
not reconstruct the opaque event and memory digests or rerun the images.
Neither the baseline nor optional tests were run here. Neither needs a
device, firmware image, or download.
