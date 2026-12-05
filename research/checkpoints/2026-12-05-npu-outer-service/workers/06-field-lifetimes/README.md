# Offline receive field-lifetime differential

This checker compares two **ordered, role-tagged histories of one ordinary receive call** (ring selector 0 or 1). It also checks the reference against a fixture contract, so two matching no-ops, truncated histories, or identically misplaced stores do not pass. Python 3.10+ and the standard library are sufficient for the baseline:

```sh
python -m unittest discover -v
```

The baseline does not load an emulator or require a binary, network, device, or credentials. The optional local CPU replay test is skipped unless `W24_RX_REPLAY=1`.

## What is checked

1. Read the saved cursor and check the status of **that** slot. Bit 31 is the ready predicate. An empty or otherwise non-ready slot is not skipped, even if its neighbor is ready.
2. A ready attempt increments the selected ring's attempted counter. With a replacement ID, store the new data word before the `0x800` rearm; forward then receives the **old** buffer, the low 16 status bits, and the metadata of the checked slot. Metadata reads carry the helper role and their exact byte offset, width, value and order.
3. With no ID, increment the ring's no-ID counter and the aggregate counter, rearm without **any** data-word store (including a same-value store), do not forward, and stop. Counters are unsigned 32-bit words.
4. The source publishes the last attempted index, then calls the band publisher for credited records. An eighth-attempt no-ID refusal counts in the source index, not in the publisher count. A refusal-only tail publishes only the source index. The software cursor is saved after publication, or unchanged when no slot was attempted. The result is `1` if any slot was attempted and `0` otherwise.

The two formats below use one lifecycle model in `rx_history.py`. Positive unsigned budgets are capped at 128; a zero budget is not a zero-attempt call. Ring indices wrap modulo 1024. Nothing in either format is a device address or an instruction to execute.

## Independent five-column fixtures

`rx_history.py` takes three local JSON files. It returns exit status 0 on a match, 1 on a mismatch or an incomplete history, and 2 on malformed input. The report gives zero-based pairwise differences; a `null` event marks the end of that side. A shared strict prefix is `incomplete`, not a match.

```sh
python rx_history.py case.json reference.json candidate.json
```

Example `case.json`:

```json
{"ring": 0, "budget": 4, "cursor": 13}
```

Use this as both `reference.json` and `candidate.json`. Delete the status read from one or both to see a rejection.

```json
[
  ["source", "enter", "invocation", 0, [0, 4]],
  ["source", "read", "ring[0].cursor", 4, 13],
  ["source", "read", "ring[0].descriptors_ref", 4, "ring[0].descriptors"],
  ["source", "read", "ring[0].slot[13].status", 4, 0],
  ["source", "read", "diagnostic.empty_flag", 4, 0],
  ["source", "write", "ring[0].cursor", 4, 13],
  ["source", "return", "invocation", 0, 0]
]
```

Each event is `[role, op, field, width, value]`, with width in bytes or `0` at a boundary. `case_from_json` accepts optional `slots` with `index`, `status`, `buffer_id` (pool-relative identity) and `metadata` (32 hex digits); an absent slot reads as zero. `stats` is `[[attempted0, no_id0], [attempted1, no_id1]]`. `no_id_total` and `empty_flag` default to zero. `pops` scripts one reply per attempted slot, for example `{"replacement_id": 9, "forward": {"reads": [[4, 4], [1, 1]], "band_after": 1}}`; `{"replacement_id": null}` means no ID. Read offsets are within the 16-byte metadata object; values are decoded little-endian. A diagnostic boundary at flag `1` and the distinct forward-refusal/old-ID-return boundary are modeled in this format, not the helpers' internal work. The Python API also accepts `Case` and `Event` directly via `compare`.

## W24 trace bundle (`rx-history-inputs-v1`)

`rx_history_io.py` reads `{"schema":"rx-history-inputs-v1", "cases":{...}}`. Each case contains `fixture`, `reference`, and `candidate`; `receipt` and top-level `source` are informational to this checker. It reports matched event counts or rejects at the first difference. Memory events carry `role`, `op` (`r`/`w`), `field`, `width` and `value`. Boundaries (`enter`, `call`, `return`) omit width and omit value if void. For example, these are three events from a **synthetic** replacement record (not a complete trace):

```json
[
  {"role":"outer", "op":"w", "field":"rx[1].slot[1023].data_address", "width":4, "value":38912},
  {"role":"outer", "op":"w", "field":"rx[1].slot[1023].status", "width":4, "value":2048},
  {"role":"forward", "op":"r", "field":"rx[1].slot[1023].metadata+0x04", "width":4, "value":117835012}
]
```

The fixture gives `ring`, `start`, `budget`, `slots` (in cursor order, including any terminal non-ready probe), `stats` (`ready`, `no_id`, `no_id_total`), `pops`, and `band_cursors`. Slots give `status`, `data_offset`, and 16 metadata bytes as hex. Pop replies are `{"id":4294967295}` for no ID or carry a `forward` object with `result`, `band`, and a nonempty ordered `reads` array of `{"offset":4,"width":4}` objects. Optional `band_masks` default to `[511,1023]` and `band_widths` to `[4,4]`; a width may be `null` only for a band not published. The field `data_address` contains a losslessly normalized pool-relative word, not a raw address; `replacement_id << 11` is its expected replacement offset in these fixtures. The projection distinguishes `rx[N].public_index`, the later `band[N].public_index` store, and the final `rx[N].software_cursor` write.

### Optional: obtain the recorded fixed inputs

`rx_history_io.actual_inputs(cache=None)` returns the JSON-compatible bundle. The CLI below emits it. Use the project's local `outer_run` with its dependencies (including Unicorn and pyelftools) and **already present, checked** `outer_pair.views`; the cache layout and default are `outer_pair`'s. Leave out `--cache` / `W24_RX_CACHE` to use that default.

```sh
# Set W24_DIR to the local outer-service checkpoint; VIEWS to its existing views directory.
PYTHONPATH="$W24_DIR" python w24_rx_adapter.py --cache "$VIEWS" > bundle.json
python rx_history_io.py bundle.json
PYTHONPATH="$W24_DIR" W24_RX_REPLAY=1 W24_RX_CACHE="$VIEWS" python -m unittest -v test_w24_rx_adapter
```

The adapter reads `PAIR.json`, `SERVICE.json`, and the checked views by library call. It uses `outer_run.case_run(..., extra=...)` (s5) to capture the parent and child CPU hook streams **separately**. It requires the replay receipt to match s8 and checks each capture against the fixed raw event count and ordered digest. A receipt contains counts and digests, not the individual effects; there is no receipt-only reconstruction, substitute history, build, or loader invocation.

| Bundle case | Recorded scene | Raw CPU events per side | Records credited | Last source index → saved cursor |
| --- | --- | ---: | ---: | --- |
| `ready` | `mixed-eight` | 435 | 8 | 4 → 5 |
| `refused` | `mixed-refusal-eighth` | 407 | 7 | 3 → 4 (record eight rearms without a data store) |
| `empty` | `zero-empty` | 7 | 0 | no publication; saves 0 |

The table comes from the recorded service/scene data (s5, s8), not a run of this proposal. The adapter obtains initial bytes and counter values from the deterministic fixture; it takes pop replies, forward read offsets/widths and replies, and publisher store widths from the pinned parent hooks. The candidate is not used to prescribe the contract. This checks the lifetime and metadata bytes for the given helper schedule; it does not independently specify the allocator or handoff algorithm. The independent synthetic tests include busy/empty, multiple records, ring wrap, refusal on/after a batch boundary, and deliberate ordering, field, width and value errors.

## Limits

The sequence follows the ordinary source logic (s1, s2) and CPU recorder (s3, s5). The checked-pair and link evidence (s6, s7, s9) describes the original public entry/caller links and ordinary selector routes; the checker does not modify them or qualify fallback routes. The replay models `mhartid` as the recorder specifies. It uses fixture coordinates only inside the decoder; output contains no PCs, raw pointers, or endpoint mapping. The trace projection drops unrelated RAM/stack effects, barriers, and the empty-delay helper; `case_run` checks the complete CPU event keys and final fixture bytes before projection. The `refused` replay means **allocator no-ID**, not a refusal inside forward.

This is an offline CPU-history check. It says nothing about physical timing, ownership transfer outside the observed sequence, DMA or engine completion, IRQs, admission, or deployment. Neither the proposal tests nor the optional adapter replay were executed as part of this submission.
