# Mixed-band receive-service oracle

This is an offline check of one invocation on input ring `0` or `1`. A batch publishes **once, to the last successfully handed-off packet's band, with the number of successes across both bands**. Outgoing cursors advance per packet on the packet's own band, not by the count passed to the publisher.

Requirements: Python 3.10+ and its standard library. There is no dependency on `pyelftools`, a binary image, a network, a device, credentials, or files from the source catalogue.

## Fixture and rules

Supply the fixture independently of the observation. The Python API is `Fixture`; in JSON, use an object with these six keys and arrays in place of tuples. Numeric fields are integers, not booleans or floats.

| Field | Meaning |
| --- | --- |
| `ring` | Logical input ring, `0` or `1`. This is independent of the outgoing band. |
| `source_start` | Next source slot, `0..1023`. |
| `band_starts` | Two next outgoing slots, in band order. Band `0` is `0..511`; band `1` is `0..1023`. |
| `ready_bands` | Contiguous ready prefix in source order, starting at `source_start`. Each entry is the band the packet would select if handed off. Up to 1024 entries; repeated bands and an empty prefix are also valid. |
| `budget` | Unsigned 32-bit argument. The service caps it at 128 and decrements it **after** success. Zero initially wraps to `0xffffffff` on first success; it is not a zero-attempt precheck. |
| `free_ids` | Unsigned 32-bit synthetic supply: number of successful ID pops available before the first no-ID result. Unused IDs have no effect. |

The oracle assumes no refill or concurrent cursor changes. Each success consumes an ID, records the selected band's current slot, advances that band's cursor modulo its size, and updates the invocation's one band byte (initialized to zero). A no-ID attempt consumes a source slot but does not perform a handoff, advance either outgoing cursor, or change the band byte. It ends the invocation even if more packets are ready. The end of the ready prefix and budget exhaustion also stop the loop, without an additional attempt.

Every eight **attempts** (not eight successes), the oracle checks a source index event for the last attempted slot, then a publish call and its selected-band index. Counts reset at each full checkpoint; the band byte does not. A nonempty partial tail also writes its last source index, but publishes only if it has a success. Thus no ID on the eighth attempt still yields one call with count seven; a no-ID-only tail yields an RX index but no publish. Source advancement wraps modulo 1024, so a partial tail ending at slot 1023 commits index 1023 and leaves next source slot 0. The return value is `1` if any source index was written, otherwise `0`.

## Observation format

Use this ordered projection in Python tuples or JSON arrays. It is not a raw emulator or memory trace.

| Event | Meaning |
| --- | --- |
| `["forward", source, band, slot]` | Successful handoff. `slot` is the outgoing slot **used**, before increment. |
| `["no_id", source]` | Terminal attempt that did not obtain a replacement ID. |
| `["rx_index", ring, last]` | Source checkpoint, with `last` the last attempted source slot. |
| `["publish", band, count]` | Publisher call arguments. The count is observable at the call boundary; it is not a cursor increment. |
| `["band_index", band, next]` | One logical outgoing index effect of that call, using the chosen band's **next** cursor. |
| `["finish", next_source, next_0, next_1, returned]` | Final logical cursors and return value, even when no slots were attempted. |

`predict(fixture)` returns a typed, immutable event sequence. `validate_observed(fixture, observed)` checks the supplied sequence in order, without sorting, grouping, or masking any values. It returns `None` on an exact match, raises `TraceMismatch` at the first mismatch (zero-based `position`, `expected`, and `observed`, with `None` for an ended sequence), or raises `ValueError` for an invalid shape or type. `validate_document(document)` accepts the decoded JSON object. A match is only a claim about this projection for the supplied fixture; it does not authenticate the observation or the fixture.

## Examples

Save this as `submission.json`:

```json
{
  "fixture": {
    "ring": 1,
    "source_start": 1021,
    "band_starts": [511, 1023],
    "ready_bands": [1, 0, 1, 0],
    "budget": 4,
    "free_ids": 2
  },
  "observed": [
    ["forward", 1021, 1, 1023],
    ["forward", 1022, 0, 511],
    ["no_id", 1023],
    ["rx_index", 1, 1023],
    ["publish", 0, 2],
    ["band_index", 0, 0],
    ["finish", 0, 0, 0, 1]
  ]
}
```

```sh
python -m mixed_batch_oracle submission.json
# Or use stdin:
python -m mixed_batch_oracle - < submission.json
```

Both outgoing cursors wrap, but only band `0` is published. The third packet would select band `1`, but never reaches the handoff. The CLI prints `match` and exits `0` for an exact match. Changing the publish count from `2` to `1` yields a mismatch at event `4` and exit `1`. Malformed submissions and input file errors yield exit `2`.

Python example with a different submitted observation:

```python
from mixed_batch_oracle import Fixture, validate_observed

fixture = Fixture(1, 7, (14, 21), (1, 0), budget=5, free_ids=2)
validate_observed(fixture, [
    ("forward", 7, 1, 21),
    ("forward", 8, 0, 14),
    ("rx_index", 1, 8),
    ("publish", 0, 2),
    ("band_index", 0, 15),
    ("finish", 9, 15, 22, 1),
])
```

## Evidence and limits

- **Observed in the sources:** s1:25–35,39–104 and 244–282 show the native shared byte, attempt counting, full/partial call sites, and cursor save. s2:90–97,119–123,140–189 show the same caller rules in C. s4:19,25–38,59–63,141–172 give the two outgoing cursor sizes and the fixed-band fixture's expected call and index effects. The `capped-budget` and `refusal-on-eighth` tests use logical projections of the fixed-band s3 records with their s4 setups.
- **Inferred:** Mixed-band examples compose the caller rules with a successful handoff's per-packet selection and cursor advance. The s4 scenarios hold band fixed within each invocation; the mixed examples here are not captured traces from s3 or from W24.
- **Not modeled:** Immediate handoff failure, unavailable outgoing slots, wait paths, refill, diagnostics, descriptor/header bytes, or concurrent activity. No admission, device state, endpoint mapping, or delivery interpretation is involved.
- **W24 design context supplied in the assignment:** the public outer ABI remains at `0x84009da4`; the source body is placed at `0x84058800` and uses existing C forward `0x84057400` and C publisher `0x84057200`. Only normal ring `0`/`1` inputs take that C path, with original caller instructions intact. This oracle neither verifies those binary properties nor implements dispatch or the fallback path; out-of-scope rings are rejected as fixtures.

## Unit tests

```sh
python -m unittest discover -s . -p 'test_*.py'
```

The tests include literal alternating-band full and partial traces, terminal no-ID on full and partial checkpoints, a zero-success tail, wrap on source and both outgoing rings, budget cases, and validation of independent JSON input. The aggregation negative test preserves all eight forwards and both final cursors but attempts two publications of four; the first publication fails validation even though it targets the correct last band. Another test rejects a last-band-only publication with the band's subtotal rather than the batch's total. These tests were not run as part of this submission.
