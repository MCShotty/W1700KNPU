# W25 loader receipt checker

`w25_loader.verify` checks supplied evidence in memory. It does not invoke, emulate, or rebuild the loader. A W25 `PAIR` summary alone is not a loader receipt: `verify` requires a separate `LOADER` document with the eight reported invocations and both post-run output digests for every case.

## What is historical and what is proposed

- **s1, lines 3–7:** W25 is the ordinary ID-return change on matched W24. The interface describes W25 scope and planned documents; it supplies no W25 raw pair, loader receipt, byte lengths, or measurements.
- **s2, lines 17–48 / s3, lines 2–154:** the W24 capture code invokes the checked Linux harness separately for each of eight cases and reads its output buffers. It compares accepted copied CODE and initialized DATA against input/independent pins, and checks refused buffers against input-sized `0xa5` fills. It flips bit 0 at raw DATA byte `0x124` for the corruption case. The archived receipt reports mocked I/O, with raw descriptor offset `25600`; that is not a measured W25 offset.
- **s4, lines 7–22, 71–90, 140–154:** the direct W24 pins are `build.code/data` and `loader.rows.candidate`. The frozen comparison raw pins are `loader.rows.parent.code/data`. Neither W24's `build.parent_*` (W23 lineage) nor the `previous` case of the historical W24 receipt means direct W24.

The contract below proposes carrying the s2/s3 case semantics and exact checked-harness counter policy forward to W25, with the immediate parent advanced to W24. It is not a claim about an observed W25 file format or run. If a verified offline capture uses a different schema, document and normalize it explicitly; do not fill absent observations from expectations. A different observer, counter policy, or corruption recipe is not accepted by this contract.

## Case matrix

| Receipt case | Raw CODE | Raw DATA | Expected result |
| --- | --- | --- | --- |
| `candidate` | W25 | W25 | `0` |
| `repeated` | W25 | W25 | `0` |
| `previous` | W24 | W24 | `0` |
| `mixed-code` | W25 | frozen comparison | `-22` |
| `mixed-data` | frozen comparison | W25 | `-22` |
| `parent-code-new-data` | W24 | W25 | `-22` |
| `new-code-parent-data` | W25 | W24 | `-22` |
| `corrupt-data-payload` | W25 | W25 raw DATA with XOR `1` at `0x124` | `-22` |

The checker derives this mapping from the contract, not from the receipt or a PAIR's per-case labels. The three generation pins must differ for CODE and for raw DATA; the corrupt DATA pin must also be distinct.

## In-memory API

```python
from w25_loader import verify

coverage = verify(
    w24_pair_bytes, w25_pair_bytes, loader_receipt_bytes,
    w24_sha256=trusted_w24_pair_hash,
    w25_sha256=trusted_w25_pair_hash,
    descriptor_offset=trusted_raw_descriptor_offset,
    snapshots=supplied_snapshots,  # optional; omit for documents only
)
```

Provide UTF-8 JSON **bytes** for all three documents. The PAIR SHA-256 pins refer to the exact bytes passed in (including whitespace), not reserialized JSON. The caller must establish trust in those two pins and the expected raw descriptor offset independently of `LOADER`. In particular, a runtime output digest copied back from `LOADER` into an expectation is not an independent pin. The API does not discover or read files, and raises `CheckError` on inconsistency or missing required evidence.

**PAIR documents.** Both have `physical: false` and `production_selected: false` at the root and `production_selected: false` under `loader`. The two `loader.binary` and `loader.kernel_source` hashes must match across checkpoints. If `loader.raw_data_descriptor_offset` is present, it must match the caller's expected offset. For W24, `build.code/data` must agree with `loader.rows.candidate.code/data`; that row also pins `runtime_data`. W24's `loader.rows.parent` provides the comparison `code/data` only, not a matched comparison run in W25. W25 `build.code/data` must agree with its `loader.rows.candidate.code/data`, and `build.parent/parent_code/parent_data` must bind to the W24 document and direct W24 raw pair. W25 `loader.rows.candidate.runtime_data` pins accepted W25 runtime DATA; `loader.rows.corrupt-data-payload.data` pins the damaged raw input. W25 may include further `loader.rows` summaries under any of the eight labels, using flat measurement keys and `code`, `data`, `copied`, `runtime_data`. Supplied fields in scope must agree with the receipt. The optional legacy `mixed` entries for these labels are compared for measurement fields. The current PAIR does not choose the frozen comparison.

**LOADER receipt (s3-shaped).** The top-level `pair` and `previous` must identify the supplied W25 and W24 PAIRs, and `observer` and `source` must identify their shared loader binary and kernel source. `device_io` must be `"mocked by checked Linux C harness"`, `physical` must be false, and `production_selected`, if present, must be false. The reported `raw_data_descriptor_offset` must match the explicit expected offset; it must be in bounds at every known raw DATA length. This is a metadata check, not a descriptor parser. `cases` contains exactly the eight labels above, each with lowercase SHA-256 strings `input_code`, `input_data`, `copied`, `published_data` and an object `measurements` with the exact counters/flags below.

| Checks on `measurements` | Accepted | Refused |
| --- | --- | --- |
| `result`, `checked_pair`, `requests`, `copies` | `0`, true, `2`, `2` | `-22`, false, `2`, `0` (pre-copy) |
| `io_reads`, `io_writes` | `19`, `14` | `0`, `0` (pre-I/O, checked separately) |
| `module_pins`, `random_calls`, `exposed`, `published` | `1`, `1`, true, true | `0`, `0`, false, false |

Two firmware requests are expected even on refusal; they are not device I/O counters. In accepted cases `copied` must identify the exact raw CODE; `published_data` must identify the separately pinned initialized DATA, not raw DATA or an unchanged sentinel buffer. Both W25 receipts must agree with the same accepted output pins; direct W24 uses W24's pins. No runtime DATA transform or equality of raw and runtime DATA lengths is assumed. In refused cases `copied` and `published_data` describe untouched snapshots, not a successful copy/publication: each must identify the full `0xa5` buffer of the corresponding input's size. When there is no known size, a matching trusted W25 per-case `copied` or `runtime_data` prefill digest is required for that output. It is only a pin comparison at that coverage level.

**Lengths and snapshots.** In checked PAIR rows or LOADER cases, an optional `lengths` object maps that row's digest field names to byte counts. Only positive integer counts up to 64 MiB are allowed (a checker resource bound, not a hardware limit). The same digest cannot have conflicting sizes, and a refusal's output capacity must match its respective input size. The intact and damaged raw DATA sizes must agree. Whenever a length is known (including by a capacity equality), the checker can independently hash the prescribed fill without inventing an input length for a digest-only receipt.

`snapshots` is a dictionary keyed by case, each value a dictionary of any supplied `bytes`. The keys `input_code`, `input_data`, `copied`, `published_data` correspond to the capture's `CODE.bin`, `DATA.bin`, `CODE-copied.bin`, `DATA-published.bin` respectively; `row_json` can supply the separate UTF-8 `row.json` for measurement comparison. For each supplied buffer the checker hashes and sizes the bytes, compares literal CODE equality when both accepted CODE buffers are present, and checks every byte of provided refusal outputs for `0xa5`. Either intact W25 raw DATA or damaged raw DATA, when supplied, lets the checker hash the one-bit change and compare it against the other endpoint's pin. This does not claim the other endpoint was actually captured. Partial coverage is explicit: `snapshots_checked`, `row_json_checked`, `prefill_from_length`, `prefill_pin_only`, and `one_bit_corruption_checked` describe exactly which checks were possible.

## Tests and limits

Use Python 3 with the standard library only: `python3 -m unittest -v test_w25_loader.py`. The suite is supplied unexecuted here. It makes JSON and tiny toy byte arrays in memory, using distinct generations and deliberately different buffer sizes. It exercises digest-only and snapshot-backed checks, both wrong-pair directions for both sources, stale metadata and missing/extra cases, copy versus I/O/link side effects, incorrect runtime DATA, non-sentinel or wrong-size refusal outputs, and a same-size corruption at the wrong offset. It intentionally demonstrates that internally matching pins can pass the digest-only corruption check without proving the bit/offset relation. All initialized DATA, counters, and receipts in the fixture are fabricated, not captured from a driver.

This establishes consistency against trusted supplied expectations, not authenticity or completeness of a capture, two genuinely fresh runs, causal ordering beyond the reported counters, correctness of the loader's pairing/initialization algorithm, or firmware/physical behavior. Even a matching final fill cannot alone rule out a transient write; a forged coherent receipt is not made genuine by hashing. There are no actual W25 inputs or measurements here. No external access, loader execution, hardware, forced grant, failed-lock execution, or reclaim of pending buffers is involved.
