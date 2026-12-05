# W25 → W26 matched-generation loader verifier

`w26_loader.py` checks saved observations from a **mocked, offline loader** on healthy, initialized, CPU-owned fixtures. It neither runs the observer nor builds or modifies an image. A pass means the observations satisfy the pinned pair identities, full-buffer checks, and measured counter contract below.

## Generation matrix

| Case | Requested CODE | Requested raw DATA | Result |
| --- | --- | --- | ---: |
| `candidate` | W26 | W26 | 0 |
| `repeated` | W26 | W26 | 0 |
| `previous` | W25 | W25 | 0 |
| `mixed-code` | W26 | frozen comparator | −22 |
| `mixed-data` | frozen comparator | W26 | −22 |
| `parent-code-new-data` | W25 | W26 | −22 |
| `new-code-parent-data` | W26 | W25 | −22 |
| `corrupt-data-payload` | W26 | W26 with bit 0 flipped at raw offset `0x124` | −22 |

The true predecessor is **W25 `loader.rows.candidate`**. W25 `loader.rows.parent` is the **frozen production comparator**, not the predecessor. Its CODE and DATA must each be distinct from the two generation pins. The comparator is only used in mixes; verification does not select it for deployment. W25's own predecessor (W24) is not an input here.

## Inputs and trust

```python
from w26_loader import actual_inputs

report = actual_inputs(
    w25_pair_path, w26_pair_path, loader_receipt_path,
    w26_sha256=trusted_w26_pair_hash,
)
```

Supply paths to existing local regular files (`str` or `Path`). The first two files are the **exact UTF-8 PAIR documents**, not reserialized JSON. `actual_inputs` fixes the W25 PAIR pin to the one recorded in s3. The W26 pin must come from independent trusted build evidence, not from `LOADER.pair` or a digest generated just to make a receipt pass. If you have an independently authenticated receipt hash, pass it as `loader_sha256`. `verify(w25_pair, w26_pair, loader, *, w26_sha256, snapshots=None, loader_sha256=None)` takes bytes instead. Its optional `w25_sha256` override is useful for synthetic fixtures, not establishing the actual W25 identity.

Both PAIRs need top-level `physical: false` and `production_selected: false`, and `loader.production_selected: false`. As in W25, `loader.binary` and `loader.kernel_source` pin the checked observer and source; W26 must match W25. Each `build.code`/`build.data` must match its own `loader.rows.candidate.code`/`.data`. W26 must also provide `build.parent` (the W25 PAIR hash), `build.parent_code`, and `build.parent_data` (the W25 candidate hashes). Each candidate row needs its **expected initialized** `runtime_data` hash. W26 `loader.rows["corrupt-data-payload"].data` pins the expected corrupted input separately from the measurement receipt. If W26 includes `loader.rows.parent`, it must match the frozen comparator. Recognized digest and counter fields in optional case summaries are cross-checked, not used to fill in missing observations.

### Capture receipt (`w26-loader-v1`)

The top-level fields are `schema: "w26-loader-v1"`, `fixture: "healthy-initialized-cpu-owned"`, `device_io: "mocked by checked Linux C harness"`, `physical: false`, `production_selected: false`, `raw_data_descriptor_offset: 25600`, `pair` (W26 PAIR SHA-256), `previous` (W25 PAIR SHA-256), `observer`, `source`, and `cases`. `observer` and `source` are the observer/source SHA-256s pinned in the PAIRs. `cases` has exactly the eight labels above. Each case needs:

- A distinct `run_id` (1–64 ASCII letters, digits, `.`, `_` or `-`). Record a separate invocation for `repeated`, not an alias for `candidate`.
- `measurements`: the ten measured fields below. Record them for each invocation; do not generate them from the expected profiles.
- Six full-buffer observations: `input_code`, `input_data`, `before_code`, `before_data`, `copied` (destination CODE after the call), and `published_data` (destination DATA after the call, even when nothing was published). For each observation give a lowercase SHA-256 in that row and its byte length under `lengths` with the same key, **or** supply a complete snapshot for that role. For example, `before_code` is an independently observed pre-call digest, not one calculated from the assumed fill. A snapshot and digest photo may both be supplied; they must agree. Paths are never read from receipt text.

| `measurements` field | Accepted | Refused |
| --- | ---: | ---: |
| `result` | 0 | −22 |
| `requests` | 2 | 2 |
| `checked_pair` | `true` | `false` |
| `copies` | 2 | 0 |
| `io_reads` | 19 | 0 |
| `io_writes` | 14 | 0 |
| `module_pins` | 1 | 0 |
| `random_calls` | 1 | 0 |
| `published`, `exposed` | `true`, `true` | `false`, `false` |

Use `snapshot_paths={case_label: {role: local_file_path}}` with `actual_inputs`, or the same mapping to bytes via `snapshots=` with `verify`. This can cover one role or all six in each case. An optional `row_json` entry in the same mapping points to (or contains) the original counters-only JSON; it must match the receipt. The receipt's `measurements` remain required. One useful hybrid is `snapshot_paths={"candidate": {"input_data": candidate_data_path, "row_json": candidate_row_json_path}}` with digest photos for the other roles. The coverage report says which checks used bytes and which used digest photos only.

### What is checked

- Pre-call destination CODE and DATA must be entirely `0xa5`, and each before/after span must cover the corresponding requested image's full length. This is a capture contract, not a firmware allocation bound. On refusal both destinations must be unchanged and the counters must show no copies, I/O, pinning, random calls, publication, or exposure.
- On acceptance, copied CODE must match the request; published DATA must match that generation's trusted initialized hash and be neither raw input DATA nor prefill. This checks the full loader-initialized DATA image against an independent pin, not the routine that initialized it or W26 boot-time pool contents.
- The damaged DATA is distinct and preserves the W26 raw DATA length. If a complete W26 or damaged `input_data` snapshot is available, the verifier recomputes the counterpart digest with just the stipulated bit flipped. Otherwise the relation is reported as `trusted-pin-only` (the pins alone cannot prove a bit flip). `snapshot-verified` identifies the stronger check.
- At most eight cases, six buffers per case, 64 MiB per buffer, and 256 KiB per JSON document. File snapshots are hashed in blocks. Use quiescent local files under the caller's control. Malformed or inconsistent evidence raises `CheckError`.

An authenticated manifest or receipt binds document bytes, not the truth of measurements. Run IDs and two photographs cannot establish timing, witness separate executions by themselves, or rule out uninstrumented transient activity. The legacy W25 `LOADER.json` has only post-call digests; neither it nor a PAIR summary can stand in for the required W26 observations.

## Sources, scope, and tests

- **s1** scopes the separate pool-initializer build (four original `SH` sites, linked loop adapters) and restricts fixtures to the normal, fresh CPU-owned path. No firmware assembly is applicable to this offline checker. It does not implement or attest the adapters, reset or reinitialize live state, operate on failed locks, force grants, or resolve physical endpoints.
- **s2–s3** show the eight historical loader replay cases, `0xa5` refusal convention, corruption offset, descriptor offset, and measured counter profiles. **s5** gives the W25 candidate and frozen comparator anchors. **s4** supplies the prior checker's provenance and type-checking patterns; this version requires an actual pre-call observation for each destination instead of falling back to prefill pins. The W26 PAIR and capture contract above is a proposal; no actual W26 capture was in the inspected evidence.

To run the baseline tests: `python -m unittest -v test_w26_loader`. They generate all fixtures, including any temporary path samples, with the standard library. No network, hardware, or external binary inputs are needed. The tests include an exhaustive permutation property for the four mixed rows and a mutation property for both destination spans on every refusal. The tests have not been run.
