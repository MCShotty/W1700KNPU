# W25 ordinary-public service comparison

Compare all 29 archived W24 service cases on the **W24 integrated child** against a fresh replay on the W25 child. Both builds must still take `(0x84009da4, 0x84058800, 0x84058814)` through the ordinary public caller. The separate ID-return entry `0x84004b96` must not be reached in this matrix. A decoded conditional call site is not an observed put.

## Run

The verifier and default unit tests require only the Python standard library and local files. Run from the directory containing these modules:

```sh
python -m unittest -v test_w25_service_compare test_actual_service_capture
python w25_service_compare.py W25/PAIR.json W24/SERVICE.json W25/SERVICE.json
```

`compare(pair_json, w24_json, w25_json, *, expected_pair_sha256=None, expected_w24_sha256=None)` accepts the exact UTF-8 **bytes** of the three files and returns a summary or raises `Reject`. On rejection the CLI prints a field/case diagnostic to stderr and exits 1. The optional digest pins are also CLI options (`--expected-pair-sha256`, `--expected-w24-sha256`); provide them from independently trusted local records. JSON keys must be unique. Floats, string/boolean coercion to integer, and uppercase SHA-256 spellings are not accepted.

## Capture in the verified offline host sandbox

Only this opt-in path imports the host's already available `return_pair`, `outer_run` and their dependencies. It requires the existing read-only `return_pair.views()` loader publications and canonical checkpoint files, not a build or a download.

```sh
W25_ACTUAL=1 python -m unittest -v test_actual_service_capture
python actual_service_capture.py
```

`actual_service_capture.actual_inputs()` runs and verifies the matrix, then returns compact JSON-safe evidence: counts for both replay roles, image identities, observed caller links, explicit put-entry counts, and receipt and bound-word digests. For the full receipt, `actual_service_capture.capture()` returns `(pair_bytes, w24_service_bytes, w25_service_bytes)`, already verified and directly accepted by `compare(*inputs)`. Both functions accept `cache=` for an existing `return_pair.views()` export (`--cache` on the adapter CLI). The adapter CLI prints only the compact report; no raw images, fixture bytes, or per-instruction logs are archived.

### What is measured

- The adapter pins both checkpoint PAIR files and remeasures CODE and **initialized** DATA in the actual views. `views()["parent"]` is W24's experimental candidate, checked against **W24** `loader.rows.candidate`; `views()["child"]` is checked against **W25** `loader.rows.candidate`. W25 `build.parent_code` and `build.parent_data` name the direct W24 build parent. W25 `loader.rows.parent` is instead the unchanged production-selection trial, which is never executed here. The comparator accepts this checkpoint form or the original v1 form with an explicit direct-parent loader row. The adapter verifies the W24 service entry, dispatcher and body section hashes in both CODE views.
- Every canonical `outer_run.scenes()` input gets a new fixture and `outer_run.Runtime` on each side, both with the integrated selector. Archived rows are not used to construct runs. The adapter compares ordered events and whole final fixture regions byte-for-byte between the two fresh runs before comparing to the archive. On the 15 legacy schedules it repeats the independent complete store and whole-memory oracle on both sides. The verifier separately checks limits, allocation refusal, batching and wrapping, even if both summaries agree.
- Runtime still owns code, link and memory checks and the modeled `mhartid` input. The observer samples actual predecessors, instruction widths, branch/call targets, `ra`, and live `[sp,s0,…,s11]` at entry and matching continuation. It checks the mapped words at the observed caller, entry, transfer and return sites against the bound CODE or Runtime's caller, and compares those word identities between builds. It counts every instruction-entry probe, including the caller continuation that is observed but not executed. A put entry aborts before executing its first instruction. A static address is never converted to a visit.

## Receipt contract: `w25-ordinary-service/v1`

The three inputs are the checked W25 `PAIR.json`, the unprojected archived W24 `SERVICE.json` and the new W25 receipt. The verifier checks the archive's W24 pair and executed CODE identities, all 29 matching case names, the 14 added schedule inputs, and the 15 legacy oracle flags. In the capture path the case set must also exactly match the canonical runner. No independently pinned full W24 SERVICE hash is supplied by the catalogue. Use the original file or a trusted external-to-the-receipt local pin. Required new receipt fields:

| Field | Required value |
|---|---|
| `schema` | `"w25-ordinary-service/v1"` |
| `pair`, `w24_service` | SHA-256 of the respective exact input files |
| `parent`, `child` | W24 integrated CODE SHA and W25 copied CODE SHA |
| `entry` | `"normal RV32 caller to original public address"` |
| `modeled_instruction_inputs`, `modeled_callees` | `{"mhartid": 2}` and `[]` |
| `physical`, `irq_synthesized`, `engine_completion_observed` | all `false` |
| `scope` | `{"forced_grants": false, "failed_lock_execution": false, "pending_device_buffer_reclaim": false}` |
| `cases` | object keyed by the exact 29 W24 case names |

Each row contains these fields, with no implicit defaults:

1. `ring`, `budget`, `ready`, `free`, `accepted`, `refused`, `returned`, `band_start`, `band_end`, `publications`, `indices`, `software_cursor`, `ordered`, `event_count`, `state`, `empty_delay_stores`, `independent_complete_store_oracle`. `ordered` is `outer_run.n.hash_events` of emitted events in order, dropping only the associated execution PC and retaining Runtime's caller-owned `band_out` normalization. Do not drop reads, barriers, widths or values. `event_count` counts that same sequence. `state` hashes all bytes of `band-ports`, `ids`, `locks`, `out0`, `out1`, `ram`, `rx`, `rx-index`, `txwi0`, `txwi1`; it excludes code and callee-private scratch stack. The oracle flag is earned, not copied.
2. `entries`, `profile`, `stack_output` are the observed fields in the form of the W24 integrated child fields, without the `parent`/`child` wrappers. Profile counts are keyed by role and `"2"`/`"4"` instruction width. The forward out byte must be in the active caller-owned service frame; with no forward it is `null`.
3. `image` is `{"code": SHA, "runtime_data": SHA}` from the measured publication used for the row. CODE must match the checked candidate `copied`; initialized DATA must match its `runtime_data`, not the raw build DATA digest. Loader CODE and raw DATA identities must agree with the build and the trial must have succeeded, checked, published and exposed. A W24 relabel or reuse of either archived CODE identity is rejected.
4. `fixture` contains `rx_start`, `band`, `pattern` (0/1 array, empty for constant band), `diag_flag`, `pool_capacity`, `pool_before`, and `pool_after`. `pool_before` and `pool_after` are actual pre/post 16-bit cursor samples. The independent calculation checks nonzero unsigned budgets capped at 128; zero uncapped; allocation refusal consuming one RX slot but no credit; groups of eight, tails and the last credited band; ordered port indices and ring wraps; the pool producer advance; and a real delay only with flag exactly one and an empty observation before the limit without refusal.
5. `trace` contains `all_instructions_checked: true`, integer `put_entry_hits: 0`, observed `start_pc`, the two no-link `selector_edges` as `[source_pc, target_pc, rd, ra_at_target]`, `outer`, ordered per-visit `helpers`, and `delay_values` (`[]` or the actual descending values 149 through 0). A call chain is `{call, call_rd, entry_ra, leave, before, after}` with `call = [role, call_pc, target_pc, fallthrough]` and `leave = [return_pc, instruction_bytes, taken_target_pc, rd]`. Roles are `outer`, `pop`, `forward`, `publish`, `empty-delay`. The call links via `x1` to the real fallthrough; a no-link return reaches that continuation with aligned and restored ABI state. The checker compares the collected unique helper links against the archive but checks counts at every visit, not just the static sites.

## Evidence and limits

- **s2:50–145,148–197** defines the guarded ordinary Runtime and ordered projection. **s3:7–21,41–56,75–90; s4:5332–5342** bind the legacy receipts and W24 publication. **s6:102–108 and s10:6–14,66–81,131–146** establish the view/loader roles. **s11:4480–4484, s12:5784–5786, s14:9** record the W25 pair pin. **s18:54–117** describes the existing observation points.
- The historical W24 receipt contains dynamic helper links and checked execution scope, not an entry counter or raw ABI frames. Its reported zero is a conclusion from that scope and lack of an observed put link, not a reconstructed counter. The adapter adds actual probes on both fresh replay sides. JSON-only comparison cannot prove fresh execution or authenticate internally consistent fabricated JSON.
- Initialized DATA is measured at the loader boundary. The Runtime uses separately prepared service fixture RAM; no natural startup is exercised or claimed. The comparator and adapter do not establish correctness of the W25 ID-return operation itself, physical semaphore arbitration, IRQ delivery, DMA/engine retirement, device readiness, or safe pending-buffer reuse. The tests are supplied for local execution; neither the suite nor the actual capture was run in preparing this proposal.
