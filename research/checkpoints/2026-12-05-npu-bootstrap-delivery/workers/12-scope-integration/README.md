# W29 six-request evidence reconciler

This is a read-only verifier of local observations for the six ordinary 12-byte SETs, in order **18, 32, 8, 23, 7, 12**. It does not run Linux or RV32, build a request, substitute a branch, deliver a message, or change an input file. A full pass is about this software-only experiment, not a hardware or shipping verdict.

## Inputs and trust

Python 3.10+; standard library only. The data schema is `w29-provider/v1` from `provider_run.py` (s6), with request events and cuts from `callback_trace.py` (s5). Supply the following **local JSON files**, not images or binaries:

- `--capture` (default: `W29_CAPTURE`): the producer's `DELIVERY.json`, or the JSON object from its `--inner` record. For the latter the input is the JSON bytes, not the `W29_PROVIDER ` marker or runner logs. The file must be pinned in exactly the form given to the verifier.
- `--pair`: the `PAIR.json` with the same exact-byte SHA-256 as the capture's `pair` and the receipt's `pair`. The verifier uses `build.symbols` from it for the child route and reader PCs. It does not assume a schema for the opaque `pre` initial-copy observation or treat it as a loader proof.
- `--registers`: the private `callback-registers.json` export for a `DELIVERY.json` with `register_capture`. Its bytes must match that hash and the producer's canonical JSON (sorted keys, compact separators, no trailing newline). Omit this argument for a capture with embedded `samples`. A digest alone does not constitute raw register evidence.
- `--receipt` and `--receipt-sha256`: a locally approved pin record and its exact-byte SHA-256 obtained from an independent trusted inventory or review. The verifier does **not** promote hashes copied out of an unverified capture to trust anchors. The digest is not a signature or an independent proof of how the approved run was conducted.

The verifier-owned receipt is separate from the capture; there is no assumed project-generated receipt of this format. Its fields are:

| Field | Required value |
| --- | --- |
| `schema` | `w29-reconcile-receipt/v1` |
| `capture_sha256` | SHA-256 of the exact approved capture bytes |
| `pair`, `source_lock` | Expected SHA-256 identifiers of the approved pair metadata and source-lock record |
| `module_pins` | Approved retained module filenames mapped to hashes |
| `functions` | `mt76_npu_init`, `airoha_npu_wlan_init_session`, `airoha_npu_wlan_init_memory`, and `airoha_npu_wlan_cmd_with_retry`, each mapped to `{pc, bytes, elf, module, sha256}`: address, body length, relocated ELF digest, source module digest, and relocated body digest |
| `nominal` | Six rows in fixed order, each `{api, header, request, value_sha256}`: the API and 32-bit header, the exact known 12-byte nominal frame digest, and the digest of the byte (18, 12) or little-endian word (32, 8, 23, 7) read at offset 8 |

Use integer PCs/lengths/headers and lowercase hex SHA-256 strings. The nominal pins must come from the independently reviewed fixed sequence, not from an arbitrary corpus or from whichever capture arrived. If approved identities, fingerprints, or observations are unavailable, leave the evidence incomplete; do not manufacture substitutes. No actual run artifacts or approved pins are bundled with this proposal.

```sh
python reconcile.py --capture "$W29_CAPTURE" --pair /local/PAIR.json \
  --receipt /local/approved-receipt.json --receipt-sha256 "$TRUSTED_RECEIPT_SHA256" \
  --registers /local/callback-registers.json
```

Output is JSON. Exit 0 requires all eight scoped checks. Exit 1 means incomplete or invalid evidence. `missing` names an absent input or observation, `invalid` means a check disagrees or the input is malformed, and `blocked` means a prerequisite did not verify. A later claim is not upgraded because an unrelated check passed.

## What is joined, and where it stops

- **Module provenance is not execution.** Both sides must agree with the retained-module and relocated-body pins. The producer checks memory extents against the relocated functions before the run. This tool compares those recorded identities to pins; it does not independently relocate a module, verify an entire checkout, or credit execution of `mt76_npu_init` because its body is present.
- **Compiled Linux boundary.** The run starts at the compiled AArch64 provider `init_session` with an initialized kernel fixture. The recorded BL must target pinned `init_memory`; its entry, observed RET, restored stack, result zero and real caller resume must agree. The RET can be in `init_memory` or the retry body. The RET opcode itself is not exported; the source checks its target. The capture stops at the caller's resume, *not* at a return from `init_session`, the mt76 probe, or a containing PCI probe. Discovery is a separate serial-1 prefix. The verifier checks its record, not raw discovery bytes, which are not exported. Six exact nominal fingerprints must follow at serials 2–7, not V2 sequence numbers. Host service LR is an observation, not a proof of six separate call stacks.
- **RV32 results and continuous delivery are separate checks.** For each side, the fixed reset stop and clear count precede the six guest records. The verifier checks snapshot and reply digests, binding/dispatch, exact wrapper and implementation links, native TXcheck diagnostic, the one correct-width load, child-only C-reader PC and route link, and the handled return to the binding. It does not infer a direct child TXcheck JAL to the old implementation. Host frames and the guest's submit/reply boundaries must agree in order, size, API, serial and digests, with no overlapping or missing transaction. In s6 `SixOnly.wire` calls the existing checked service on the same running guest and returns that measured reply; the reference sequence is used as an equality oracle, not a sender. Continuity is a join of that trusted *synchronous producer record* with the observed boundaries. Matching digests from a separate replay do not establish continuity; the schema is not an independent global instruction timeline.
- **An actual store must precede the native wait.** The TXcheck row must show the nonzero four-byte resident-cell store at `0x8400e320` inside the native implementation, and the same store/token must occur between TXcheck submit and reply. The guest timeline must show the initial zero store and zero builder read, then that store, the builder's native wait (`0x8400420a`, argument 100), and the re-read of the same token. These are guest CPU observations; the reset-stop PC alone, a visit to the setter, the host's modeled delay count, or an echoed reply does not fill a missing event. No pointer is interpreted as a device address.
- **Internal completion is not device ownership.** A handled result (`a0 = 1` at binding resume), internal flags `7`, and the echoed snapshot describe software return and modeled transport completion. IRQ8/transport services are modeled. Even CPU visits to IRQ-labelled code are not physical interrupt delivery, a device ACK, a DMA drain, retirement, or permission to reclaim anything. Device ownership is always reported `not_observed`.
- **A/B scope.** The roles come from the approved direct W28-parent/experimental W29-child experiment in s1/s6, not the shipping comparator. The recorded host structures, timeline, dispatch, and cut digests must agree. With raw samples, the verifier recomputes `<32I` cut digests, checks recorded `ra`/`sp`, checks the observed implementation argument against the load digest and the handled result against the return cuts, and compares all 32 registers at the five recorded cuts. Equality at those cuts is not instruction-by-instruction equivalence or proof about other inputs, other firmware, static byte spans, or device behavior. No BIND, queues, DMA, or activation is credited.

### Earlier records are context, not join inputs

- **TX5P1 cold trace (s3) and W28 helper (s1):** the surrounding TX5P1 compiled control path is not evidence that it issued each of those six messages. As clarified by s1, the reference Python fixture supplied the fixed six deliveries at that boundary; W28 likewise used the helper. The fixture did not generate Linux calls.
- **W28 `WAIT.json` (s2):** separate CPU evidence for publication as zero, guest zero store/read, the known writer, native wait, and matching re-read on its own boot/pair. It does not identify a compiled Linux producer or supply a missing W29 landmark.
- **Older tx6 cold-probe comparison (s4):** a separate compiled provider run entered at `mt76_npu_init`. The report contrasts the baseline's `0xfe` across 100 STATUS replies and timeout with the selected image's first `0xff` and success, followed by modeled endpoint/RX work. This is neither the W29 boundary nor evidence of a board outcome. Do not combine these comparisons.

## Offline tests and negative controls

```sh
python -m unittest -v test_reconcile
```

The positive fixtures are invented digests and register observations in both producer forms, not captures. Tests exercise the real verifier: receipt/capture/pair/export byte substitution, foreign relocated ELF, mixed request/snapshot/reply attribution, parent-as-child substitution, fixture-as-compiled attribution, a re-pinned register export that disagrees with the recorded cut, incorrect BL, a missing boundary, and missing or premature native wait. They also distinguish digest-only agreement from full register comparison.

The same attribution controls can use **copies of a locally pinned capture**:

```sh
python test_reconcile.py --on-local --capture "$W29_CAPTURE" --pair /local/PAIR.json \
  --receipt /local/approved-receipt.json --receipt-sha256 "$TRUSTED_RECEIPT_SHA256" \
  --registers /local/callback-registers.json
```

This first requires a valid base record. Exact-byte controls keep the original pins. For relational controls the test alone re-anchors an altered capture *in memory*, preserving the independent expected identities and nominal pins, so a semantic join must reject it rather than only the outer checksum. The output names the expected rejecting check. No mutation is persisted, sent, or used by the producer. Neither the tests nor the local captures were executed or validated in this proposal session.
