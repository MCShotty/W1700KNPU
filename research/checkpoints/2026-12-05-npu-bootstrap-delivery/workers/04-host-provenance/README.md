# Offline W29 `init_memory` provenance check

`provider.py` checks a **pre-recorded** compiled-AArch64 call from `mt76_npu_init` into the provider's `init_memory`, six completed nominal SETs, and the return to the caller's next instruction. If separately recorded W29 replay evidence is present and pinned, it also checks six request/response joins to that replay. A join is agreement of records, not a continuous host/guest exchange. A completed transport is not device retirement.

## Run locally

Python 3.8+, standard library. For a paired record, with variables pointing to local files and `TRUSTED_PINS_SHA256` obtained independently of the capture:

```sh
python3 -B provider.py --capture "$NORMALIZED_CAPTURE" --pins "$PINS" \
  --pins-sha256 "$TRUSTED_PINS_SHA256" \
  --mt76-module "$MT76_MODULE" --airoha-module "$AIROHA_MODULE" \
  --candidate-elf "$W29_ELF" --stock-elf "$W29_STOCK_ELF" \
  --parent-code "$W29_PARENT_CODE" --child-code "$W29_CHILD_CODE" \
  --shipping-code "$W29_SHIPPING_CODE"
```

For `host-only` pins and a `host-only` record, omit the last five artifact options. Exit 0 prints a JSON consistency verdict with counts and a separate summary comparison. Exit 1 means not verified, with the offending field/scope on stderr; missing evidence does not by itself diagnose a software failure. Argument errors exit 2. The bytes API is `verify(capture_bytes, pins_bytes, pins_sha256, artifacts)`; the last argument maps the same roles to local file bytes. No inputs are updated, no artifact contents are printed, and no input document supplies paths. There is no acquisition, execution, transport, or hardware interface.

```sh
python3 -B -m unittest -v test_provider
```

The tests use invented opaque bytes and minimal ELF fixtures. They cover both record topologies, call/entry/return and thread nesting, exact schemas, counters, IRQ samples, response joins including equal reply bytes at different steps, snapshot equality, wrong ELF/CODE roles, and byte-diff scope. The synthetic paired fixture exercises the consistency checks, then verifies that the public verifier rejects its non-W28 parent. There is no CLI bypass. The tests are supplied but were not run in preparing this proposal.

## Evidence and trust boundary

- **s1:3,5–12** supplies the direct W28 parent digest, the software CODE base, the six IDs/order, the wire length and W29 wrapper facts. These are fixed in the checker. **s1:14–16** distinguishes the new compiled-provider recording from the old helpers and from a replay, and names the local W29 file roles.
- **s2:3–9,13–19,53–68**, read with **s1:14**, describes an older compiled-provider run and distinguishes the modeled doorbell from the unchanged V2 sequence. It does not supply W29 call sites, wire bytes, reply receipts, or wait samples. Neither the outer probe result nor subsequent queue initialization is evidence of this record's return.
- **s3:6,9** describes a compiled cold control path and its limited end point; **s1:14** clarifies that TX5P1 and W28 use a reference helper at the bootstrap boundary. The W28 WAIT observations (zero, guest publish, delay, reread) do not identify a producer or prove a full Linux transfer. The checker only compares the available tx6 summary facts (caller, callee, six SETs, length, and whether each counter advanced). Its `older_summary` block is contextual, never a source of missing events, a digest pin, or a passing alternative to the trace. There is no older-summary input mode.

**V1 below is a proposed normalized format, not a claim about the bytes or schema of `W29_CAPTURE`.** The supplied excerpts describe the plan and older observations, not a current per-event trace or the required local pins. Use a lossless, reviewed transcription of actual samples into this envelope. In particular, do not generate events from pins, substitute an old result, infer a PC or wait sample from the requested operation, or make up a reply. If the necessary observations were not recorded, this contract cannot verify them. The independently trusted pins commit to the reviewed build identity, site attribution, recording IDs, and *only* the six known legitimate request/reply pairs for this record. Neither a hash taken from the candidate capture nor a manifest generated from arbitrary candidate values is such a trust anchor.

## Exact v1 data contract

Objects at every level have exactly the listed members. JSON is UTF-8 (max 2 MiB each); duplicate keys, non-integer numbers and bool-as-int are rejected. Files are read as bounded regular files (64 MiB per artifact). All locations, indices, lengths, IDs and counters are JSON integers, not hex strings. Digests are 64 lowercase hex digits; byte strings are lowercase, even-length hex with no separators. Identifiers `recording`, `thread`, `join` use 1–64 ASCII characters in `[A-Za-z0-9._:-]`. A wire object always has **only** `wire_len` (number of bytes) and `wire_hex` (those bytes). Reply bytes are opaque and pinned, at most 4096 bytes (an envelope cap, not a protocol assumption). An empty reply represents an observed completion with no data bytes, not a missing response event.

### Pins document

| Member | Exact meaning |
|---|---|
| `schema` | `"w29-init-memory-pins/1"` |
| `mode` | `"host-only"` or `"host-plus-replay"`; fixed by this trusted file, never inferred from missing data |
| `sha256` | Role → SHA-256 of the **whole local file**. Exactly `mt76_module`, `airoha_module` in host-only; additionally `candidate_elf`, `stock_elf`, `parent_code`, `child_code`, `shipping_code` in paired mode. Distinct roles, no aliases. |
| `host` | Exactly `recording`, `thread`, `caller`, `provider`, `call_pc`, `ret_pc`, `result`, `irq_enabled`, `doorbell`, `v2_seq`. See below. |
| `steps` | Six entries in order, each exactly `id`, `join`, `request_hex`, `reply_hex`, `irq_before`, `irq_wait`. IDs are `18,32,8,23,7,12`; joins are distinct in this host recording. Each request is exactly 12 bytes. Both IRQ fields are booleans. |
| `replay` | **Absent** in host-only pins. In paired pins exactly `recording` (distinct from the host) and `wrapper_views`. Views have exactly `candidate_elf` and `stock_elf`, each a six-element array of `{section, offset}`, in SET order. |

`caller` and `provider` identify the independently attributed `mt76_npu_init` and `init_memory` text extents in their respective module files. Each has exactly `{section, base, start, end}`: ELF executable section index, recorded runtime address of that section's first byte, and section-relative half-open function extent. `provider.base + provider.start` is the real entry. `call_pc` is the instruction on the caller side; `ret_pc` is the observed provider return instruction. The checker checks mapped text bounds, alignment, nonoverlap, plain AArch64 `BL`/`BLR`, `RET x30`, and the `call_pc + 4` link and landing in that caller text. It does not infer symbols or reconstruct relocations or an indirect call target. `result` is `null` for an independently known void ABI, or integer `0` for an observed nominal status return. `irq_enabled` is the observed outer host software mask state (true means enabled); `doorbell` and `v2_seq` are the observed initial counter samples. Coordinates and counters are unsigned 64-bit values; the bounded record does not wrap its modeled doorbell.

### Capture document

Exactly `{schema, pins_sha256, mode, host, replay}`. `schema` is `"w29-init-memory-capture/1"`; the pins digest is over the exact pins file bytes (including whitespace). `mode` matches the pins. `host` has exactly `{origin, recording, modules, events}`. `origin` is `"compiled-linux-aarch64"`; `recording` is the pinned recording ID. `modules` contains the two module artifact digests associated with the observed invocation, not a hash of relocated memory or any firmware file.

`events` is one 34-element ordered array. Every event has `n` (zero-based array index), `event` (name below) and `thread` (pinned host execution context). Each event in the five-event loop also has `step` (one-based ordinal), `id`, and `join`. Additional members are exactly:

| Order | `event` | Additional members |
|---|---|---|
| Start | `caller.call` | `caller` = `"mt76_npu_init"`, `callee` = `"init_memory"`, `pc` = `call_pc`, `target` = provider entry, `lr` = link, `irq_enabled` = outer sample |
| | `provider.enter` | `pc` = provider entry, `lr` = link, `irq_enabled` = outer sample |
| Per SET 1–6 | `transport.send` | `op` = `"SET"`, `request` = sampled wire object, `doorbell` = initial + `step` − 1, `v2_seq` = initial, `irq_enabled` = `irq_before` |
| | `wait.enter` | `irq_enabled` = `irq_before` |
| | `wait.response` | `response` = pinned reply wire object observed by the host in this wait, `irq_enabled` = `irq_wait` |
| | `wait.leave` | `irq_enabled` = `irq_before` |
| | `transport.return` | `status` = integer `0` (host transport success, not a wire or device status), `request` = post-transport request sample, `doorbell` = initial + `step`, `v2_seq` = initial, `irq_enabled` = `irq_before` |
| End | `provider.return` | `pc` = `ret_pc`, `target` and `lr` = link, `result` = pinned ABI result, `irq_enabled` = outer sample |
| | `caller.resume` | `pc` = link, `irq_enabled` = outer sample |

This is a bounded synchronous observation contract: each wait, observed response, and successful transport return belongs to one SET inside the same provider frame. No waiting step overlaps the next. IRQ samples are software mask values at these points only: they show the compared boundary states, not intervening state, IRQ delivery, who published a response, timing, or the W28 WAIT sequence. The local step index, modeled doorbell, and V2 sequence are separate. No unrelated calls outside the bounded trace, such as an outer probe return, are credited.

### Paired replay

In the capture `replay` is `null` for host-only. Otherwise it has exactly `{origin, recording, host_recording, raw_code, steps}`. `origin` must be `"offline-replay"`, the recording IDs match the two independent pins, and `raw_code` is `{role, base, sha256}` with `"child_code"`, `0x84000000` (encoded as a JSON integer), and the observed raw CODE identity. An ELF digest is not a loaded CODE digest. V1 deliberately cannot certify continuous execution or downgrade incomplete paired evidence to host-only.

`steps` has six entries, each exactly:

- `step`, `id`, `join`, `op`: the same ordinal, ID, pinned receipt and `"SET"` as the host. The join is scoped by `host_recording` as well as step and ID; matching reply payloads alone are insufficient.
- `request_before`, `request_after`: sampled 12-byte wire objects, exactly the locked host bytes. This also applies to the two host `request` samples.
- `reader`: `{before_hex, after_hex, offset, width, value}`. The two observed local snapshot samples match those same bytes. Offset is 8. Width is 1 for IDs 18 and 12, and 4 for 32, 8, 23, and 7; the unsigned little-endian value must agree with that slice.
- `native`: `{wrapper_pc, inner_pc, lr, transfer}`. These are observed wrapper/native coordinates and the link at inner entry, using the s1 table. `transfer` is `"native-call"` except TXcheck, where it is `"txcheck-no-link-tail"` with link `0x8400fbaa`, not a direct call to the original target from `0x8400fba6`.
- `response`: exact joined reply wire object. A paired result relates two separately observed results, not the guest as the proven source of the host response.

### Artifact checks and limits

The two `.ko` inputs are little-endian ELF64 AArch64 relocatables; wrapper references are little-endian ELF32 RISC-V. The checker uses bounded ordinary ELF section tables with uncompressed executable file sections, not symbol lookup or an ELF loader. Wrapper view offsets are byte offsets in those sections, not guesses from virtual addresses. It compares all six candidate spans against child raw CODE and previous-form spans against parent raw CODE (142 bytes per view). This is a slice comparison, never an ELF↔raw whole-file hash comparison. The shipping comparator has its own independently pinned identity; it cannot fill either raw build role or the stock ELF role.

The parent must match s1's direct W28 digest. Parent/child sizes match and the parent's island `[0x8405c000,0x8405c800)` must be zero. At least one byte changes in each of the six stated edits and in the island; every other byte is unchanged (including the TXcheck diagnostic and the five unaffected native calls). The six permitted edits are the first four bytes of the five plain wrappers and `[0x8400fba4,0x8400fbaa)` for TXcheck. This bounds the **file diff**, not the instructions' effects. It does not prove island reservation, absence of writes between samples, full register preservation, semantics of all patched code, or unchanged admission on any inputs outside this envelope.

A pass checks identity and internal consistency of supplied observations against independent pins. It does not authenticate who collected them, prove that bytes were loaded by a particular loader, or prove that an execution occurred if provenance records are fabricated. This checker has no producer, message sender, branch selection, physical binding, or device-ownership mechanism. No widening beyond the six nominal sampled software operations, no IRQ/drain claims, and no deployment or hardware qualification are implied.
