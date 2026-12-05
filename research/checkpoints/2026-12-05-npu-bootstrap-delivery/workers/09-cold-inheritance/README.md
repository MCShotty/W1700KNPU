# W29 cold-state inheritance check

`cold.py` checks a paired **offline observation record** for the fixed successful bootstrap order `18, 32, 8, 23, 7, 12`. It neither runs an image nor prepares or sends a request. A pass means the supplied nominal software evidence is compatible with W28 at the measured boundaries; it is not hardware correspondence, device retirement, or proof of unobserved execution.

## Running locally

Use Python 3.9+ and the standard library. With the existing local paths from s1:

```sh
python3 -m unittest -v test_cold
python3 cold.py ./w29-cold-observations.json \
    --w28 "$W28_HERE" \
    --parent-code "$W29_PARENT_CODE" \
    --child-code "$W29_CHILD_CODE"
```

The flags also default to the corresponding environment variables if omitted. `--w28` must point to the directory with `BOOT.json`, `PHASES.json`, and `WAIT.json` (s2–s4). The two CODE files stay local, are opened read-only, and are never printed. The older image in `BOOT.cohorts.parent` and `W29_SHIPPING_CODE` are **not** substitutes for the W29 direct parent. The W29 observations filename above is an example, not a known project artifact.

Success prints one JSON object with `result: compatible-evidence`, per-run coverage, the two measured CODE hashes, the W28 BOOT anchor, the SHA-256 of the exact W29 observation file, and the reported provenance. Verification failure exits 1, with a field or image interval on stderr and no success JSON (usage errors exit 2). Missing, partial, or unbound evidence is a failed check, not by itself a demonstrated execution regression.

## What is bound

1. **Historical evidence.** The verifier uses the common `boot` link in s3 and s4 (`070562e99083c3840e3fc29b88d3142589c6d00a8462ecb6ff7d0b21b2833390`) as a SHA-256 pin on the exact BOOT file bytes. It checks the two PHASES cohorts against BOOT's stage digests and register capture link, and checks WAIT against BOOT's pair and both resident event lists. Provide the original checkpoint file, not reformatted JSON. The raw-byte interpretation is the input contract; if the local file does not match the link the verifier stops, rather than learning a new anchor from the same inputs.
2. **Image roles.** The W28 child in s2 is the direct W29 parent in s1. Both fresh W29 runs are tied to that W28 cohort. The verifier checks the actual local CODE bytes: same base/length, exact parent digest, distinct child digest, zero parent island, and no changes outside the five 4-byte entry patches, the 6-byte TXcheck patch, and `[0x8405c000, 0x8405c800)`. The five native calls and the TXcheck diagnostic site remain unchanged. It checks the six outgoing route targets and link registers at the patched sites. It does not treat a whole wrapper span as a write allowlist. Each run's `pre.code.sha256` must equal the measured hash for its role; **no other** old cohort field is normalized, including `pre.runtime_data`.
3. **Full cold observations.** Compare every field of the W28 child's cohort, phase table, and worker windows. Ordered lists stay ordered. The initializer return and the opaque `inherited`, `builder`, and `capacity` fingerprints are retained. The two measured worker windows (harts 3 and 5) are compared in full, including owner stream, outgoing ordinals, park call/link visits, whether an original link was visited, and pending/registration boundaries—not just the last PCs. The other contexts have the park/terminal coverage actually reported in s2, not fabricated worker windows for all harts.
4. **WAIT and added execution.** Require the same zero/guest-store/first-read/publish/native-delay/re-read sequence and delay argument 100, plus the writer word from both CODE images. The six new wrapper windows are a separate comparison, not a filter on inherited windows. Only the specific original load/transfer steps replaced by validated W29 route/reader steps differ. Diagnostic return, each available native rejoin, inner entry, native link return, and wrapper caller return must agree with the direct-parent observations at those points. There is no subtraction of global helper counts, rescaling of worker ordinals, or exemption for a changed prior return.

The covered quantities are **per run**, not combined across the pair:

| W28 evidence preserved | Coverage |
| --- | ---: |
| Ordered pool-data stores: 15 fixed + 16,384 small + 28,672 regular + 28,672 zero | 73,743 |
| Cold GPR joins (two 32-register vectors per join; not the standalone trials) | 5 |
| Regular allocated IDs and CPU limit reads (each read has value 28,672 at the W28 site) | 2,048 each |
| Descriptor effects | 8,192 |
| Parked contexts with zero admission | 8 |

For stores the comparison includes the fixed store rows (cell, PC, instruction, width, value and phase), the initializer sequence, fill content and ordered-stream fingerprints, counts and source sites. The five cold stage tuples preserve both W28 GPR fingerprints, RA/SP and the PHASES changed-index sets; the new vectors are also checked register by register across the new pair.

## W29 observation contract (`w29-cold-evidence/v1`)

This is an adapter contract for the local nominal observer, **not** a claim that the existing collector already writes this format. Both roles must be measured with the same initial data, fixed nominal inputs, and reported boundary. Export actual observations, not copies of the expected W28 fields. Files are UTF-8 JSON; members are unique, IDs/counts/PCs are JSON integers (hex below is for readability), flags are JSON booleans, and hashes use lowercase hex.

Top-level fields (exact):

- `schema`: `"w29-cold-evidence/v1"`; `w28_boot`: the anchor above.
- `boundary`: `"fixed-fixture"`, `"module-capture-replay"`, or `"continuous-software"`. This is **reported**, not inferred or upgraded by the verifier. In particular a replay of captured module requests is not continuous interaction.
- `physical`, `observer_writes`, `branch_overrides`: all `false`.
- `runs`: exactly `parent` (fresh W28 direct-parent run) and `child` (fresh W29 candidate run).

Each run has exactly these fields:

| Field | Measured record to export |
| --- | --- |
| `cohort`, `phases`, `workers` | Same field layout and measurement recipes as `BOOT.cohorts.child`, `BOOT.phases.child`, `BOOT.workers.child` in s2. `phases.calls` is the W28 cold phase observation, not a table of W29 wrapper calls. `phases.standalone` must be 0. Retain the original scopes, ordering and cutoff points. |
| `wait` | `cell`, `events`, `pointer_hash`, `wait_argument`, `writer_before_delay`, `writer_function`, `writer_site` as in s4; `linked_word` is the single observed/linked writer instruction for this role. Do not add the historical `boot`, `pair`, or `linked_words` members. |
| `phase_vectors` | Keys `boot`, `small_ptr`, `small_clear`, `regular_ptr`, `finish`. Each has `before` and `after` arrays of 32 unsigned RV32 register values in x0–x31 order. Use the same observations used for the corresponding phase fingerprints. |
| `bootstrap` | The six chronological point-observation windows below, with complete observations through the wrapper return. |
| `other_island_visits` | Count of executed W29 island instructions not attributed to the permitted route/reader activity in the six windows. Must be 0. The observer must account for activity outside the windows, not silently omit it. |

Each bootstrap window has `selector`, `hart` (0–7), `snapshot_sha256` (fingerprint of the validated local snapshot), `bytes` (12), `success` (`true` for the observed nominal completion), and `events`. The snapshots and harts must agree across the two roles. These fields attest already validated nominal input; they do not define a sender, accept variable-sized messages, or attest device completion. Export the following events in order, with no missing, extra, or synthesized milestones:

1. `["entry", pc, gprs]` at the wrapper entry. For TXcheck only, then `["diagnostic-call", pc, gprs]` at `0x8400fba0` and `["diagnostic-return", pc, gprs]` at `0x8400fba4`.
2. In the parent, `["load", offset, width, value]` for the original payload read. In the child, `["route", source_pc, route_entry, rd]` at the decoded patched transfer, then `["c-read", reader_entry, offset, width, value, reads, writes, calls]`. Offset is measured relative to the validated local snapshot (8); width is in bytes (1 for 18 and 12, 4 for the other four). Capture the unsigned loaded value. Each child reader executes once and observes one read, zero C writes, and zero C calls. Byte and word readers have different in-island entries, constant across uses of the same width.
3. For the five plain wrappers, `["rejoin", pc, gprs]` at `entry+4` in both roles. Full-vector equality also checks restoration of the native SP, including where the overwrite covered the compressed stack adjustment.
4. `["call", call_pc, inner_pc, rd]` for the native call (`rd=1`), **except** child TXcheck, where this row is `["tail", tail_pc, inner_pc, rd]` with an observed in-island source and `rd=0`. The child TXcheck route starts at the patched JAL at `0x8400fba6`, not a direct call to the original implementation.
5. `["inner", pc, gprs]`, `["native-return", pc, gprs]`, `["wrapper-return", pc, gprs]`. The inner RA and native-return PC are the original call site plus 4 (`0x8400fbaa` for TXcheck). The final wrapper-return PC is the caller link sampled in the entry vector. Record full live GPR vectors at the actual milestones, not just the eventual status.

## Evidence boundary and tests

s2–s4 contain summaries rather than all raw stores, IDs, descriptor effects, or the historical register capture. This verifier compares the historical fingerprints as opaque values using the producer's original rules; it does not reconstruct their preimages, independently recompute the old vector digests, or attest that a report came from a specific execution. The W29 point-observation exporter and its completeness are trusted inputs. There is no fallback that copies the W28 summaries, drops changed hashes, or projects an unknown trace scheme until it passes. If an observer uses a broader or changed recipe, gather the same scoped evidence or leave compatibility unresolved.

s1 distinguishes the W28 fixed helper from real module execution and captured-message replay. The WAIT CPU observation does not establish the producer's identity or a Linux transfer. Neither a successful wrapper return nor mailbox transport implies retirement, interrupts, physical ownership, or behavior past the trace cutoff. There is no live target, branch override, or device control in these files.

`test_cold.py` uses synthetic local files and test-only anchor substitution. It includes a full-count passing pair with both reader widths and different CODE hashes, and rejects mutations to ordered stores, GPRs, ID/limit/effect evidence, prior returns, worker windows, WAIT order, image roles, and helper placement/sequence. It also checks rejection of malformed or unscoped input. These are proposed runnable tests, not a recorded run against the local checkpoint or firmware.
