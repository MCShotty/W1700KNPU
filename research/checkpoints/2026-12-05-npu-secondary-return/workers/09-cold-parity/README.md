# W26/W27 cold parity (offline)

**Available result:** the catalogue contains W25/W26 cold receipts, not W27 or a new paired capture. W26 is `child` in s2 and s3. The W26 CODE pin in s1:3 agrees with s2:263–266 (`633ffee9…740d91a`, base `0x84000000`); the advertised pair agrees in s2:1439, s3:38 and s4:129 (`f61f955d…1a3550`). s3:2 supplies the BOOT pin. These are findings from the excerpts, not a raw-file hash run.

| W26 baseline | Catalogued evidence |
| --- | --- |
| `small` → `regular` → `zero` | 16,384 / 28,672 / 28,672 halfword stores; all-register checks, rejoin and stack/link values, ordered and content digests, store PCs and source rows retained (s2:957–1206). s4:41–48 reports 73,728 fill + 15 fixed stores and one wait. Cold reinit entries are zero (s2:1029, s4:80–89). |
| Cold cohort | 2,048 allocated IDs, 8,192 descriptor effects and a descriptor-events digest; admission 0 and all 8 harts parked at each of 5 samples (s2:3–477). The comparison includes the full cohort, not just these totals. |
| Software capacity | 28,672 in all four samples and 2,048 reads at the reported cell/site (s3:2–40); independent of the fill-loop bound, not physical capacity. |

s1:7 gives historical JAL sites `0x8400b100`, `0x8400b4e0`, `0x8400b766`, `0x8400b894`, `0x8400bda2`, `0x8400beb4` targeting `0x84004d80`. s4:29–39 describes selected pop as redirected; neither its two hook pins nor matched CODE bytes are in the catalogue. **Observed counts are unavailable for each of the six PCs, the public pop entry `0x84004d80`, and the ordinary secondary producer entry `0x84004d0e`.** None is in the s2:1444–1470 PC registry. In particular, the W25 regular return counters, existing pop-port digest, and static call/link rows are not those counters. No W27 parity conclusion yet.

## Run

```sh
python3 cold_compare.py W26_DIR
python3 cold_compare.py W26_DIR --receipt PATH --anchors REVIEWED_ANCHORS
python3 -m unittest -v test_cold_compare
```

`W26_DIR` contains the unchanged s2–s4 files (`BOOT.json`, `CAPACITY.json`, `CHECKS.json`). Without `--receipt`, `W27_HERE` if set selects `W27_COLD_PARITY.json` in that directory. No alternate filenames or format guesses. For optional static inspection supply **both** immutable images via `--parent-code`/`--child-code` or `W27_PARENT_CODE`/`W27_CHILD_CODE`. `--hooks-source PATH` optionally hashes the original W26 hooks artifact, without parsing it. No ELF, execution, or capture engine is needed.

Exit 0 `receipt_parity`: supplied projections and visit vectors match, and loaded checks passed **if** supplied. Exit 1 `invalid` (malformed/missing requested input or pin mismatch) or `regression` (measurement/checked-site mismatch, with paths). Exit 2 `baseline_only` (no W27 inputs; count values `null`), or CLI usage error. `historical`, `loaded` and `visits` are separate report sections. Without CODE, `loaded` is `CODE_not_supplied`, not a prediction from links.

## Proposed input contract (v1; not existing project artifact layouts)

Both inputs are UTF-8 JSON objects. Keys are exact, object order immaterial, list order significant, SHA-256 values lower-case hex. File digests are over original bytes, never reserialized JSON. PCs are integers except for the eight `visits` keys (lower-case, eight hex digits prefixed by `0x`). Reject duplicate keys and noninteger JSON numbers.

**Independent anchors (`--anchors`):**

- `schema`: `w27-cold-anchors/v1`; `w26_pair`: the s2–s4 pair pin; `w27_code_sha256`: independently checked W27 CODE digest, distinct from W26. Do not take the expected digest from the receipt being checked.
- `secondary_hooks`: `{source_sha256, redirects}`. An independent reviewer normalizes the two W26 `SECONDARY_HOOKS` pins after reviewing the actual artifact, recording its raw digest and two nonoverlapping `{pc, bytes_hex}` records of pinned W26 CODE bytes in file order (1–8 whole halfwords, aligned to 2 bytes and in extent). No assumed original hook format, PCs, or relationship to particular historical sites. The optional raw hash check does not prove the normalization; that provenance stays with the reviewer.

**Pair receipt (`--receipt`):**

- `schema`: `w27-cold-parity/v1`. `pins`: `{w26_pair, boot_sha256, capacity_sha256, checks_sha256, anchors_sha256}` (the pair and raw hashes of s2, s3, s4 and the independently supplied anchor JSON). The verifier also checks s2 against the catalogue's s3 BOOT pin, all three pair fields, s1's W26 CODE pin and selected s3/s4 measurement cross-checks. s4:102–114 names `expanded_sequence_checked` and `fill_halfwords`; these are not literal keys of s2. Use s2's actual initializer schema, not guessed aliases.
- `scope`: `two-loader-resets/normal-cold/pre-use-pool-initialization`; `observer_writes`, `forced_ready`, `physical`: all `false`. `sites`: full legacy s2-shaped PC registry. New counters stay separate.
- `resets`: exactly `w26` (fresh reset on direct parent) and `w27` (fresh reset on child). Each contains `cohort` (s2 `cohorts.child` shape), `initializer` (s2 `initializer.child` shape), `capacity` (s3 `cohorts.child` shape plus `cell`), `capture` and `visits`. These are **measurements on each reset**, not copies of reference values. Both projections must equal the W26 baseline recursively except for `w27.cohort.pre.code.sha256`, which must equal its independent pin. Base, extent and the pre-runtime-data pin must also match W26 in v1. A legitimate change to load geometry, pre-data, cadence or projection needs review, not silent elision. This preserves the full builder sequence, loop provenance, gate/initializer observations, first/per-hart visits on legacy sites, effect digests and terminal state.
- `capture`: `{id, stream_sha256, complete}`. Use a distinct nonempty capture ID per actual reset and the digest of the archived observer stream used. `complete: true` attests that these projections and the PC vectors come from that **same** passive, lossless cold window, all eight harts covered from before the first guest instruction through the fifth parked sample inclusive. Count instruction-entry observations at the exact PCs. No observer writes, forced progress, fixtures or external completions. If coverage is unknown, do not mark it complete.
- `visits`: exactly the eight address keys named above, each with eight nonnegative integer counts indexed by hart 0–7. An observed zero is explicit; omission is not zero. Report per-hart counts plus totals and flag any W27/W26 vector change. Matching nonzero counts are reported as such. Static destinations do not supply any counts, and the pop entry counter is not a counter for all possible redirect destinations.

With CODE, the tool checks raw lengths/hashes before reading instruction bytes at just the listed PCs and checks the two reviewed W26 spans on both images. The limited RV32 decoder classifies direct `JAL`, `C.JAL` and `C.J`; other instructions have no decoded direct target. W27 changes to these sampled instructions or redirect spans are regressions in this scope. This is not a whole-image diff or a runtime reachability test.

**Limits:** this consumes receipt claims; it does not authenticate an observer, replay events, or recompute the event/capture digests. s2 `previous`, s4 `workers` and per-check report targets are not supplied. Cold parity does not compose cold state with a return fixture or establish ownership transfer, external drain, post-cold lifecycle, or physical behavior (s1:3–9; s4:116–126). Synthetic tests exercise only validator logic on toy metadata/bytes. Neither the checker nor tests were executed for this proposal; no W27 receipt, redirects, or visit data were fabricated.
