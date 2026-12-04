# Selected V2 STOP: offline evidence checker

```sh
python3 -m unittest -v test_stop_event
python3 stop_event.py --wire PATH_TO_ORIGINAL_TRIAL_01_WIRE_JSON --owner PATH_TO_GATE_OWNER_JSON
```

The first command uses synthetic data only. The second takes the existing raw `[serial, request_hex, outgoing_flags, reply_hex]` transcript named by s5/s6 (`owner.BASE / 'proof/trial-01/wire.json'`) and s8. `WIRE.json` (s7) is a summary, **not** the raw input. The checker has no dependencies outside Python 3's standard library. It neither captures nor replays anything, accepts no binary images, and writes only its report to stdout (errors to stderr). The tests and the natural positive check were not executed in this proposal environment.

## Envelope and joins

NQC2/NQR2 are exactly 80 bytes decoded as 20 little-endian u32s. Offsets below are **word** indices:

| Words | Fields |
|---|---|
| 0–4 | header 63, API 0, NQC2 (`0x3243514e`) or NQR2 (`0x3252514e`), version 2, size 80 |
| 5–8 | opcode, epoch, ordered nonce lo/hi |
| 9–15 | status, capabilities, parked/ready/drain masks, released, armed |
| 16–19 | sequence, boot lo, boot hi, reserved zero |

Success in this capture requires reply status 0 and capabilities `0x27`. Operation, sequence and nonce must echo; the boot returned by DISCOVER links later requests and replies. Successful BIND establishes the nonce; DISCOVER does not bind its nonce or consume the session sequence (s2). Sequence gaps across later statuses are permitted by the rule, but the exact observed sequences are checked. Request words 9–15 are not evidence of a result. Incoming flags `1` and function `0` are transport metadata from s5/s7; the row stores outgoing flags `7`. Neither flags nor a successful return are a drain witness.

| Callback | V2 sequence | Request → reply epoch | Coverage |
|---|---:|---|---|
| #1 DISCOVER | 1 | 0 → 1 | Boot discovery; control sequence anchor 0 → 0 |
| #8 BIND | 2 | 1 → 1 | Nonce established; bind flags checked at both samples |
| #9 STOP | 3 | 1 → 1 | Already closed and unreleased; no request bump |
| #10 STATUS | 4 | 1 → 1 | Adjacent status and control sequence anchor 3 → 4 |
| #13/#23/#24/#31 STATUS | 7/17/18/25 | 1 → 1 each | Four separate snapshots; no pooling or claim of identical read paths |

The other 331 exchanges get envelope classification only **in this checker**, not payload or owner semantics. The report separates decoded fields (identity values not echoed), measured owner words and their provenance, and modeled conclusions. Masks are recomputed from each callback's **after** word vector, never copied from a later status. Starting at `1.before`, changes are applied in strict before/after order and carried forward; every available anchor and the terminal state must agree. An anchor does not overwrite reconstructed state. Session flags are observations of nonzero/match predicates, not measurements of the numeric boot or nonce in owner memory. Direct sequence samples are marked separately from wire-derived lineage. The owner association checks one stream's selected labels, addresses, observer constraints and wire digest; it cannot certify an unauthenticated owner file merely because its labels match.

## STOP model and proof limits

For the selected closed, unreleased epoch 1, STOP leaves the request at 1 and admission closed. For the separate synthetic case of open/running epoch E (s3's running predicate), STOP closes admission and moves request to E+1 without clearing old released/prepared/armed/ready/parked/drain words, the active count, or deferred words. No wrapping or success in a faulting or unsupported mixed pre-state is assumed. Only the callback check allows compatible independent parked-word progress; it never attributes that progress to STOP. A same-value store of `closed = 1` cannot be ruled out from endpoints.

Closed admission and active zero describe the sampled software gate, while parked acknowledgments describe workers at the sampled generation. Neither establishes a continuous interval of CPU exclusion, a hardware IRQ/ingress action, or an externally drained device. The independent words are INGRESS, COPY, PPE_TUNNEL, WIFI_DMA, and IRQ_PUBLICATION in that order. STOP does not publish a drain record. The pure static model preserves s6's first-discovery, first-status, terminal/current, and terminal/stale cases: only first-status and terminal/current reach the drain loop, and only its first (INGRESS) field is examined before the model returns false. That is not new native read evidence and says nothing about physical occupancy in any domain. No physical completion or authorization follows from this report.

Tests exercise sparse reconstruction without a #9 anchor, both supported STOP branches, strict envelope/echo and sequence checks, swapped identities, stale epoch/replay, fabricated drain words even with matching masks, mailbox success without owner evidence, and disjoint streams and witness subsets that must not be combined.
