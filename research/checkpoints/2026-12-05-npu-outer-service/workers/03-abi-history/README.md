# W24 offline ABI history

`w24_history.py` verifies one pre-recorded invocation without a fixture, ELF, or emulator. This schema adds explicit no-link dispatch records for the W24 child; it does not represent the selector and C body as extra calls. `w24_capture.py` is the optional adapter for the checked-in `outer_run.Runtime` fixture.

## Offline use

Python 3.10 or newer. From the proposal directory:

```sh
python -m unittest discover -p 'test_*.py'
python -m w24_history trace.json
```

Baseline tests use only the standard library. The live integration tests are skipped unless explicitly enabled. To try the format without fixture files:

```python
import json
from pathlib import Path
from test_w24_history import sample     # invented records, not execution evidence
from w24_history import TraceError, verify

trace = sample("child")
Path("trace.json").write_text(json.dumps(trace, indent=2), encoding="utf-8")
print(verify(trace).summary)
try:
    verify(dict(trace, events=trace["events"][:-1]))
except TraceError as error:
    print(error)                       # truncated: the caller was never resumed
```

## Pre-recorded schema `w24-abi-history/2`

Top-level keys are `schema` (the identifier above), `layout` (`parent` or `child`), `stack_floor` (inclusive low scratch boundary), and `events` (array). Each event has `seq` (its zero-based consecutive index), `kind`, and `pc` (the observed arrival PC, or the instruction PC for a caller or memory event). No extra or missing fields are allowed. Words are unsigned RV32 JSON integers, not hex strings, floats, or booleans. `abi` is a 15-word array in order `sp, gp, tp, s0, s1, s2, …, s11`. Every `transfer` object has `pc` (observed predecessor instruction), `size` (2 or 4 bytes), `rd` (decoded register number), `target` (decoded destination PC), and `ret` (JSON boolean: decoder recognized a return through `x1`).

| `kind` | Additional fields | Interpretation |
| --- | --- | --- |
| `caller` | `size`, `args`, `abi` | First fixture CALLER instruction (4 bytes), with actual `a0/a1` (ring 0/1 and raw budget) and starting registers. The public call is at `pc + 4`; its continuation is `pc + 8`. |
| `call` | `transfer`, `ra`, `abi`, `name`, `args`, `band_before` | `rd == 1`; decoded target must match arrival and sampled `ra` must equal the linking PC plus the observed instruction width. Names/argument counts are `outer`/2, `pop`/0, `forward`/5, `publish`/2. `band_before` is a byte snapshot for `forward`, otherwise `null`. |
| `dispatch` | `transfer`, `ra`, `abi` | Child only: `0x84009da4 → 0x84058800`, then `0x84058808 → 0x84058814`. Both are 4-byte no-link edges (`rd == 0`, `ret == false`) in the same open outer frame. The original caller link and ABI stay unchanged. |
| `stack` | `op` (`r`/`w`), `address`, `width`, `value`, `sp` | Cross-frame access during `forward`. It must be exactly one byte at the observed `a4`, in `[helper entry sp, caller sp)`, with the helper SP at or below its own entry SP. The pointer stays stable within one invocation, not between layouts. |
| `return` | `transfer`, `ra`, `abi`, `name`, `result`, `band_after` | The return transfer must be from the current callee's code, recognized as a no-link return. Decoded target, arrival, live `ra`, and saved call link must agree. Live `abi` must equal the entry snapshot. `result` is raw `a0`. `band_after` is the observed byte for `forward`, otherwise `null`. |

The verifier tracks the byte starting at `band_before`, checks any instrumented read against the current value, allows at most one store of band 0 or 1 per forward call, and checks `band_after` against that result. A successful forward (`a0 == 0`) requires the store even if the byte remains unchanged. The verifier does not prescribe nonzero forward return semantics. The outer body may call one helper at a time. A repeated helper at the same site is allowed after its previous return. A duplicate live entry, unmatched return, missing or repeated dispatch, sequence error, truncated history, or record after the outer return is rejected.

`verify(value)` returns a summary and the exact ordered logical projection. `trace_sha256` covers the entire validated JSON record; `logical_sha256` covers only the ordered ABI events and cross-frame byte effects. The latter omits layout-specific PCs, dispatches, register snapshots and numeric output addresses, but retains helper names, normal arguments, raw results and observed byte values. Both use SHA-256 over ASCII JSON with sorted object keys and compact separators. Use `loads(text)` to reject duplicate JSON object keys as well as malformed JSON.

## Published fixture capture (optional, host only)

Put the catalogued `outer_run.py` directory on the import path and use the already-published local views accepted by `outer_pair.views()`. This optional step uses the checkout's Runtime dependencies, including Unicorn, and its existing cache. It does not build or republish anything. For example, from the proposal directory:

```sh
export PYTHONPATH="/path/to/checkout/research/checkpoints/2026-12-05-npu-outer-service${PYTHONPATH:+:$PYTHONPATH}"
python -m w24_capture > observed.json
W24_LIVE=1 python -m unittest -v test_w24_capture
```

`actual_inputs()` returns a JSON-serializable dict. For instance, `actual_inputs()["cases"]["one-r0"]["child"]` contains `trace` (directly usable with `verify`), `summary`, and `service` (observed CODE/DATA and effect/state digests). `actual_inputs(cache=...)`, `--cache`, and `W24_CACHE` for the tests accept only the existing publication export layout validated by `views()`. Missing or mismatched inputs fail; there is no synthetic fallback.

The adapter uses only `one-r0` and `one-r1-wrap-cross` from `scenes()` and `setup()`, with parent and child views for each. The observing subclass delegates `code`, `memory`, `link_from`, and `returned_from` to the real Runtime. It retains the predecessor instruction hook's PC and size and the Runtime decoder's target/rd/return classification, together with live `ra`, `a` registers and saved-register samples. It records actual access address, width and byte from the memory callback. It does not write registers or memory, replace the decoder, direct execution, run worker entry points, or add instruction or callee models. The inherited fixture has its existing read-only `mhartid` input model.

Capture checks the exact projected events against the Runtime's boundary/byte events and exact ordered effects and final bytes across parent and child. It also checks the current publication and measured event/state evidence against `PAIR.json` and `SERVICE.json`. Those receipts are cross-checks, not sources of fabricated trace records.

## Evidence and limits

- s1 describes fixture CALLER setup, ABI order, executed-link checks, and the guarded callbacks inherited by s5. s5 shows the public entry and no-link selector arrivals, the three helper entry/return paths, and the one-byte stack exception. s2 and s3 describe the out-byte and raw RV32 result convention.
- s6 and s7 describe the pinned local views, public entry `0x84009da4`, selector `0x84058800`, 490-byte service at `0x84058814`, and original caller preservation; s9 corroborates the linked section layout. The verifier is for those extents and the helper ranges in s5, not arbitrary builds.
- The published s8 rows for the selected s4 cases report 64 Runtime events each, return 1, and parent/child byte addresses `1178615227`/`1178615243`. Ring 1 in `one-r1-wrap-cross` still forwards to band 0. These are existing receipt facts, not results from a new run of this submission.
- The offline verifier trusts its trace producer to report observations completely. It checks internal consistency, not instruction decoding from a binary, and cannot detect a fully fabricated balanced invocation from the trace alone. Digests are summaries, not authentication or a proof of service/batching semantics. No fallback selector, diagnostic helper, physical device state, DMA completion, IRQ, admission, or endpoint mapping is exercised by this work.

The new baseline and opt-in tests are supplied for host execution; they were not run here.
