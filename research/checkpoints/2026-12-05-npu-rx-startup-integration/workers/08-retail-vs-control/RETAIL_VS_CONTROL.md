# Retail SET4 / GET3 versus checked V2 STOP

```sh
python3 -m unittest -v test_retail_vs_control
python3 retail_vs_control.py trace.json
python3 retail_vs_control.py --wire-summary research/checkpoints/2026-12-04-npu-cold-admission/WIRE.json
```

These are proposed files; no execution results are claimed. The analyzer is standard-library Python and consumes JSON observations only. It does not accept CODE/ELF, drive a mailbox, or produce a drain record.

## What can be discriminated

* **Wire candidate, not a reached arm.** In s6's function-zero samples, SET4 is six LE words `[0x14,24,0,0,0,0]`; GET3 is `[0x33,0,0x76543210]` with its third word replaced by the result. The tool recognizes these shapes without requiring the SET arguments or the GET placeholder to have those specific values. `0x1x`/`0x3x` and the low nibble are hints, not dispatch. The s7 bootstrap headers `0x10`/`0x11` share the `0x1x` family, not selector 4; `legacy-12` is the reported class label, not an assertion of header `0x12`. s6's NQC1 `0x3f` probe is not GET3 or NQC2. A V2 body opcode 3 is STATUS, not retail GET3. Outside the supported shapes, no firmware-rejection claim follows (cf. the separate transport length in s6).
* **Original entries versus actual sites.** s6 asserts the modeled SET route through `0x84000104`, `0x84003cd6`, `0x84003a9c`, `0x8400fc2c` to `0x8400e084`; it does not log the stores below. `0x8400e084` and its table jump `0x8400e0a0` are shared. That same original INODE helper includes the SET0 fill call `0x8400e11c` and SET6 reset calls/tail `0x8400e0ae/e0b2/e0bc`; neither is a STOP arm. The SET2 writers `0x8400e178/e180` and SET7 `0x8400e0c4/e0ce` also touch enable or stop state (s2). These are original landmarks, not an inference about which overlay sites were patched.
* **Selector 4 writes.** The arm starts at `0x8400e220`, logs at `0x8400e228`, and returns at `0x8400e264` (s2:237–256). The actual stores are below, in execution order. Addresses use RV32 AUIPC plus the store displacement modulo 2^32, e.g. `0x8400e236 + (0xba8f6 << 12) + 0x4b6 → 0x3e9046ec`. An instruction sample at an arm-specific PC is an arm observation, not a substitute for a write hook. The first three and all six have independent ordered-access results.

| Store PC | SRAM address | Width | Value |
|---|---|---:|---:|
| `0x8400e232` | `0x3e9046f5` | 1 | 1 |
| `0x8400e23a` | `0x3e9046ec` | 4 | 0 |
| `0x8400e242` | `0x3e9046f0` | 4 | 0 |
| `0x8400e24a` | `0x3e9046f9` | 1 | 0 |
| `0x8400e256` | `0x3e9046f8` | 1 | 0 |
| `0x8400e25e` | `0x3e9046fa` | 1 | 0 |

* **Selector 3 reads.** The GET helper entry `0x8400d7ca` is shared. The selector-3 target is `0x8400d80e`; `0x8400d81a`, `0x8400d81e`, `0x8400d824` read `f7` (1 byte), `e8` (4), `f6` (1) in the `0x3e9046xx` region. Result: `e8 | int(f7 == 0 or f6 == 0)`. These are separately timed reads, not an atomic snapshot, and do not read `f5` or either enable word (s3). A captured zero reply is distinct from proving those reads occurred.
* **Checked control.** s8 checks the exact external envelope, then body version/bytes/reserved/nonzero sequence and nonce, local boot, operation, boot identity, reserved session, monotone sequence and actual admission binding. BIND can reserve its nonce even if it fails; an unbound non-BIND can consume a sequence before being rejected. Rejections and DISCOVER call the serialized admission operation with STATUS; the reply restores the requested operation. `v2_gate_model.effective_operation` is that C-level prediction given the supplied pre-state. A `profiled_stop_bridge` observation instead requires both a calibrated V2 call-site PC and the sampled **effective** operation 2. A PC at the bridge alone is shared. Neither axis rules out a retail footprint in the same trace; retail sites are checked independently.
* **Transport versus device.** Incoming flags supply the transport function; returned flags do not. `1 → 7` is the observed WAIT completion-flag pair, not proof by itself that host software consumed a reply. `0 → 6` can precede any payload read (s6:98–100). `captured_reply` describes a separately supplied matching payload, not a drain. Neither an OK, GET3 zero, IRQ masking, nor observed stop/enables proves CPU exclusion across all workers, per-generation completion, external ingress drain, DMA containment, or permission to reclaim/restart. The five domains in s1 are not collapsed or inferred.

## Input and attribution

`trace.json` has an `exchanges` array. Each object has `serial`, `request_flags`, `byte_count` (the independent mailbox length), and `request_hex` (LE payload); `returned_flags` and `reply_hex` are optional observations. The supported raw transport shapes use request flags `0` or `1`. Positive PC evidence remains separate even for unrecognized packets. The report does not echo raw payloads.

An optional `trace` on a row is `{ "hart": 0, "begin": 10, "end": 20, "events": [...] }` for exactly one callback invocation, from immediately before to immediately after when bounded. An event has `t`, `kind` (`pc`, `read`, `write`, or `control-call`), and optional `pc`. Memory events have `address`, `size`, and optional measured `value`. A `control-call` has the sampled `operation` at the lowering call, not the packet's outer opcode. Integers can be JSON numbers or `0x` strings. Use one clock with unique event ordinals and the cited address map; do not merge harts/callbacks or invent timestamps by zipping independent logs. Bounds may both be omitted for partial observations. Missing/null PC is accepted: even an exact address/width/value tuple then has unknown attribution. Zero counted matches is not evidence of non-execution. “Inconsistent” means supplied ordered-access samples conflict or are duplicated/out of order, not that the firmware rejected the packet.

Optional `control_layout` contains `header`, `api`, `version`, `reply_magic`, `ok_status`, optional `bridge_pc`, and the 0-based LE word indexes `words` for `header`, `api`, `magic`, `version`, `bytes`, `operation`, `nonce_lo`, `nonce_hi`, `boot_lo`, `boot_hi`, `sequence`, `reserved`, `status`. It must describe the trace's build. The 80-byte size and operation numbers come from s7; the NQC2 request tag is LE ASCII. s1–s8 do not establish the actual raw V2 offsets/constants or a compiled bridge PC. The test layout and bridge are explicitly synthetic. Without qualified layout only an NQC2-prefix *hint* is available for raw packets; the s7 labeled pairs can still be summarized. An optional `gate_pre` on a V2 request holds `boot`, `session_nonce`, and `admission_nonce` as `[lo, hi]`, and `last_sequence`, plus `bind_status` when measured for BIND. These inputs are snapshots and the model does not update them. Reply pairing is conservative: profile envelope and matching op/sequence/nonce are required; a reported OK also needs compatible boot. It is not authentication or an admission/barrier status predictor.

Optional top-level `workers` contains separate `{ "activation": "label", "hart": 2, "events": [...] }` contexts on the same clock. For the old worker witness, all callback windows must be bounded and non-overlapping. The analyzer looks for adjacent SET4 / GET3 callbacks with the ordered stop/enable stores and GET3 reads agreeing with a captured WAIT reply of zero. In the **same** worker activation it requires a pre-STOP nonzero word read from `0x3e9046ec` at `0x8400c9fa` and the nonzero-branch fallthrough at `0x8400c9fe`, then a loop landmark/write after GET. s4's backedge `0x8400cb0c → 0x8400ca72` never revisits the startup poll. Example post-GET ring cursor stores are `0x8400ca9e → 0x3e904580`, `0x8400cace → 0x3e902ac8`, `0x8400cafe → 0x3e904598` (word stores). This shows continued CPU execution if observed, not physical DMA or exclusion of unsampled intervening changes. The independent synthetic test includes no restart. Missing landmarks yield `unknown`.

For comparison, **s5 is a different worker** (`0x8400cb0e`, parked at `0x8400cbbe`): its source asserts post-STOP/GET-zero cursor and descriptor writes and an enqueue-entry witness after restoring the already-started context, with empty-ring and stop-before-start controls. It models other workers' idle evidence and stubs hart ID/printf; it does not establish this old worker's runtime trace or physical quiescence. No s5/s6 harness is invoked by these tests.

## Cold checkpoint observations (s7, aggregate only)

| Wire class | Matched exchanges | Reported envelope coverage |
|---|---:|---|
| legacy-12 | 6 | native-bootstrap (`0x10`: 5; `0x11`: 1) |
| api1-NCS2 | 55 | cold-setup |
| api2-NRQ1 | 270 | rro |
| control-v2 | 8 | DISCOVER 1, BIND 1, STOP 1, STATUS 5 |
| **Total** | **339** | request flags 1; returned flags 7 on 339 |

The 80-byte constructor neighbors are **serial 8** BIND (opcode 1, seq 2), **serial 9** STOP (opcode 2, seq 3), **serial 10** STATUS (opcode 3, seq 4); request/reply epoch labels are 1/1 for these three. Wire 9 in s1 is a serial, not a selector or opcode. s7 reports linked BIND, `physical: false`, and 54 unmodeled non-control rows. None of these counts provides instruction coverage, raw gate state, or proof of the presence **or absence** of retail SET4/GET3 PCs on those rows.
