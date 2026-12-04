# Actual-reset RX ownership projection

`reset_ownership.verify(events, sites)` consumes one ordered iterable of mappings. `Capture(sites)` is an optional recorder for a live coordinator observer. No external dependencies; synthetic unit tests: `python3 -m unittest -v test_reset_ownership`. No emulator or image is needed for the tests.

## Observe one checked reset

Use the checked candidate's actual entry PCs for `Sites(id_ctor, lookup, rx, allocator_body, wait)`. The original IDs are `0x8400a3bc`, `0x8400fab2`, and `0x84009fc8` (s1); the first three arguments name the **executed** bodies, not necessarily those original PCs. `allocator_body` is the linked source entry under the selected detour, not merely a hook at the native `0x84004c16` detour. Do not substitute returns. The selected `0x84005200` getter and `0x8400e37a` → `0x84047000` gate edge are fixed. Get `wait` from the same checked `h.raw_cold_ring_gate` mapping as s2:54-60, not from the synthetic tests. This is a path comparison with W18, not an image hash qualification. Leave loader verification and unchanged bodies, detours and RX fences to the existing coordinator checks (s1, s2).

- **Instruction boundaries:** `phase`, `hart`, `function` (actual body entry PC), `address` (observed instruction PC), `a0`, `sp`, `ra` (guest u32). `reset` starts at the observed coordinator reset PC; `enter`/`return` delimit tracked calls. At return, observe the caller PC and the live registers there; never copy entry registers into a return record. `gate_call` belongs to the wrapper; `wait` belongs to the gate. Also watch `0x8400e37e` and `0x8400e38a` for forbidden execution through the end of this capture (s7:4237-4274).
- **Bus observations:** `phase` is `read` or `write`; `hart`, `function` (RX body), `address`, `width` in bytes, and the observed integer `value`. Optional guest registers may be omitted. Optional `ring` (0 or 1) and `slot` (0–1023) are cross-checked when present; they are not needed to generate evidence. Supply the ordered RX-body bus projection (config, base and bank config, pool readiness reads, anchor stores/reloads, per-attempt pool/control/count reads and writes, publication, enable); no setup writes, nested-allocator internals, stack accesses, delay or diagnostic call records. Reads need actual little-endian sampled values; a hook's placeholder read value is not evidence.
- **Park:** `phase='sample'`, `parked` (eight observed bits) and `admission` (s2/s3 scalar). Capture after the natural wait boundary in the same run. One all-parked, zero-admission sample is required. Earlier post-wait samples with not-yet-parked harts are allowed; a regression after all parked is not. A park sample from a prior JSON receipt cannot stand in for this observation.

### Thin adapter

Create one `Capture` per instrumentation window. In the existing observer use these callbacks with measured arguments:

```python
# gate_pc, wait_pc = h.raw_cold_ring_gate; verify gate_pc == 0x84047000 upstream
trace = Capture(sites)
# At the original hart-0 reset boundary, not on later calls to the same PC:
trace.reset(hart, pc, a0, sp, ra)
# At code callbacks, including live return-link PCs:
trace.code(hart, pc, a0, sp, ra)
# In a bus callback, after classifying the current guest PC as in the RX body:
if watched_memory(address, width, trace.ring_base):
    trace.memory(hart, sites.rx, phase, address, width, value)
# Inline after the same-run wait boundary, at the observer's sampling sites:
trace.park_sample(sample)  # the s3 parked/admission mapping
# After the last observer sample and with hook coverage checked:
report = trace.finish()
```

`code` accepts ordinary PC callbacks and pairs watched calls using the entry link. If using only narrow hooks, also subscribe to their caller return PCs from the manifest or saved `ra`. If the emulator stops immediately *before* the wait instruction, pass the observed stopped PC and live registers as the wait boundary. Forward all RX accesses overlapping the watched ranges, not only stores that already look correct. The ranges in `watched_memory` are for the already identified RX body; the coordinator gets that address extent from the linked image's verified map. Do not join separately collected streams or reorder records. `Capture.finish()` seals the recorder. The core API needs no sequence number, run token, claimed outcome, assumed arena, or expected-refusal list.

## Read the report

`healthy` requires the paired ID return, returns for lookup selectors 3 and 4, 2048 paired source allocator returns and 1024/1024 installed and published slots, RX enable/zero return, then the natural gate/park observations. Lookups are matched but not pinned to an unevidenced 3/4 ordering or return value. The descriptor arena is the getter's observed `a0`. Pointer/length words are computed from the actual allocation ID, fresh pool read and saved control word; duplicate IDs and overlapping encoded 2 KiB windows are rejected. Both count/index stores are required per bank; a `1023` publication count is not evidence of 1024 successfully initialized slots on its own. Counts are checked as observed read/modify/write pairs, not against a guessed reset snapshot.

`refused` is a complete gate/park path with actual `0xffffffff` returns and corresponding holes, not full ownership. `partial` identifies a valid prefix and the next required observation; `posted` is `None` on any bank whose count/index pair is unobserved, even if descriptors were installed. Wrong order, values, frames, hart, or gate linkage raise `TraceError` at a row. These are checks of the captured projection. Raw records with indistinguishable values cannot prove their own run provenance.

`packet_execution` is independent of ownership. Leave `Sites.packet_entries` empty for `not-monitored`. Only set it to actual guest entry PCs for which the coordinator installed hooks over the full capture on all harts; then zero hits means `no-watched-entry-hit` in that window, not absence of all packet or device activity. Hits are reported as `observed` without crediting or consuming ownership. s3 and s7 supply path anchors, not packet-hook coverage for this run. There is no claim about physical ingress, IRQ delivery, DMA consumption, draining, release or reuse.
