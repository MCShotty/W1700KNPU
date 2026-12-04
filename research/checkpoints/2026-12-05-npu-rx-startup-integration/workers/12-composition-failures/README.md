# Offline RX setup: branch evidence across the W18/startup relink

There are two different experiments. **Standalone** executes the RX body from each checked view, with identical modeled gearbox inputs to the four helpers. **Reset** starts each checked view using the actual s7 offline boot driver; it does not call RX itself or substitute its helper returns. A reset can agree and still have no evidence about the refusal branch. The proposal contains code and tests, not new execution receipts.

## Assertions and comparison

- In standalone, both bodies must return with `a0 == 0`, restore RV32 callee-saved state, and request exactly 2,048 IDs, even for a fully refused ring. `0xffffffff` at the **allocator's resume**, not `a0` at RX exit, decides refusal. Each refusal increments `0x3e9046d4` modulo 2^32 and invokes `0x840048f4(0x8401bc24, -1, ring_local_index)`. There must be no caller descriptor access or filled increment on that path.
- An issued slot reads the current pool, old descriptor `+4`, and filled count; stores packet at `+8`, increments `0x3e9046dc`, then stores the masked header at `+4`. Verify *all* descriptor bytes and both guard pages independently of the trace, including the entire descriptor on refusal. Some dirty refused slots already look issued; that is intentional.
- Check exact 32-bit apertures, masks, full saved bases and their reloads. Both ring configurations precede the pool poll. Three actual `delay(100)` calls with an explicit synthetic pool-provision event on the third call exercise polling from zero without any IRQ. Neither ring starts allocating before the pool read is nonzero. Check each `1023, 0` index pair *after* its ring's attempts (even all refused), and the final `0x1fb50a04 |= 4` *after both*. This is CPU order, not DMA visibility or retirement.
- The W19 cases use the exact s4 fixtures (including guards, seeds, return schedule and format) for all issued, first, end of first, start of second, last, and refusals `[0,1028,2047]` with wrapping counters. Require the s5 counts, event fingerprint, final counter values and three area fingerprints against **each** caller, not merely agreement between newly generated traces. The baseline is the measured isolated W19 result, not a W19 reset. Extra cases cover distinct dirty counter seeds, delayed pool plus the two wraps, an entirely refused second ring, and all refused. These do not pretend to have W19 observations.
- In reset, keep the checked-view identities, s7 pre/park samples and gate edge separate from replay and conclusions. The paired RX window, if reached, needs the actual declared call instruction, entry/link, both slot traversals and return. Scope is hart 0 before the guarded s7 boundary; the inherited checked reference, L2 split, all-eight-parked samples and zero after-gate hits are required. An all-issued, already-ready call explicitly leaves refusal and wait unobserved. Both absent from a *sealed* boot window is `not-reached-in-either-window` (no agreement claim about caller effects); one-sided reach or a partial/ambiguous invocation fails qualification. Neither reset outcome substitutes for controlled refusal cases.

## Run locally

Use the scoped offline checkout, Python 3.10+, the project's local Unicorn with RV32 support, and the existing s6/s7 toolchain/cache/sandbox. Do not use network, hardware, or the checkpoint scripts' `--write` options. Place these proposal files in a new private directory **alongside** the checkpoint directories, e.g. `$ROOT/research/checkpoints/rx-failure-private`. Then:

```sh
cd "$ROOT"
WORK="$PWD/research/checkpoints/rx-failure-private"
LEAF="$PWD/research/checkpoints/2026-12-05-cold-init-leaves"
W19="$PWD/research/checkpoints/2026-12-05-npu-startup-workers/RX_SETUP.json"
python3 -B -m unittest discover -s "$WORK" -p test_rx.py -v
python3 -B "$LEAF/leaf_pair.py" --export "$WORK/w18-views"
cp "$WORK/rx-local.example.json" "$WORK/rx-local.json"
```

Use the **existing approved local startup checked-loader export** for `startup_view` (its `CODE` and loader runtime `DATA` beneath `WORK`, not raw DATA). Fill the template from the reviewed relink ledger and checked loader row, analogous to s6 `build` and `loader.rows`: `code,raw_data` are raw pair identities; `copied,runtime_data` are whole-file allowlist pins of the two loader outputs. `rx` is the exact linked RX symbol address/byte extent. `rx_call_pc` is the proven retargeted instruction PC shared by the two views (the JAL or **JALR** PC, not AUIPC). The placeholders intentionally do not run. The W18 side comes from s6 `PAIR.json` and `w18-views/{selected,leaves}`; it must identify the s1 parent. Do not hash an unreviewed input and use that as an approval pin. There is no child build or layout receipt in s1–s7; this runner consumes, not manufactures or qualifies, that provenance. No fixed candidate RX PC is assumed. One direct JAL or AUIPC/JALR edge within the preserved W18 overlay and the preserved tables observer split are supported. Unsupported layouts fail rather than being guessed.

```sh
OUT=$(mktemp -d)
python3 -B "$WORK/rx_cpu.py" standalone --local "$WORK/rx-local.json" \
  --w19-archive "$W19" --captures "$OUT/caller-tapes" > "$OUT/standalone.json"
python3 -B "$WORK/rx_cpu.py" replay "$OUT/caller-tapes/delayed-pool-and-wrap.startup.json" \
  --case delayed-pool-and-wrap > "$OUT/delayed-replay.json"
python3 -B "$WORK/rx_reset.py" > "$OUT/actual-reset.json"
```

`--w19-archive` checks the frozen projection against the actual local s5 JSON. The runner does not need W19 firmware: optionally `--w19-code PATH` also reruns the six cases if the exact already-local W19 selected view is present, pinned to s5. The reset command enters the existing project's s7 sandbox; do not invoke `--inner` as an alternative to it. A missing dependency, image binding, unsupported boot observer interface, or failure to reach the required guarded boot boundary is not a test pass. To save reset tapes as well as compact replay summaries, set `include_reset_tapes` to `true` if the sandbox receipt transport allows larger results; a `tapes.startup` or `tapes.w18` object can be saved as JSON and replayed **without** `--case`. Standalone captures are intended for offline local analysis and contain no CODE, DATA or ELF payloads.

## Replay API

```python
import json
from rx_replay import CASES, EvidenceError, replay

with open('delayed-pool-and-wrap.startup.json') as f:
    tape = json.load(f)['tape']
r = replay(tape, CASES['delayed-pool-and-wrap'])
refused = [(s.ring_index, s.allocation_seq, s.diagnostic_seq)
           for s in r.slots if s.id == 0xffffffff]
```

`Replay` exposes ring-local causality, publication ordinals, modulo-counter evidence, wait calls and the s4-compatible ordered effect projection. Envelope events are `[seq,hart,tag,...]`: optional reset `site(pc,target,link)`, `rx-in(pc,link,sp)`, `helper-in(target,link,args)`, `helper-out(target,resume,a0)`, caller `r/w(addr,size,value)`, explicit standalone `provide(addr,value)`, `rx-out(pc,a0,sp)`. `closed` means the collector saw the declared end boundary. Replay cannot authenticate an arbitrary tape or recover an unrecorded return. `EvidenceError.kind` distinguishes absent, ambiguous, unsupported and mismatching evidence. `--slots` exposes the mapping from CLI. Replaying a tape validates order and causality; it does not remeasure the separate `after` snapshots or make a snapshot-only capture sufficient.

## Limits

Boot uses the s7 collector's emulator and mapped-read semantics. Helper internals and private stack traffic are not attributed to the RX caller; broad allocator/stats behavior and concurrent writers are not validated by this trace. Standalone waits are bounded and replies synthetic. Reset adapters, dependency compatibility, and tests are unverified here. The unit fixtures check s5 projection, missing returns, competing/duplicate boundaries and links, wrong widths, late/early effects, wrong ring-local diagnostic, absent pool provisioning, and regression despite a matching final snapshot. They are not observations. No qualification of all six functions, both RX fences, placement, loader policy, physical fences, external ingress, IRQ delivery, retirement, token reclamation, or release is claimed. No production files are modified.
