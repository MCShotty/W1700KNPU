# Selected GDMA retirement evidence (offline)

With Python 3.10+ in this directory:

```
python -m unittest -v test_gdma_retirement
```

No dependencies, device access, or runtime firmware integration. The tests are
synthetic contract examples; no tests, firmware, or devices were executed for
this proposal. `gdma_retirement.check(...)` consumes immutable observations and
returns two diagnostic findings. It exposes no operation to publish, mark
READY, acknowledge a barrier, release/reuse storage, or restart anything.

## Scope and source evidence

- **s7:3–5** selects `r38728-merged-3e2654d3e6-tx7`. **s6:33–49,226–250**
  shows the staged RX consumer on hart 3 and a channel-3 GDMA model. It checks
  distinct programmed source/destination/fragment length and destination bytes
  before source return, with an early-DONE cut. This is a model of the device,
  not a physical completion trace. **s6:19,174–182,207–210** tracks an upstream
  indication generation, not a GDMA device generation.
- **s1:3–66, s2:15–20** give the guarded protocol used here. Hart 2/channel 1
  and hart 3/channel 0 are valid in the generic helper but **not** alternative
  producers for this selected path. The concrete scope is a nonempty staged
  payload fragment; no positive payload evidence is inferred for a zero-length
  operation, even though **s5:206–220** tests zero in the generic helper.
- **s5:167–202,240–310,396–419,501–502** distinguishes early DONE, timeout,
  late modeled completion with ownership retained, and an admitted copy that
  can finish after a new STOP request without acknowledging that stop. The
  modeled barrier drain inputs there do not witness a drain on the board.
- **s3:41–55,63–117,119–164; s4:6–36** distinguish parked workers, independent
  domain witnesses, reclaimable, prepared, released, refreshed, and armed.
  **s7:42–51,107–117** reports software STATUS, not a device-generation sample
  or exclusion of later bus-master writes. There is no basis in these inputs
  for a positive generation-scoped hardware finding. Missing facts are unknown.

## Minimum input contract for this checker

All sequences are observation order in a common causally ordered capture for
one boot, not unsynchronized CPU/device wall-clock labels. Preserve ancestry,
actual actor, and qualified source of each observation. An origin and a `ref`
name the kind and location of evidence already vetted by the caller; populating
these fields does not authenticate it, create a measurement, or turn a model
into hardware. In particular this is not a parser for an untrusted log or a
construction of a device sampling agent. Do not order ambiguous samples by
sorting them or fill gaps using knowledge of what the code *should* do.

1. **Lease and bytes.** `Copy(Lease(...), source, destination, length)` binds
   the actual admitted boot identity (not a firmware filename), owning run
   epoch, executing hart, controller/channel, and a nonce unique for the
   admission within that scope. The lease must identify custody of both the
   source and destination. A staging slot, buffer ID, ring index or device
   ticket alone is not a lease. Addresses are exact programmed 32-bit GDMA
   operands, with a non-wrapping byte range and positive 16-bit length. The
   module never guesses a physical alias by stripping high bits.
2. **Ordered guard.** `GuardTrace` is the lossless projection of the *actual*
   guarded invocation from the first pre-idle sample, with owner serialization
   and IRQ gating evidenced (including no external reprogramming/interference
   on the selected channel and its DONE bit). `through` bounds the evidence
   cut while this same lease is still held; include all relevant records for
   that lease. Use real 32-bit reads/writes and executed `fence iorw,iorw`, in
   s1 order: pre-idle; fence/W1C(selected bit)/fence/clear readback; fence;
   program source and destination; fence/launch/fence; poll `DONE` then sample
   `ENABLE` for the selected bit; fence/W1C(selected bit)/fence/clear readback.
   Unrelated DONE bits do not count or get cleared. A timeout event is an
   observed return, not a duration threshold or an inferred device event.
3. **Real transaction attribution.** `Latch` must come from a device-side
   observation of the actually latched triple and bus master, joined to the
   specific CPU launch and lease. Its device generation is distinct from boot
   identity and the barrier epoch. `generation_window` additionally attests
   unambiguous continuous device-generation observation across the samples
   used (successful pre-idle to busy sample, or through ACK). If tags can wrap
   or resets/reassignment cannot be tracked, the observer cannot fill this in
   from CPU state: use `None` for an unavailable generation or window. A
   unique transaction ticket is scoped to the observed writer generation; a
   raw reused queue ID is not sufficient. Compare the full binding at both
   ends. Duplicate qualified latches or completions for one lease are conflicts,
   not extra credits. Rechecking the same batch is idempotent, not a replay
   ledger across calls.
4. **Copy visibility.** `Visibility` is an independently attributable
   observation that this transaction's reads/writes are accounted for and its
   writes are visible over the complete destination span in `HOST_VIEW` (the
   actual downstream host payload view, correlated by the observer). The
   evidence cut is after the matched idle, fence and ACK readback but within
   the same lease. The actual last write can have happened before that cut.
   Supply SHA-256 over the exact source bytes read and visible destination
   bytes, not padding, metadata, sentinels or an unrelated CPU cache snapshot.
   Matching bytes alone, another DMA master's write, or CPU return/READY is
   not transaction attribution. A subsequent unrelated write does not undo
   a historical sample, nor does a historical sample prove exclusive custody
   or data persistence.
5. **Physical quiescence is a separate input.** `StopCut` names this boot,
   the *requested stop* epoch (which need not equal the copy's run epoch),
   the retained ranges, and a common cut. Supply a qualified platform
   `Inventory` that covers all writer **generations** that can still access
   either range, including bus aliases and retained pre-stop work. Do not
   derive an inventory from the list of available receipts or the selected
   channel list. Each member needs a separate `PhysicalWitness` at that
   same scope/cut: a real submission/rearm closure held continuously through
   the cut (with relevant CPU and device submitters excluded); then physical
   absence of queued or outstanding engine work; then confirmation that
   posted transactions have reached memory/consumer visibility with no
   surviving writes in the relevant fabric/bridges. The marks must refer to
   the platform mechanism and actual observations of these conditions. A CPU
   fence, channel ENABLE clear, W1C, parked mask, elapsed time or successful
   copy is not any such mechanism. This module does not supply or exercise
   one. Even the positive result covers only those ranges at that cut, not
   the rest of a DMA domain or a future interval after rearm.

## Interpreting the findings

`check(copy, guard, latches=(latch,), visibility=(visible,))` can report
`IN_FLIGHT` **at a sample** if the matching launch generation is observed
and DONE is set while ENABLE is still set. A prefix with no such observation
is not proof that the device is still moving bytes. `COMPLETED` requires the
entire matched guard and qualified attributed visibility. If device generation
cannot be bound at the necessary observations, the copy is `UNKNOWN` with
`device_generation_unknown`. An observed timeout stays unresolved even with
late visibility in the same evidence set; it never rehabilitates a failed
call or changes the existing retained-owner/fault-path behavior.

Add `stop=...`, `inventory=...`, `witnesses=(...)` only for independently
qualified platform data. No normal copy path, timeout or CPU-only trace can
upgrade the physical finding. Independent evidence can match a stop cut even
if the copy result is unresolved; neither finding is a barrier drain record or
usable as a READY or reclamation decision. Calibration of instruments, physical
address alias coverage, completeness of the platform inventory, and existence
of a suitable platform witness must be established outside this module. The
radio TXFREE token decoder and its ownership protocol are out of scope.
