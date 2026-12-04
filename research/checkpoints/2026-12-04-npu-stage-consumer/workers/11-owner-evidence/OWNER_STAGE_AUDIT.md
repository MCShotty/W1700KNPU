# Selected owner stage evidence audit

Run with Python 3, pointing at the existing files (no imports from the capture stack):

```sh
python3 -B verify_owner_stage.py OWNER_STAGE.json OWNER.json READER_BOOT.json HART6.json
python3 -B test_owner_stage.py OWNER.json READER_BOOT.json HART6.json
```

For transcript verification, append `--wire /path/to/proof/trial-01/wire.json --require-wire` to the verifier command (`--wire` alone for the tests). Use original file bytes, not reserialized JSON. Without `--wire`, the verifier binds the selected wire digest but reports **zero** independently checked transcript rows. Exit 0 means the supplied evidence is consistent at the reported level; exit 1 reports the first conflicting field or phase. Tests exercise a synthetic stage receipt, not a replay or a replacement capture.

**Reading the report.** `N.before` is the first sample of callback N; a change there is relative to `(N-1).after`. `N.after` is the sample after callback N. Sparse changes reconstruct both sides of all 339 callbacks and must agree with both sides of the seven explicit anchors. The selected owner independently constrains the FIFO and stats pointers at every boundary, including their installation at `305.after`. `after_339_to_terminal` is separate: `capture_stage.py` takes a fresh terminal sample, so a delta there is not attributed to command 339. The selected pointer bindings and zero admission still apply there.

- **Configured, not serving.** The owner ledger separates the RAM FIFO/stats and indication ring from the posted indication/acknowledgement addresses. Address or reply flags are not IRQ delivery. The cold reader's HART6 trace corroborates a park write, not admission. It is not the same session or image as the selected owner.
- **Gates and queue state.** First sampled passes are values, not PC coverage; a passing native predicate does not release a parked hart. The cursor and halfword budget deltas are separate from FIFO-owned bits and counter deltas. There is no independent raw FIFO image to hash. Neither cursor equality nor configure/clear counters by themselves demonstrate enqueue, publication or disposal.
- **No stronger claim.** Parked words and zero drain/admission describe the observed receipt scope. Do not use this report as evidence of READY being asserted, drain completion, IRQ absence or delivery, or behavior on a device. A coherently forged stage-only value with no independent anchor cannot be detected by these files alone.

Evidence basis: s4 (schema and terminal sampling), s5–s6 (selected receipts/owner ledger), s7–s8 (cold park and original boot receipt), s1–s3 (native widths, predicates and ring behavior). No execution or test pass is asserted.
