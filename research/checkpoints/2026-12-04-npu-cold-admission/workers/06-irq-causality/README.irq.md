# IRQ causal join: offline validation

Keep `irq_join.py`, `irq_receipts.py` and `test_irq_join.py` together. Run the
stdlib tests with `python3 /path/to/proposal/test_irq_join.py -v`. The synthetic
unit tests do not need a checkout. Set `IRQ_RECEIPTS_ROOT` to require the
original archive tests from a given checkout; otherwise the tests look for the
archives from the working directory and proposal ancestors, and skip just the
archive class if not found.

From the repository root, audit the actual archived JSON directly:

```sh
python3 /path/to/proposal/irq_receipts.py \
  --route research/checkpoints/2026-12-04-tx7-joint-irq/IRQ_ROUTE.json \
  --joint research/checkpoints/2026-12-04-tx7-joint-irq/JOINT.json \
  --primary research/checkpoints/2026-12-04-primary-rx-workers/PRIMARY_ORDER.json
```

Exit 0 means the supplied slices fit the audit profile. The CLI reports hashes
of the input bytes by source ID, not authentication or proof of delivery:

- **s4**: DT translation and callback-free, scheduled stock handler work.
  SPI, GIC INTID and guest vIRQ are different identifiers. The write log is
  page-relative; it has no observed status-latch transition.
- **s5**: Selected guest scheduling and modeled regmap state. `held0` reached
  RX0 before the lock and the **stop path** acknowledged it; `held1` recorded a
  scheduled RX1 handler ack and NAPI enqueue. `irq` logged stop-path W1C and a
  modeled reassertion without a handler window. Only the active TX trial logs
  a provider write. It and the stopped trial are siblings, not an RX writer
  and latch in one capture.
- **s6**: Static instruction/continuation evidence. `c.sw` at `0x8400f60c`
  encodes two instruction bytes and a four-byte access using an encoded base
  register plus displacement. It supplies no effective address or event.

`irq_join.check_join(sample)` (also `python3 irq_join.py sample.json`) accepts
`writer-latch-v1` by default. Its match stops at the latch, even for a declared
`device-trace` label. An explicit `schema: "irq-chain-v1"` opts into the
**test-only** chain illustrated in `chain_fixture` in `test_irq_join.py`. Each
record identifies the capture, device, owner, reset epoch, generation, RX source,
and descriptor ID and digest. The records must bind the exact sequence
references and declare a producer-caused latch and device-line dispatch within
the fixture. Accesses are four bytes. Mask and CPU state are required at the
latch; the shared status cannot change between latch, handler read and ack in
this isolated profile. The ack must be the handler's one-bit W1C, preserving
other bits. Missing state is not zero and a retention comparison is not a link.

Labels and sequence references are checked for consistency, not independently
verified. Generation checks compare records inside the sample, not against a
live clock or device. Neither profile drives hardware, establishes physical
delivery, or turns these archives into a same-device causal capture.
