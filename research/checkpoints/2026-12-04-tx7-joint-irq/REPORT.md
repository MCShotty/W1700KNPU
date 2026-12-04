# TX7: RX loader, pending packet and interrupt routing

The selection remains `r38728-merged-3e2654d3e6-tx7`, Linux 6.18.64,
mt76 r7 and firmware package `20261124_p4-r3`. No firmware bytes,
wire protocol or source lock changed in this checkpoint.

## Pair and loader

The [independent rebuild](REBUILT.json) used the production builder
with the source lock default. All 23 component ELFs, raw CODE,
raw DATA and the manifest matched. The actual checked C loader ran
60 cases and rejected eight mutants. Both mixed cross-revision pairs
failed before copying. Its copied CODE and provisioned DATA exactly
matched the earlier [Linux publication](../2026-12-04-rx-order-pair/PAIR.json),
including the runtime plan and boot identity that distinguish DATA in
device memory from the installable DATA file.

The repeat used a read-only Linux filesystem with writable output only
in tmpfs and a 384 MiB, no-swap service. The normal persistent rebuild
refused the C: free-space reserve. No cache or rollback file was removed.
The [bundle verifier](bundle_contract.py) checks 28 selected files
at both the physical build and logical loader paths, then independently
checks both emitted memory windows.

## Joined owner

Full r7 modules were linked normally and started on the raw Linux loader
publication. No constructor or queue was transplanted, and no executable
ELF was written over the RV32 memory windows. The 301-message constructor
matches r6 after accounting for the two selected input identifiers;
all four native return sites still match. The separate NPU hardware-start
caller also produced the same 38 setup exchanges. The original PCI
caller is still stopped at radio MCU startup: this is not a radio READY.

The first trial, `joint7-a`, reached 339 but failed before its packet
test because the instrumentation manifest was missing. That trial is
not positive packet evidence. Subsequent trial submission seals all
observation modules before publishing the ready marker. The launcher
now checks the actual hardware/packet child result as well as the
outer service exit.

The [accepted joint receipt](JOINT.json), run `joint7-b`, finished all
seven copy-on-write schedules on the same programmed parent, with **no
packet retries**. The 339 raw requests and replies matched the complete
predecessor transcript. All seven standard packet submissions used two
streaming maps, the same 96-byte test frame, real Linux IDR token 8192,
and matching ARM/RV descriptor and payload bytes. The historical local
STOP was refused without a wire transfer. The separate STATUS calls
340/341 retained generation 1, parked mask 0xff, and zero ready, drained,
released and armed fields. The repeated kick on each already-posted
packet attempted neither a provider write nor a direct BAR write.

| Schedule | Distinguishing observation |
|---|---|
| Forced radio reset | Two WFDMA fetch gates closed; reset returned -95, subsequent admission -108. |
| L1 reset work | Local RRO work was joined, repeat work did not perturb the held owner; status -22. |
| BUSY | 101 busy reads; -110, with no token purge. |
| Pending/reasserted IRQ | Both bits were acknowledged; a modeled reassertion survived stop without authorizing reclaim. |
| RX0 handler in flight | The registered ISR paused before taking the spinlock. Stop acknowledged its source but waited until that same ISR returned. |
| RX1 handler in flight | The ISR acknowledged its source and scheduled NAPI before suspension. Stop joined RX0 first, waited for RX1, then completed the RCU service. The scheduled poll did not refill or rearm. |
| First doorbell | Matched active/stopped children resumed the same full native scheduler at the unlocked boundary described below. |

Both first-doorbell children ran the **entire** linked
`mt76_txq_send_burst`. After the real enqueue, the Linux head/queued
were 1/1, provider producer/consumer were 0/0, and the same descriptor,
skb and token were present. The scheduler paused at +0x214 before the
separate kick. With no intervening stop it wrote the producer once and
finished at 1/0. After the locked forced reset it returned one scheduled
frame with **zero producer-write attempts**, still at 0/0. The caller
frame and ownership hashes matched. Both paths called the native
`mt76_dma_kick_queue` and `mt76_npu_tx_kick`; only the active path
called the provider to write the register. The -108 admission result
was separately measured after stop. A returned frame count is not a
TX completion. The emulated kernel supplies one mac80211 dequeue, IRQ
wait/RCU services and DMA mappings; no radio response is invented.

## IRQ routing

The [route receipt](IRQ_ROUTE.json) compares the retail default FIT
device tree and a compiled selected W1700K device tree. Each NPU's
inherited interrupt parent resolves to its three-cell GICv3 controller.
SPI 118 and 119 occupy retail positions 0 and 1, selected positions 9
and 10. The actual linked Linux GICv3 translator returns INTIDs 150
and 151, trigger 4 (level-high). A short OF specifier and a non-OF
three-cell specifier return `-EINVAL` without modifying either output.
All 15 entries in each layout were exercised with the same selected
translator. Using its current indices against the unmodified retail
ordering would instead select INTIDs 145/149; the layouts are not
interchangeable.

The selected provider requests positions 9 through 14 and natively
stores six platform IRQ results. Giving it unrelated Linux virtual IRQ
numbers 701 and 449 produces those registrations with the original two
RX queue cookies and handler. These values and the cold guest's 70/71
are Linux assignments, not device-tree SPI numbers or INTIDs.
In the [retail execution](retail_irq.py), the original stock kernel mapped
both DT resources, requested indices 0 through 5 and wrote all six virtual
IRQs to its own table at offset 40. Its real getter returned those values.
The linked `hostadpt.ko` registration slice registered `rxdone0` and
`rxdone1`, with handler offsets 0x70 and 0x20. The real stock register
setter wrote 0x10000 at 0x30d034 and 0x20000 at 0x30d038, relative
to the second resource at 0x1e900000. The two scheduled native handlers,
with callbacks absent, wrote their respective acknowledgement bits to
0x30d030. Memory mapping, IRQ assignment and dispatch are modeled; the
offsets, values, lookup, register stores and handler identities are not.

The independent [handler smoke tests](SMOKE.json) execute the registered
ARM64 handler on a separate saved CPU context and stack. A pending bit
is not used as a substitute for a running handler. A poll previously
queued by RX1 really runs after its ISR returns. Its native admission and
rearm calls both returned `-ESHUTDOWN`; the budget-one poll returned
zero without a provider access or BAR write. Only NAPI completion is modeled.

No observation above measures what electrically raises the GIC input,
excludes all later bus-master writes, returns a physical TXFREE, or
permits recycling retained DMA. No router contact, FIT installation or
actual-client traffic.

The previous [RX qualification](../2026-12-04-rx-order-pair/PAIR.json)
also reproduced byte-for-byte: 32 ring probes, eight native writers and
36 compiled Linux RX snapshots. All 516 repository tests and 25
linked-image groups passed. The joint audit regenerated SHA-256
`36ba984d0120d04f992dce1842f95eac10c8b3fb743e36b64aa8245b42dc7ad7`.
The historical r5 and r6 qualifications also reproduced byte-for-byte.
Direct OpenAI `gpt-6.2-sol` workers at `max` contributed the pair
alias checks, saved-IRQ schedule, real first-doorbell design, ownership
observations, GIC translator and independent loader review. Incomplete
API calls produced no accepted findings. Results above are local
executions, not model predictions.

## Reproduction

From the repository root, use native WSL storage and the project Python path
(`tools:tests:tests/npu:.local/npu-reset/python-lib`). Run `irq_route.py`
and `smoke.py` in this checkpoint. Run `ram_pair.py` under a no-swap
384 MiB user service with a CPU cap. The ordinary release builder and
its persistent-drive free-space guards are unchanged.

For the joined boot, use the [hardware launcher](../2026-12-04-npu-hw-start/launch.py)
with `run joint7-b --single-extended --tx7` (choose a fresh label).
Submit `submit joint7-b --number 1 --profile packet-scan` from a second
process. Submission seals the code for every packet schedule. Use
`qualify_joint.py joint7-b` only after the actual guest exits. The raw
logs, binaries and direct OpenAI provider receipts stay in private
scratch; only small reproducible summaries belong in this directory.
