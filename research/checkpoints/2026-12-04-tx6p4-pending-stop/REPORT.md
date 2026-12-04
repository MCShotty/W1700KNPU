# Pending TX shutdown, CPU publishers and RV32 RX ordering

**Selected:** OpenWrt `r38728-merged-3e2654d3e6-tx6p5`, Linux 6.18.64,
mt76 r7, source lock `87bbd3400c39e197335bd367ee540cd1cdc37e1a8a0819d70926ba0b672b05ce`.
**Not selected:** the RV32 RX two-fence candidate below. No router was contacted.

## Full r6 pending owner

The [complete predecessor cohort](PENDING.json) started from NPU reset and
the selected r6 PCI driver, not a captured mailbox injected into a newer
module. Its original constructor completed 301 messages. Another 38 native
hardware commands matched the earlier full wire transcript byte-for-byte.
The checked RAM scanner, actual PCI store/readbacks, ring table and six RRO
credits matched; both IRQ lines 70/71 were armed. Duplicate RRO start did not
post any generic Linux buffers. The original radio PCI frame stayed at MCU
init. Completion of this NPU caller is not radio firmware READY.

Four copy-on-write children separately posted the same synthetic 96-byte TX1
frame, kernel IDR token 8192, two streaming maps, producer 1 / consumer 0.
ARM and RV views of the descriptor and payload matched. A legacy STOP was
rejected locally without a new transaction. Native V2 STATUS 340/341,
sequences 334/335, echoed the same session, generation 1 and capabilities
`0x27`; all eight workers were parked, none ready/drained/released/armed.

| Child | Measured shutdown | Packet result |
|---|---|---|
| Forced reset under the device mutex | Both WFDMA fetch gates cleared; HIF idle; `-EOPNOTSUPP` | IDR and maps retained |
| L1 STOP_DMA worker | Local RRO close/join, NAPI stop and both fetch gates; `-EINVAL`; repeat had no effect | Same pending owner |
| HIF kept BUSY by fixture | 101 busy reads and 101 modeled delays; `-ETIMEDOUT` | Same pending owner |
| Two pending IRQ bits | Both CPU lines masked, status read, both W1C writes executed; the fixture reasserted bit 16 after the second ACK | Same owner, pending bit, no drain |

All four denied subsequent host I/O with `-ESHUTDOWN`. The fixture supplies
the L1 event, initial BUSY or pending bits and late reassertion; it does not
claim the device generated them. The first diagnostic child failed due to a
Python service binding; its unchanged parent and failure are retained in
the receipt. One pinned correction then passed every branch.

## Selected host fix

The scheduler drops its queue lock between enqueue and its final kick.
With the actual linked 17-instruction scheduler tail, an already-enqueued
head projected onto a real PCI-created queue, and normal host stop, r6 still
wrote the provider producer register on both dispatches. The independent
packet run above is what establishes the lifetime of an actual submitted skb.

The [907 patch](../../../firmware/overlay/openwrt/package/kernel/mt76/patches/907-w1700k-join-checked-npu-publishers.patch)
holds an RCU read section across checked data enqueue, not just across the
doorbell: firmware may poll the descriptor owner. The final checked kick
revalidates admission and orders descriptor writes and the register write
under the IRQ lock. A provider error can occur before or after a visible
write; one sticky fault suppresses later attempts and preserves the token.
Stop closes admission under the lock, releases it, joins only registered
CPU IRQs, then waits for earlier RCU readers. These waits are in the existing
device-mutex lifetime, not inside an IRQ spinlock. This joins CPUs, not NPU
or PCIe masters. See the [Linux IRQ](https://docs.kernel.org/core-api/genericirq.html)
and [RCU](https://docs.kernel.org/RCU/whatisRCU.html) interfaces.

* [Native split kick](KICKS.json): 6 r6 controls and 11 r7 cases including
  provider loss, two write outcomes, mask error, partial registration,
  unmarked queue and ordinary WM direct BAR.
* [Native enqueues](ENQUEUES.json): 12 old/new comparisons at ring wrap on
  both TX groups. Nonzero checked token partition, ordinary and MAC TXP,
  33 to 7,935 bytes, coherent and streaming paths; complete descriptor
  hashes, metadata, mapping span, token and resulting head matched.
  This independent host fixture models IDR and DMA services.
* [Concurrency](JOINS.json): seven real production C functions against
  explicit pthread models for kernel joins and queue bodies. Three
  interleavings repeated eight times, six deliberately broken variants
  rejected. This is not Linux scheduler or hardware timing.
* [Package and source](TX6P5.json): only `dma.o` and `npu.o` changed;
  15 other linked objects matched. Full core and unsigned APK reproduced,
  unchanged installed radio/connac and dependencies; 121 OpenWrt paths,
  five LuCI paths, five feeds, 31 component installs and exact defconfig.
  A [separate disabled build](NPU_OFF.json) compiled the real DMA object
  with both NPU defines removed: unchanged 48 undefined symbols, none NPU.

## RV32 host receive producer

[Native index trace](RX_PUBLICATION.json): the selected 500-byte routine at
`0x8400f8be` matches the stock image and pinned Ghidra export. In 32
executions across RX0/RX1, indices 0/37/510/511 and cached/reloaded bases,
the occupancy check uses slot `(head + 2) % 512`. If occupied it writes
`(head - 1) % 512`, then `head`, to `0x1ec0d188` or `0x1ec0d198` and
returns -1. Neither descriptor nor final index changes. The available-slot
controls reached the original writer. No direct status/ack access was
observed in this function; whether these writes signal an IRQ is separate.

[Selected writer](RX_COPY.json): eight native continuations on both rings,
including wrap, drove the installed hart-3/channel-3 copy guard against a
modeled controller. On early DONE with ENABLE still set the payload, owner
and cursor did not change. Resuming the same invocation copied 96 bytes and
acknowledged completion before metadata offsets 8 and 4, owner offset 0,
and finally the producer register were written. The stock writer emits no
explicit fence between those last four publications. Linux checks the owner
and executes `dma_rmb()` before consuming metadata in `mt76_npu_dequeue`.

The [experimental RV32 implementation](rx_publish_order.S) moves two
original compressed instructions at `0x8400f5fe` to an unused, verified
16-byte span after the ring-order component. It puts `fence iorw,iorw`
before and after the ownership store. It runs only on private in-memory
variants; the selected file, CODE/DATA, manifest and source lock do not
carry it. [Native A/B and herd7](RX_ORDER.json) compare 32 normal cases
across four masks, plus eight paired congestion controls. Final registers,
descriptor bytes, payload, cursor, copy and acknowledgement agree. In
the R/W projection, without either fence both stale observations are
allowed; each single fence excludes only its corresponding stale read;
both together exclude both. Fresh reads remain possible in every case.
The model treats the cursor as memory, not an actual PCIe register.
[RISC-V FENCE semantics](https://docs.riscv.org/reference/isa/unpriv/rv32.html)
do not establish cache coherence or the timing of an external IRQ signal.

## Reproduction and next gate

All 502 repository regressions passed. Eight deterministic replays produced
byte-identical receipts: the preceding r5 audit, the full r6 audit, coupled
enqueues, split kicks, CPU joins, RX producer, RX copy and fence/litmus cases.

Use the protected local predecessor artifacts, selected modules and pinned
toolchains. No firmware, kernel module, packet capture or backup is included
in this checkpoint. From this directory on the configured WSL host:

* `qualify_run.py hold-a` rechecks the original run, predecessor wires,
  per-child source pins, parent fingerprints, packet/IRQ evidence and STATUS.
  A fresh non-overwriting label uses the hardware-start launcher's
  `run --single-extended --tx6p4`, then `submit --number 1 --profile packet-scan`.
* `build_core.py build publish-core-<label>`, `kick_cases.py suite`,
  `enqueue_cases.py`, `join_cases.py`, and `build_core.py off publish-off-<label>`
  cover the selected change. `select_core.py` packages and audits the export.
* `rx_publication.py`, `rx_copy.py` and `rx_order.py` reproduce the firmware
  evidence from hashes. The last uses the pinned herd7 RISC-V model and two
  independent links of the sidecar.

Next bind the RV change into a reproducible, separately qualified image
pair and exercise r7 with a pending packet on the complete cold owner.
Trace the SoC interrupt source and generation-matched outstanding writers
before proposing any device drain acknowledgement. No physical TXFREE,
board boot, full FIT, or real-client result follows from this checkpoint.
