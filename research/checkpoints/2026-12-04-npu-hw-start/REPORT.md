# TX6p2: Cold Hardware Setup On The Constructed NPU Owner

**Scope.** Native AArch64 mt76/mt7996/provider code and checked RV32
firmware, on the paired MT7996 V3 model. This follows the
[independent RRO constructor](../2026-12-04-rro-constructor/REPORT.md).
The original PCI call remains at radio MCU entry. Nothing here indicates
radio firmware readiness, an on-air packet, physical DMA retirement, a
safe buffer release or a booted current FIT. Source lock `644bab4d`,
Linux 6.18.64, core r4. No device, flash or firmware image was changed.

**Verified boundary:** 334 acknowledged messages, including 33 of the 38
cold hardware-start transactions. The two final trials reproduce the
same wire bytes through TXDONE and event-PCI binding. With managed
capture present, the driver issues 335 (selector 0, BAR +0xd4580). The
final service reached its 25-minute limit while that request was
outstanding. There is no response, qualified PCI credit store, return
from hardware init, IRQ arm, Linux RX refill or data-packet handoff in
that run. The packet exercise is a gated test, not a passing traffic
result. All 475 repository regressions passed.

## What The Host Owns

The actual secondary PHY registration publishes a retained band-1 PHY
before calling the EEPROM capability parser. It has no TX queue at that
point. A separate unit uses the original PHY allocation/publication and
queue-selection blocks without supplying an EEPROM reply or registering
a PHY. Recompiling the selected full radio object reproduced all five
allocated sections and 263 normalized relocations. Two independent builds
of the queue unit were byte-identical.

Band 1 allocates one 512-entry, 208-byte-stride TX1 ring at BAR +0xd4420.
Band 2 shares its five TX queue pointers. TX0 is a different 1,024-entry
owner at BAR +0xd8450. The retained queue count is 21, occupying 2,698
of the 4,096 coherent pages. No radio traffic is required for these
observations.

The normal `mt7996_npu_hw_init` path revalidates the six existing TX
buffers. GETs return eight device descriptor bases in this order: RRO0,
RRO2, MSDU0/1/2, indication, TX1, TX0. The selected driver writes the
returned values before proceeding; the final eight-register readback
is gated on hardware-init return and was not reached. Those are not the retained Linux
descriptor allocations. Six TX buffer SETs use addresses from the actual
RRO OPEN, followed by binding the RX event ring. The TXDONE constructor
finishes 25,606 stores and 512 ID claims. These IDs initialize the firmware's
tracking tables; none is evidence of an skb completion.

## Platform Dependency

An earlier joint run completed message 334, then stopped in the **ARM**
provider, before issuing the first PCIe-tail command. At
`airoha_npu_wlan_cold_command+0x288`, the selected module stores through
the managed lease-capture pointer. The predecessor's already-published
provider fixture did not model this field. This was not an NPU refusal.

The selected platform probe requests 1,472 bytes for its private object
and 2,320 bytes for its lifetime snapshot. The latter is ordinary managed
`kmalloc`, not zeroed memory. The selected prologue separately reproduced
the pointer store at private offset 1,296 and returned `-ENOMEM` for either
allocation failure. On the fresh joined case, the same native allocation
block runs on the seeded provider before PCI start; its scratch starts
with a nonzero pattern. This corrects the emulation input and does not
claim a complete platform-device probe.

## Initial RX Credits

The [native PCIe-tail recipe](../../../firmware/npu/cold-pcie-tail.c)
identifies the writer of the initial index values in the checked firmware.
Selectors 0 and 2 are expected to write 1,535 and 1,023 at their respective
RRO CPU indices. Selector 15 covers the three MSDU page rings, the
indication ring and the TXFREE event ring (255, 511, 1,023, 1,535, 511).
These seven expected writes are not seven witnessed operations. The
receipt lists **only** the ones belonging to an acknowledged command on
this owner. They are initial credits, not packets consumed.

The selected host's later `mt76_dma_rx_queue_init` calls the generic
refill before enabling NAPI. Depending on the queue type, refill can
allocate Linux pages, populate Linux shadow descriptors and kick a CPU
index. Do not remove that path, reuse RX pages, or post another set of
credits solely because the radio's descriptor base is different. Trace
the first native refill on the completed dual-PCI owner first.

## Reproduction

Build the scoped radio fixture with `build_radio.py` and the standard
skb/kernel-IDR input with `build_packet.py` in the private build area.
`launch.py` freezes the preceding run, starts the device-isolated paired
guest, and accepts hash-pinned trials. No transcript or populated journal
is fed to the firmware. The complete 301-message constructor prefix,
result and LIVE journal must all match before a trial is admitted.
Forked diagnostic branches share DMA within the branch; child writes
cannot alter the original owner.

From the canonical repository with the verified scratch mount present,
use a fresh run label with `launch.py run LABEL` and
`launch.py submit LABEL --number 1 --profile packet`. Supply the local
Unicorn/ELF Python path as in the preceding checkpoint. The runner has a
25-minute wall limit. A killed or timed-out transaction is not a negative
firmware response; never insert an acknowledgement to resume it.

`fast_publish.c` checks direction, size, value and order at every target
publication access on the actual shared backing. Non-target data is
protected at page granularity, not taken as a read-by-read trace.
`cold_scope.py` runs the original interrupt entry, linked receiver,
lease gate and registered callback. Four PCI setup register words are
storage models; the accelerator never manufactures a mailbox response.
`pci_window.py` restricts the firmware's PCI credit accesses to the seven
dual-PCI ring indices and their read-only neighbors, backed by the stopped
ARM endpoint registers. It does not model an active radio.

See the [machine-readable evidence](EVIDENCE.json). `qualify.py` checks the
actual bound plan, request sequence, response identity, observed effects
and the distinction between incomplete and complete startup. Private
module objects, traces and DMA contents stay outside Git.
