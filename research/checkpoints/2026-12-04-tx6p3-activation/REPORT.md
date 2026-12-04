# Checked Radio Fetch Stop And Platform Ownership

Tx6p4 changes the radio driver, not the checked NPU firmware. The earlier
[r5 credit fix](../2026-12-04-pcie-tail-credits/REPORT.md) and its packet
handoff remain distinct from radio-local shutdown, a device-generated
TXFREE, and physical retirement. No router was contacted.

## Radio Reset

The r5 radio reset masked its two NPU IRQs, returned `-EOPNOTSUPP`, and
left both WFDMA TX/RX fetch enables set. A separate retained-owner test
with the provider detached and IRQs already removed entered the ordinary
reset path; the observer stopped it before its first register update.
The old detached STOP returned zero. Neither outcome proves DMA retirement.

In tx6p4, the checked MT7996 V3 reset path blocks NPU IRQ admission, then
clears **only** TX/RX fetch enable in each present radio WFDMA window
(primary BAR offsets `0xd4208` and `0xd8208`). The caller holds the
device mutex after stopping CPU producers. Both windows are checked before
starting; each read used to construct a write must also be valid. The
driver reads back the enables and checks the existing HIF BUSY bit at
`0xd7044`. It never resets indices or the scheduler, frees a token, or
signals DMA_STOPPED to the MCU based on this observation.

An apparently idle radio still returns `-EOPNOTSUPP` to prevent shared
queue reuse. A retained owner whose provider is gone returns `-ENODEV`;
ordinary unmarked devices keep their existing reset route. An unavailable
interface, failed IRQ mask, enable readback failure and BUSY timeout
produce separate errors. The WED conflict is gated in source; WED is not
enabled in these ARM modules.

The [ARM64 controls](RADIO.json) replay the first 23 witnessed PCI
exchanges to reconstruct the selected Linux owner. The tests execute the
actual forced-reset entry and complete L1 work entry. The L1 cases take
the selected STOP error, stop mac80211 queues, close and join the RRO
worker, disable NAPI and pass the CPU grace period before entering the
failure block. Workqueue/mac80211 services and device registers are
modeled; there was no hardware event or concurrent client in this test.
The failure remains latched on a second work invocation. The matched
candidate module and real APK reproduce; see the [selection receipt](TX6P4.json).

Six r5 controls and 19 r6 cases cover one and two interfaces, a busy HIF
that clears on read seven, 101 busy observations without clearance,
missing ownership and repeated L1 failures. A link that disappears
before the second write leaves only the first window changed. Loss
during the subsequent readback returns an error with both owners still
held. This distinction caught an earlier test build: its generic RMW
could write an all-ones-derived value into the disappearing window.
The corrected r6 module is `257f54d1`, APK `7238fa81`. Only the radio's
DMA, MAC and NPU objects changed; the remaining eleven module inputs,
the adjacent core/connac module payloads, and kernel ABI were verified.
The tx6p4 export checked 120 OpenWrt paths, five LuCI paths, five feeds,
31 component installs and exact defconfig; it did not produce a full FIT.

## Stock Copy Controller

The [stock platform probe](COPY.json) starts at the digest-pinned retail
upgrade. Its default FIT configuration selects the DTB containing
`econet,ecnt-gdma` at physical `0x1fb30000`, length `0x2b0`. The actual
stock ARM64 probe requested memory resource zero and published its mapped
address. The test uses a different virtual address so it cannot pass by
assuming that an ioremap token equals the physical base. Native setup
and WAIT for channels 0, 1, 3 and 7 access the corresponding mapped CT0;
WAIT stays pending while ENABLE is set and returns when it clears.
The caller and transition are test inputs, not observed board traffic.

The 134 AArch64 modules extracted from the same retail SquashFS have
5,680 named undefined entries and no direct import of the 14 checked
low-level GDMA accessors. This does not exclude built-in users, computed
calls, direct MMIO, other bus masters, or incomplete posted writes.
The radio's HIF idle and this CPU copy-controller WAIT are different
observations. Neither is a generation-matched NPU barrier drain.

## Reproduction

Use the verified offline scratch mount. `build_hold.py build LABEL`
applies the selected r5 patch and the r6 patch in a throwaway Kbuild
overlay, verifies the r5 module, then builds and compares r6 twice.
`radio_reset.py suite` checks normal, detached, L1, and injected
register conditions. `select_hold.py` runs the real package recipe and
source-export checks in temporary overlays. `copy_platform.py` only
extracts the selected embedded DT and stock kernel module directory.
The original firmware images, ELF inputs and detailed emulator traces
stay local; the repository contains source and non-device-specific receipts.

## Complete R5 Cohort

The [full-module tx6p3 run](CURRENT.json) started at a fresh RV32 reset
with the entire selected ARM64 r5 radio, not its RRO function transplanted
into r4. The original PCI frame stopped at radio MCU entry; an independently
scheduled NPU caller completed the 301-exchange constructor and all 38
hardware-setup requests. Its 339 wire rows matched the previous run
exactly. The two IRQs armed, both original INODE phases and all seven
PCIe credit stores matched, and the real r5 RRO function ran before
packet submission. A separate repeat left the same six indices unchanged.
The source-derived RAM/geometry checks from the preceding checkpoint
remain enabled; this is not an all-instruction RV32 trace.

On a copy-on-write branch of that owner, the real Linux IDR retained
token 8192 for a 96-byte synthetic Ethernet frame on TX1. Producer 1,
consumer 0. The legacy STOP returned `-EINVAL` locally. An additional
native V2 STATUS then completed on the same boot/session: wire 340,
sequence 334, generation 1, capabilities `0x27`, parked `0xff`, ready,
drained, released and armed all zero. Both CPUs still agreed on the
pending descriptor. STATUS is not a second STOP or a reclamation grant.
The original PCI frame did not reach registration. This completed r5
startup, not a fresh whole-r6 probe or a board transmission.

All 494 repository host regressions passed. The copy-controller and
full r5 receipts both regenerated byte-for-byte.
