# TX6p1: checked cold RX refill and the first radio MCU command

**Selected:** OpenWrt `r38728-merged-3e2654d3e6-tx6p1`, Linux 6.18.64,
source lock `b9765e92`, mt76 `0936617d`, core kmod release `r3`.
The checked RV32 CODE/DATA and NPU firmware APK are unchanged from tx6.
This fixes the radio host driver. It is not a board boot or a complete
radio registration. [Compiled results and package evidence](EVIDENCE.json).

## The failure and fix

On tx6 the real PCI caller, with the reset-born emulated NPU bound,
accepted an RX1 ring with **17 of 511** streaming pages posted. A single
modeled allocator refusal was enough: the constructor ignored the short
refill, enabled its NAPI and proceeded into radio MCU initialization.
A separate diagnostic-prefix control also reproduced success with RX0 empty.

The [selected mt76 patch](../../../firmware/overlay/openwrt/package/kernel/mt76/patches/903-w1700k-require-cold-rx-refill.patch)
checks the actual queued depth **only during checked cold initialization**.
On short refill it returns `-ENOMEM` before enabling that queue's NAPI.
It preserves the requested, masked IRQ and the existing lifetime's
descriptors, entries and posted pages for teardown. No unproven drain,
early free or retry is added. Normal runtime refill and unchecked legacy
behavior are unchanged.

| Fresh reset | NPU RX0 / RX1 posted | Native RX init | Outcome |
| --- | --- | --- | --- |
| Old tx6, short RX1 | 511 / 17 | 0 | Both polling instances enabled; MCU entry reached |
| TX6p1, short RX1 | 511 / 17 | -12 | RX1 polling remains disabled |
| TX6p1, empty RX0 | 0 / not allocated | -12 | RX0 polling remains disabled; RX1 construction never begins |
| TX6p1, healthy | 511 / 511 | 0 | All 16 DMA queues constructed; MCU entry reached |

The partial runs used the same addresses and posted-page identities. The
error boundaries stop on the native caller's return, before outer PCI
cleanup; they do not establish that mappings may be recycled.

A separate host IRQ/NAPI fixture compiled the selected consumer functions
with sanitizers. It passed 364 cases, including exactly-once IRQ shutdown
after a short checked refill and unchanged legacy refill behavior. It
rejected 11 deliberately broken variants, including removal of the new
guard. [IRQ receipt](IRQ.json). This is not physical interrupt delivery.

## What ran

[The native platform setup](queues.py) executes the compiled WLAN-IRQ and
eight-mailbox allocation loops, then uses the attested loader-published pair.
This is not the full Airoha platform probe. Unlike the older packed-mailbox
loader fixture, the modeled Linux coherent allocator reserves one aligned
page for each 256-byte mailbox. Mailbox 0 remains the published startup
address. The older narrower TX0 result did not validate all eight allocations.

A single primary PCI invocation runs into device registration and DMA setup:
TX0, WM, WA, download, ordinary receive queues, RRO data queues, the actual
TXFREE event queue and both NPU RX queues. The event ring binds its **same**
8,192-byte allocation through nine actual cold requests (eight mailboxes and
the event). Queue bookkeeping does not allocate those descriptors a second
time. Across all 16 queues the host tracked 476,160 bytes of CPU entries,
and the provider accounted for 871,424 queue bytes. The synthetic coherent
pool used 125 aligned pages including the eight mailboxes. These are not
physical device addresses or measurements of board memory consumption.

[The byte checks](dma_witness.py) verify every posted descriptor against the
CPU entry and distinct streaming page it really references, compare both
CPU views of each descriptor array and check writes both ways. In the
normal run that covers 7,670 posted pages. Two RRO data rings are allocated
but not filled by this stage. TX1 is not installed. Across the five
qualified starts the same 23 mailbox exchanges left all eight NPU workers
parked at the closed coordinator gate, with no physical drain witnesses.

[The radio command test](radio_mcu.py) proceeds through the device's MCU
initialization with an explicitly modeled ROM download-ready status. The
native host sends the 68-byte `PATCH_SEM_CONTROL/GET` (sequence 1) to WM
ring 17. The mapping, physical-format descriptor, payload and producer
index are checked. Execution stops in the native response wait: producer
index 1, consumer index 0, **no MCU reply**. No radio firmware received
that request in this test, and no interrupt or completion was synthesized.

## Build and repeat

[The rebuild](rebuild.py) reproduces the unmodified mt76 core exactly,
then uses the same pinned compile and link commands twice for the one changed
translation unit. [The package check](package.py) re-applies the cumulative
OpenWrt and LuCI changes, verifies 117/5 exported paths, all 31 component
installs, five feed tips and defconfig in a temporary copy-on-write view.
The native `kmod-mt76-core` APK goes from `r2` to `r3`. Its extracted module
matches the corrected module after the normal cross-toolchain strip. Both
APKs declare the same Linux 6.18.64 ABI and dependencies. This is not a
second complete prepared checkout, a new full FIT or an on-router upgrade.

Run from the canonical repository with the C-backed native scratch mount
and prior pinned corpus available. Give each output a fresh label; the
[launcher](launch.py) admits only one isolated two-CPU replay at a time
(192 MiB, one host CPU). The default module input is the `radio-a` build
in `dec03-tx6-pci-dma`. The published raw runs, package and build receipts
remain under that directory; no private blobs are committed.

```sh
p=research/checkpoints/2026-12-03-tx6-pci-dma
python3 -B "$p/rebuild.py" radio-a
python3 -B "$p/launch.py" healthy-main
python3 -B "$p/launch.py" fixed-partial --starve partial
python3 -B "$p/launch.py" fixed-empty --starve zero
python3 -B "$p/launch.py" prior-matched --parent --starve partial
python3 -B "$p/launch.py" radio-command --stop mcu-wait
python3 -B "$p/package.py" apk-d
python3 -B "$p/evidence.py" /tmp/w1700k-refill-evidence.json
```

Next: establish an independently evidenced radio MCU response, firmware
download and ready transition before TX-buffer staging and the complete
RRO initializer in the same PCI owner. Band-1 registration constructs TX1
later. The older 270-operation and TXFREE/CLOSE receipts remain separate.
The physical engine drains, complete selected image, board cold boot and
real Wi-Fi clients remain open.
