# MT7996 TX: full mapping, parser window and completion

Selected source: **r38721-merged-e5a5b349ed-tx3**, lock `0bc1bb2f`.
Official OpenWrt `8f4c921a`, non-OC `e5a5b349`, Linux 6.18.64, the
1.2 GHz clock, checked NPU firmware, Wi-Fi/MLO and LuCI remain selected.
[Exact input and executable evidence](EVIDENCE.json).

## Why tx1 is not a flash candidate

The real `mt7996_tx_prepare_skb` saves the payload in its TXP and changes
`tx_info.buf[1]` to the 72-byte parser view on successful return. A
1,500-byte frame in the linked tx1 modules consequently published a
**72-byte NPU host length** despite a correct 1,500-byte mapping and TXP.
The earlier C fixture modeled the callback and missed that mutation. The
checked firmware's subsequent WFDMA descriptor also has a 72-byte parser
segment **by design**: a short host length alone does not prove a short
frame on air.

A parser-window-only interim build (`aff61b86`) corrected the first
handoff. It is not the selected source. The MT7996 TXP has **12 length
bits per segment**, not the 13 bits in the outer host descriptor. The
driver previously inferred its unmap geometry from the TXP. Applying
only the first correction cannot establish correct large-frame retirement.

## Integrated behavior

- The admitted NPU queue records the original validated streaming address
  and length in its TXWI cache before the callback. Address zero is not a
  sentinel. Length zero means no saved mapping. Normal WFDMA keeps its
  existing buffer encoding, including high DMA-address bits.
- The FW-TXP can describe one NPU mapping using several entries. Above
  4,095 bytes the producer emits contiguous 2,048-byte slices until the
  remainder fits. 8,191 bytes becomes **2,048 + 2,048 + 4,095**. The
  driver clears unused NPU FW-TXP entries on reuse. The single-buffer
  MAC-TXP remains for ordinary AddBA; it rejects an unrepresentable
  MAC-TXP length before allocating a token. The shared terminal TXWI
  release uses the **original single mapping** and clears its ownership fields.
- Hart 3 reads the host descriptor and copies 76 bytes via GDMA channel 0.
  Hart 2 uses channel 1 to forward those bytes, publishes a WFDMA
  descriptor with a 76-byte metadata segment and a 72-byte parser segment,
  writes the producer index and releases the working slot. That release is
  **not** Linux DMA retirement.
- In FW-TXP the stage word at TXWI+34 contains the token. In a normal
  MAC-TXP AddBA it is zero; the valid primary token is in the low half at
  TXWI+32. Both harts preserve the outgoing MAC token. The Linux fixture
  uses the actual **outgoing** token, not the temporary stage word.

## Verification

[Build](build.py), [ARM64 driver chain](host.py), [RV32 workers](peer.py),
[regression matrix](suite.py), [successor full-build entry](dispatch.py).
Six pinned repositories reproduced config `cd3b6880`. All 102 OpenWrt and
five LuCI export hashes passed. From the original mt76 archive and all 12
patches, four of 334 prepared sources differ from the through-901 baseline:
`dma.c`, `npu.c`, `mt76.h`, `mt7996/mac.c`. Three AArch64 radio modules
linked against the read-only predecessor 6.18.64 Kbuild/backports. Their
hashes do **not** stand in for modules from a completed tx3 world.

The [matrix](EVIDENCE.json) runs **54** linked-host cases: 10 parent NPU,
four parent generic, 36 corrected NPU, and four corrected generic. The
36 include both lanes, coherent and explicit streaming-sync paths, and
16 split descriptions. The largest mapping was also exercised ending at
`U32_MAX`. The two backpressure checks leave the occupied stage intact.
A normal software management frame selects the real MAC-TXP branch. In
each corrected NPU case the selected driver and firmware bodies run, a
normal modeled v5 completion is supplied, the full mapping is unmapped
once, one SKB is reported, and repeating the notification does not release
either again. The 56 sanitized C cases and five mutation controls also
passed. The repository and world host suites passed 294 and eight tests.

The tests use the checked package bytes and initialized modeled rings.
The hart-ID CSR, GDMA transfers, Linux IDR storage, DMA API, queue-cleanup
callbacks, mac80211 handoff and the arrival of the completion are explicit
fixtures. They do not execute payload DMA, the PCIe radio, actual airtime,
or a hardware reset. The router, its credentials, factory data and recovery
files were not accessed. Boot, real-client behavior and physical retirement remain open.

## Full build

From linked project `dec03-e5a5-tx3`, use `build.py both` for fresh
sources/modules, then `suite.py`. Use the nice-19, no-swap resource
profile from the parent checkpoint (384 MiB for standalone checks).
`dispatch.py --probe` verifies the actual offline prerequisites;
`dispatch.py --world` also requires the preceding tx1 world to be
terminal and an exclusive storage lock. It uses a fresh target, the
verified public source cache and staged NPU inputs, and the serial CMake
bootstrap setting. No tx1 target object is an input. Before a terminal
FIT receipt, the checker compares the installed modules to this world's
linked objects, then runs eight ordinary submission/completion cases on
those specific objects. A successful host probe is not that receipt.
The [verified probe](WORLD-READY.json) ran the actual OpenWrt prerequisite
target. With tx1 still compiling it refused a competing full build. The
postflight code passed its eight standalone controls, and the existing
Wi-Fi forwarding matrix passed 560 cases across four WED/netfilter
configurations and rejected four altered implementations.

The optional [one-shot build dependency](queue_world.py) binds a pidfd to
the exact tx1 world B invocation and uses 32 MiB or less with no swap.
It never stops or restarts the parent. Only a matching successful parent
FIT and unchanged frozen tx3 source allow it to dispatch a clean tx3
world. Missing or failed terminal evidence leaves the child unstarted.
An explicit early replacement must stop the waiting dependency first.
The [admission receipt](QUEUE.json) confirmed the kernel PID handle and
an inactive child: `w1700k-tx3-after-parent.service` (`490e7e52`) waits on
tx1 world B (`2d8377a9`), with frozen tx3 source `48924eae`. It is not
a running tx3 compiler or a finished FIT. The separate parent raw replay
independently passed marker 291, 270 RPCs and 19 whole-pool checks.
