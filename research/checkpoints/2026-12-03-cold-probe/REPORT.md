# tx6: let the checked Linux NPU probe reach its own RX queues

Selected: `r38728-merged-3e2654d3e6-tx6`, Linux 6.18.64, source lock
`0aaa2a69`. The comparison uses the **same** retained AArch64 mt76 and
Airoha driver modules and the same reset schedule. Neither run connected
to a board. [Bundle comparison](EVIDENCE.json), [baseline](BASELINE.json),
[selected probe and RX queues](PROBE.json), [gate controls](EDGES.json)
and [native package](PACKAGE.json). The [frozen probe sources](HARNESS.json)
are identical between the final A/B runs.

## The failure

On tx5p1, the real `mt76_npu_init` caller entered the checked provider,
completed DISCOVER and all six legacy setup requests, BIND and STOP.
With no preloaded host-ring registers, seven workers parked. Core 0
stayed at the original TX1 poll, `0x8400f836`. The compiled Linux polling
loop received mask `0xfe` on **every one of 100 STATUS replies**, closed
the session, dropped its lookup references and returned `-ETIMEDOUT`.
Neither the endpoint binder nor the queue allocator ran. This closes an
offline ordering question; it does not diagnose a previously observed
physical board hang or exclude a non-NPU PCI fallback.

## The change

The checked image replaces the coordinator's ring-cache call at
`0x8400e37a` with a linked [bootstrap gate](../../../firmware/npu/cold-ring-gate.c).
No ring base, ready bit or hardware-drain acknowledgement is manufactured.
With admission closed, core 0 parks through the existing barrier with IRQs
masked for the ownership write, then restores its prior interrupt state so
control mail can be serviced. The other seven workers keep their own gates.
STOP does not read the ring registers or issue a descriptor transaction.

An authorized REFRESH requires the completed bootstrap, the bound endpoint
and matching session/boot identity. Two identical hardware-register samples
must describe all four disjoint queues in the W1700K coherent window,
excluding the request page. The real TX sizes must match and the entire
descriptor spans must fit. The gate publishes the native cache fields
before the installed flag; deferred interrupts still prevent READY.
Only RUN for that same prepared epoch can return to the original caller;
a changed ring base faults. This is not a mechanism for generating the
five physical drain witnesses needed to release the barrier.

All 21 preceding component ELFs are unchanged. Two independently built
sets of CODE, DATA and manifest match exactly. The only changed CODE
locations are the four-byte call site and its new executable section;
the only changed DATA field is the paired CODE digest. The real Linux
loader C passed 60 cases, rejecting eight deliberately broken loaders.
The raw startup smoke uses the actual published bytes without later ELF
injection. Old recognized pairs retain their original ring-wait test path.

## What executed

On tx6 the same NPU probe returned **0** after the first STATUS poll
(mask `0xff`), while the ring registers remained at zero. The actual
endpoint binder then published its BAR base and size. The ordinary six
12-byte setup requests advance the hardware doorbell but not the V2
sequence; the two counters must not be treated as one.

In that same stopped guest and with the same live Linux device and provider
lifetime, the compiled `mt7996_npu_rx_queues_init` called the native allocator
and refill for RX0 and RX1. Each returned 511 posted pages in a 512-entry
ring. The original register writes selected the same descriptor buffers
Linux filled. Reversible checks on the unused descriptor and the first
posted page in each queue confirmed shared storage in both directions.
All workers stayed parked. BAR/device lookup, RNG, kernel allocators, IRQ
and NAPI services, regmap transport and scheduling were modeled; no real
interrupt delivery, packet, TX ring, physical drain or cold PCI enumeration
is inferred. The caller entry was `mt76_npu_init`, not `mt7996_pci_probe`.

The [independent gate checks](EDGES.json) execute the linked RV32 code.
Only those isolated unit controls supply *hypothetical* engine witnesses
to exercise REFRESH/ARM. They reject bad geometry, overlapping ranges,
stale identities, inconsistent samples and changed owners. An RX span
ending exactly at the exclusive window limit succeeds.

## Reproduce

The fresh prepared tree is under the native scratch mount at
`dec03-r38728-cold-probe/selected/.build/openwrt-ubi2-20261203-3e26-tx6`.
It was prepared from the pinned local Git objects without overwriting
its predecessor. Five feed tips, both cumulative patches, 116 OpenWrt
and five LuCI exports, 31 component installs and the final defconfig
were checked. Native APK `20261124_p4-r2` refuses missing DATA;
an ordinary offline upgrade from `-r1` delivers all three selected files.
The standard image suite passed 24 groups on each of tx5p1 and tx6
without skips, including repeat builds, corrupted images and attempts to
strip the new profile or reseal an unknown legacy image. The linked gate
used at most 176 bytes of coordinator stack on the exercised unit paths;
this is not a physical nested-interrupt stack bound.

Run this directory's `build.py pair-FRESH` twice with distinct lowercase
suffixes, then `build.py pair-FRESH --loader`. Supply the recorded manifest
and loader SHA-256s to `launch.py LABEL pair-FRESH MANIFEST LOADER`;
add `--standard` for the generic raw boot smoke. `launch.py LABEL` runs
the predecessor counterexample. Use fresh scratch names and the existing
admission checks. `gate_edges.py PAIR` runs the isolated state controls.

Next: execute the containing PCI/DMA call chain including the TX queues,
then the full RRO initializer and in-flight TXFREE on this same cold owner
without restoring a journal. The predecessor's 270-operation proof is not
a tx6 result. Current full FIT, recovery, physical drain and real-client
Wi-Fi qualification remain open. Do not flash based on this checkpoint.
