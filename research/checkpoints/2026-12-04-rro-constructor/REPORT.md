# TX6p2 V3 RRO constructor

This checkpoint follows the [paired first-element experiment](../2026-12-04-radio-start-compare/REPORT.md).
It tests the independent NPU caller, not successful registration of the MT7996.
The original matched PCI probe stops at its radio MCU entry. Its stack is
preserved; no ready value or completed journal is installed.

## Qualified results

The corrected `full-d` run returned zero. Its [constructor receipt](EVIDENCE.json)
matches all 301 request/reply pairs of `full-c` byte for byte. Two BA buffers,
128 element arrays, eight MSDU extents and one session consume 9,052,160
bytes, separately from the six TX buffers. The RV32 executed 6,293,891
checked publication accesses. The LIVE journal's SHA-256 is
`4de3747c2dfafdea6efd095ff27c90e520993f7d5846baf9d1929ee3076aaf63`.

After the HARDWARE response, the host register initializer issued one
read-modify-write and 138 writes. The DMA initializer retained four
queues: indication (1,536 descriptors of 8 bytes) and MSDU band 0/1/2
(256/512/1,024 descriptors of 16 bytes). Total coherent occupancy rose
from 2,655 to 2,666 pages out of 4,096; high water was 2,668 pages.
These are allocations and modeled BAR readbacks, not packet traffic.

The [separate in-flight CLOSE receipt](CLOSE_EVIDENCE.json) continues that
same run. A synthetic BA binding for session 9 queues the selected native
worker. Reset ticket 130 performs 2,050 observed accesses: two reads of
the correct element table entry, 1,024 signature writes and 1,024 reads,
restricted to that session's 8 KiB window. MCU_BEGIN succeeds, but the
worker stops at the untouched radio MCU call entry. On another stack the
radio and provider close paths retain the in-flight owner and send CLOSE
ticket 131. Repeated CLOSE returns zero without another message or any
journal change. The final matching journal is CLOSING, the provider
latches `-ESHUTDOWN`, and the reset record is still MCU_POSSIBLE.
No MCU completion, CPU join, DMA drain, backing release or BA-ID reuse
was observed. This is **in-flight RRO reset**, not in-flight TX/TXFREE.

## Protocol comparison

The first complete protocol run, `full-c`, submitted 301 requests. The
31-message reset/PCI/TX prefix was followed by OPEN, 139 enrollments,
129 publications and HARDWARE. The ARM constructor returned zero and the
register checks passed. Its final queue-list assertion incorrectly omitted
the band's MSDU queue at index 12. The selected driver's band predicate
accepts all three bands on MT7996: the indication queue is followed by
band 0, band 1 and band 2. Preserve this run as a wire comparison, not a
passing final queue check. Its full transcript SHA-256 is
`113006dda7d747966e4903dbb1032245c9c9650e7ef62c7220f162da9ca07545`.

## Build and execution

- Recompile the selected MT7996 `init.c` with the saved Linux 6.18.64 module
  command. Compare every allocated section and its symbol-normalized relocation
  records with the selected `init.o`: five sections and 263 relocations. Extract
  the private constructor and its allocation helper verbatim, retaining the
  original headers. Add an external entry point and a compiled layout table.
  A second build in another temporary directory produces the same test object.
- Bind calls to the selected, relocated ARM64 radio, mt76 and provider modules
  or to their explicitly modeled Linux services. The wrapper is test-only;
  it does not replace a module in the selected image. Linux coherent allocation
  gives ARM64 and RV32 two views of the same memory. The kernel allocators,
  page pools and PCI register storage are modeled, not physical hardware.
- Start the checked pair from reset, bring up the matched PCI functions, and
  prepare TX buffers using the native driver on a separate stack. Enter the
  constructor with its device pointer. The driver itself selects V3, opens
  the session, installs its reset owner and decides which RPCs and register
  writes to issue.
- During the actual linked RV32 mailbox function only, replace cold-boot
  observation hooks with [a compiled observer](observe.c). It changes no
  registers, instructions, data or replies. It bounds executable and data
  intervals, counts basic blocks with an instruction upper bound, and checks
  every table and backing access for address, width, direction and value.
  Restore the cold hooks before the ordinary IRQ epilogue. Each successful
  return must preserve the stack pointer and interrupt status. The host
  correlates the complete 256-byte response to its request.
- A second [transcript decoder](audit.py) checks the order, extent geometry,
  non-overlap and publication targets independently of the emulator. It
  also reconstructs all 30,356 journal bytes from accepted operations:
  the negotiated plan, 139 extent and exposure records, 129 publication
  tickets and 1,025 reset records. At all nine sampled allocation boundaries,
  before register programming and before DMA queue construction, the
  independent hash matches both native journals. The decoder cannot count
  a partial prefix as a completed constructor.

## Reproduction

In the canonical checkout with the qualified private build inputs mounted,
run `build.py` into each of the private `rro-constructor/build` and
`rro-constructor/build-replay` directories, followed by
`launch_constructor.py LABEL` with an unused label, then
`qualify_constructor.py LABEL` and `qualify_close.py LABEL`. Use the same project Python/Unicorn runtime
as the predecessor. Do not attach hardware or export the raw traces.

The host-only observer and transcript regression tests need no private image.
They include separate complete RV32 element and session controls and ensure
that an unacknowledged activation is never counted as success.

The separate [reset/CLOSE continuation](after_live.py) starts only after
the constructor result is persisted. It uses a synthetic BA association
and a Linux workqueue scheduler model, not a live station. It stops
at the real radio MCU callback entry. A provider acknowledgement can
never substitute for that pending radio result, for a CPU join, or for a
device DMA retirement fence. The later `mt7996_npu_hw_init` and
`mt7996_dma_rro_start` registration stages are not constructor effects.
