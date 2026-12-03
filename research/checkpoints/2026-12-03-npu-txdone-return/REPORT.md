# W1700K TXFREE return and backpressure

Selected source: **r38721-merged-e5a5b349ed-tx4**, lock `b29287ee`.
The OpenWrt, non-OC, Linux 6.18.64, mt76, LuCI, Wi-Fi, clock and package
selections did not change. This is a firmware data-path correction, not
a release image or a hardware result.

## What changed

The previous [TX submission check](../2026-12-03-npu-tx-submit/REPORT.md)
injected TXFREE directly into the Linux parser with synthetic IDs below
4096. It correctly checked frame length and single-mapping release, but
did not prove that the NPU could return an actual Linux-owned ID. The
compiled MT7996 driver requests command 33 with 8192. On a successful
reply it sets the host start to 8192; a failed reply leaves the start
unchanged. Its operations table supplies 16384 IDs: host range
**8192 through 24575 inclusive**, firmware range **0 through 8191**.

On tx3, a normal mixed notification is parsed by hart 4, sent through
the private queue, then copied by hart 3 via GDMA channel 3 into a
Linux-posted RX0 page. But a busy private producer slot returns the
old packet to the firmware pool instead of publishing it. Separately,
a busy host RX0 ring makes the consumer discard the private record
without delivering it. Both paths were executed on the checked tx3
bytes. A lost return leaves Linux owning the mapping; a timer is not
a substitute for completion. [Baseline and exact scope](BASELINE.json).

[The selected firmware](../../../tests/npu/txdone-return.S) changes three sites:
hart 4 retains one original packet ID and length at a time if the private
enqueue fails. Subsequent worker polls retry once, without allocating a
second replacement buffer or recycling firmware IDs again. A successful
retry transfers the record to the private FIFO before another WFDMA
event can be consumed. Hart 3 leaves a busy RX0 head record and its
original packet in place on a pre-copy failure. RX1 keeps its original
policy. No extra semaphore is held while waiting; firmware state costs
12 zero-initialized, hart-4-owned bytes. The ordinary allocator and GDMA
workers are unchanged.

## Verification

- Two clean, network-isolated [builds and staging runs](build_pair.py)
  reproduced CODE `af4cd9ec`, DATA `870648c7` and manifest
  `19e70344`. All 168 predecessor hooks and 50 existing allocated
  sections are byte-identical. The only CODE differences are the three
  hooks and the new 204-byte worker text; DATA changes only in the pair
  descriptor. The build and full-image verifier check the selected raw
  hashes. The exact tx3 pair remains readable as historical evidence.
- [Seven tx3 and seven tx4 Linux cases](TX4.json) use the real linked
  MT7996/mt76 modules and 18 IDR/radix-tree functions matched against the
  retained Linux vmlinux. Linux fills 511 RX descriptors itself. Actual
  firmware reads the posted address; actual NAPI consumes its returned
  24-byte descriptor and invokes the MT7996 dispatcher. Six cases per
  version returned normal or AddBA frames of 33, 1500, 4095, 4096, 6143
  and 8191 bytes; duplicate host-token notifications never unmapped twice.
  Checked noncoherent cases synchronized the two distinct returned pages.
- On tx4, each busy stage remains full for three additional observations
  or attempts before modeled capacity becomes available. The same event,
  not a replacement notification, reaches Linux. A second ready WFDMA
  event stays behind the pending one; two original payloads arrive in
  order at slots 511 and 0. An indefinite-full control retains the owner.
  Aged watchdog work does not free it. A forced radio reset masks and
  checks both modeled IRQs but returns `-EOPNOTSUPP` without releasing
  the live mapping. Restoring any one of the three old instruction sites
  makes its corresponding regression check fail.
- All 54 original linked TX submission cases reproduced their published
  output rows. The repository host suite passed 295 tests. See the
  [firmware replay](return_peer.py), [Linux and IDR execution](linux_return.py)
  and [source and binary comparison](successor.py).

The device notification, GDMA/cache/semaphore hardware, page-pool and
mac80211 services, removal of competing queue owners, and IRQ transport
are modeled. The Linux IDR, firmware producer/consumer, NAPI poller,
TXFREE and TXWI release are executable guest code. The token scalar
writer was executed on the original RV32 bytes; the current hot runs
start with the qualified 8192 warm partition, not a new cold boot.
The AArch64 modules are the unchanged tx3 radio built on verified
predecessor Kbuild, not world-built tx4 modules.

The [clean OpenWrt preparation](PREPARED.json) used all six pinned
repositories and reproduced the complete board configuration. All 102
OpenWrt exports, five LuCI exports and 31 installed component sources
verified. The native package target produced the [checked NPU APK](PACKAGE.json)
(`494809b6`, 186426 bytes). Extraction verified CODE, DATA and manifest;
omitting DATA prevented the package from being built. This APK retains
the upstream package version, so use the SHA-256, not the filename, to
identify these bytes. No package was installed.

The [loader and reset check](reset_check.py) ran the selected Airoha
provider C source through 60 cases under ASan/UBSan/LeakSanitizer, and
rejected eight mutants. The [RV32 startup receipt](RESET.json) uses
the actual copied CODE and published DATA from that run. The first boot
attempt exceeded the emulator's 10-second host wall limit and did not
qualify. The successful retry reused the hash-pinned loader receipt
read-only with a 120-second wall limit and unchanged instruction and
state gates. All eight harts parked, without post-load code injection or
synthetic plan/identity writes. It is an emulated initial startup, not
the full cold/reset matrix or a board boot.

**Still open:** a tx4 world and FIT, the full cold/reset workload, physical
cache/PCIe ordering and DMA retirement, actual device-generated
TXFREE, sustained client traffic, and boot/recovery. RX1 general data
backpressure is not claimed fixed. Do not flash tx1, tx3, an APK, or
a partial build. Existing builders remain tied to their own source locks.
