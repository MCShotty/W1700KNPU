# NPU producer and RRO on the synced W1700K source

Source lock `aafd8d59`, Linux 6.18.64, official OpenWrt `9fdf81de`.
[Exact input pins and early results](SYNCED-START.json);
[upstream diff](../2026-12-02-upstream-dma-heaps/REPORT.md).
The [previous producer](REPORT.md) belongs to `ebdfa448`; its unchanged tools
can be reproduced from repository commit `b8225dd`. Current tools read the
synced lock, actual package recipes and current prepared Airoha sources.

## Build and package

The first cold kernel admission correctly stopped before compilation. The
six upstream kernel content changes were exactly as expected, but OpenWrt's
archive/overlay preparation had propagated group-write permissions from
the checkout. Of the 125 prepared entries, 86 were files and 39 directories.
The audit checked each against the prior complete inventory and the actual
OpenWrt overlay. It removed only the extraneous group-write bit on 601
generated source/recipe entries and 125 prepared entries. No private or
original firmware, Git source blobs, or historical builds were changed.

Fresh run `synced-9fdf-kernel-b` then matched every independently derived
kernel, mt76, backports and toolchain inventory, and started its clean link
with input `228168b7`. A startup receipt is not a completed link.

The actual firmware APK initially had permissive modes even though the
content hashes were correct. The repaired builder publishes only normalized
copies and packages them with a deterministic umask. The ACL gate checks
actual APK metadata before extraction: root ownership, directories 0755,
data files 0644, and only recognized early-module links. Both 0002 and 0077
parent masks produced the same 185,899-byte APK `080df967`; missing DATA
and the real permissive archive are rejected. A control with an older raw
module showed that the native strip/package rule already normalized its
mode; no upstream copy-rule override is needed. The fresh package ABI is
`5885329a92085617fefd000dd7650e1e`, not ELF vermagic.

## Current RRO evidence

- Actual current Linux loader functions passed 60 cases with eight faulty
  variants rejected. The raw published pair parked eight harts and drove
  17 cold frames before RRO OPEN on each profile.
- On a legal modeled 16 MiB pool, all 139/139/137 ENROLLs passed, including
  complete 30,356-byte journal and broker comparisons. A separate program
  freshly compiled both C oracles and reconstructed all 415 transcripts.
- The first 64 KiB PUBLISH executed the guest's real I/O: one table write,
  two table reads, 24,576 extent writes and 24,576 reads. Complete retained
  memory (including padding), the native table and executable code matched.
  The independent verifier reproduced the complete sparse pool hash.
- The current host provider and mt76 bridge passed 6,150 typed reset
  transactions across three profiles, 12 negative cases and three rejected
  faulty variants. Kernel services, DMA and MCU results are modeled here.
  This is distinct from the raw firmware replay.
- The batched matrix enrolls everything before publishing. The real
  `mt7996_wed_rro_init` issues PUBLISH immediately after each element's
  allocation and CPU initialization; a batch pass alone is not a verdict
  for this interleaving. Profile 2 models the WED branch, not evidence
  that the checked W1700K enabled WED.

Do not flash on these results. The linked producer, verified complete
replay, selected FIT, physical retirement and real clients have separate
acceptance criteria. The Ethernet cable remains disconnected.
