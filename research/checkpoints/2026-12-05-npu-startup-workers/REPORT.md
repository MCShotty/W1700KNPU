# Twelve additional direct workers: startup and receive initialization

All twelve direct OpenAI API roles finished on `gpt-6.2-sol` with reasoning effort `max`; no V2 workers. [Verified submissions](WORKERS.json) record 63 confirmed responses including the memory-fill repair. [Independent qualification](QUALIFIED.json) compiled seven C submissions for both hosted and freestanding RV32 use, ran the seven hosted test programs, and passed all 65 Python cases across the five verifier roles without skips. These new C bodies are **not** in the loader-selected or preceding experimental pair.

| Role | Deliverable |
| --- | --- |
| 01 ID ring | 8,192-entry halfword ID constructor with preserved lookup and end pointer |
| 02 RX setup | Both 1,024-descriptor rings, allocation refusals, counters and index publication |
| 03 Ring lookup | Stock ROM selection by namespace/subcase, error call and returned offset |
| 04 Allocator dispatch | Classifies native fallback versus the actual selected entry detour |
| 05 Statistics routes | Accounts for both selected internal statistics detours; does not substitute retail code |
| 06 Bootstrap anchors | Two native setup callees, including the 2,048-slot strided clear |
| 07 IRQ registration | Registration functions and hosted cases, not a delivered device interrupt |
| 08 Memory fill | Corrected access-order reconstruction, including both short pieces of an unaligned fill |
| 09 RX credit | Distinguishes owned, published, refused and incomplete descriptor observations |
| 10 Image calls | Independently checks the three changed callsites and both matched DATA views |
| 11 Auxiliary service | Isolated handler source plus hosted cases; no synthetic hardware IRQ was used |
| 12 Coverage | Disjoint linked-byte inventory and explicit rejection of a full-reconstruction claim |

## Executed comparisons

- **Memory fill and ID construction.** The [first fill draft](FILL_FIRST.json) returned the correct pointer and bytes in all 1,043 cases, yet matched ordered addresses, widths and values in only 47. The original short dispatch was missing from the decompiler's linear listing. [Disassembly of the selected bytes](FILL_DISPATCH.json) exposed fifteen backwards byte stores, reused for the leading and trailing fragments. After correction, [all 1,043 event streams matched](PRIMITIVES.json), including cross-page cases. Two actual ID-ring runs also matched all 8,196 outer events apiece and both canaries. The ID lookup itself returned a controlled normal base; this does not verify the allocator.
- **RX setup.** [Six paired native runs](RX_SETUP.json) traversed both rings. They covered all allocations successful; refusal at the first, 1,023rd-index, 1,024th-index and final slots; and three failures across a counter wrap. Actual RV instructions agreed on every observed read, write and helper event, all 2,048 descriptor byte images and final indices. This is caller behavior on an existing pool, not physical buffer consumption.
- **Lookup and bootstrap.** [34 paired runs](LOOKUPS.json) used the actual immutable ROM table, two bases, both supported and refused cases, the native diagnostic return, and both native helper bodies. Slot initialization covered 2,048 strided word stores per run. The selected getter was not bypassed in any firmware; its boundary was modeled in these isolated tests.
- **Firmware integrity and scope.** The [independent byte verifier](ACTUAL_LINK.json) ran on the two real raw pairs and both actual C-loader provisioned DATA views, refusing all five wrong-view controls. The [coverage inventory](COVERAGE.json) checked the actual source and receipts for the preceding [experimental firmware](../2026-12-05-cold-init-leaves/REPORT.md). Its 734 bytes are **only** that wrapper, patch and three linked leaves, not a percentage of the NPU.

**Next integration.** Start with independently compared ID-ring, ring lookup, bootstrap and RX-setup bodies. Preserve both selected statistics detours and the allocator dispatch. Rebuild and republish the resulting pair, repeat the cold reset on that pair, and retain evidence for pending ownership. Neither worker completion nor an isolated caller pass is a device event, generation-specific drain, production promotion or hardware parity.

The combined checkout passed all 587 root regression tests. The unchanged TX7 selection separately rebuilt all 23 component ELFs and passed 25 linked-image cases. Neither check is a hardware acceptance test.
