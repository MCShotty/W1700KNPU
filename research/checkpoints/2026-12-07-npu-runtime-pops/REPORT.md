# W34: Source-Reconstructed Runtime Primary & Secondary RX ID Pops

- **Date:** 2026-12-07
- **Status:** Experimental offline successor to W32 (`production_selected: false`, `physical: false`). Shipping TX7 (`fcc181b2`) is unchanged.
- **Parent W32 CODE SHA-256:** `41dc813113559a52fcc1bb2eeb6c54b1da4a408ae84332b3dbde1ba85aa9dabe`
- **Candidate W34 CODE SHA-256:** `09bd03f3f70f67bd9c692258d13beef861cd80621cebb36b4913261bbc96bdfb` (`256` changed bytes vs W32)
- **Island reservation:** `0x8405e000..0x8405e800` (unreserved zero island in W32; `.pop_routes` + `.pop_text` occupy `262` bytes).

## What W34 Source-Reconstructs

Both remaining native RX ID ring pop routines in `firmware/npu/runtime-pops/` (`pops.c`, `hooks.S`, `pops.ld`), completing full freestanding C put+pop ownership across both primary (`W25`+`W34`) and secondary (`W27`+`W34`) RX ID rings:

| Routine | Native Entry | Hook Site | TX7 Hooks Preserved | C Implementation | Ring Lock |
|---|---|---|---|---|---|
| Primary RX ID pop | `0x84004c16` | `0x84004c16` (4 B) | None in stock | `w34_primary_pop_c` (`0x8405e018`, `144` B) | HW spinlock `0x13` (`0x1ec03000/180/200`) |
| Secondary RX ID pop | `0x84004d80` | `0x84004d9a` (4 B) | Both `0x84004d80` (6 B) & `0x84004d92` (4 B) untouched | `w34_secondary_pop_c` (`0x8405e0a8`, `94` B) | Native lock `0x1c` (`0x3e901b9c`) via `0x840064b4`/`0x8400651c` |

## Offline Verification Summary

- **Hosted C (`SOURCE.json`):** `pops.c -DW34_HOSTED` verified normal pop, wraparound (`limit` & `0x4000`), empty `-1`, stats counters, and hardware spinlock MMIO registers.
- **Checked Linux Loader (`PAIR.json`):** Accepted candidate & repeat; refused all 5 malformed pairings pre-copy; refused shipping selection; rejected all 13 structural bit-flip controls.
- **Isolated RV32 CPU & Put/Pop Round-Trips (`POP_CASES.json`):** All 6 primary/secondary multi-hart, wraparound, sign-extension, empty, and null-stats cases + both serialized W25/W27 C-put <-> W34 C-pop FIFO round-trips matched W32 bit-for-bit (including exact spinlock MMIO trace and execution through both preserved TX7 hooks in `0x84004d80`).
- **REA 7.0.0 / Ghidra 12.2 Linked ELF Analysis (`LINKED.json`):** Independently decompiled and verified all 3 compiled island symbols in `pops.elf`.
- **W24 Runtime Outer RX Service Differential (`SESSION.json`):** Across all **29** runtime outer RX service scenes (including **15** independent whole-memory oracle checks), `w24_rx_service` invoked `0x84004c16` -> `w34_primary_pop_c` **901** times, matching W32's exact ordered external read/write/call/return event stream and complete final memory bit-for-bit.
- **Full Paired AArch64 PCI + 8-Hart RV32 Cold Session Regression (`SESSION.json`):** Cold startup RX descriptor initialization (`w22_pop` -> 2,048 IDs, 8,192 descriptors, 65,536 L2 clear words), 28,672 halfword `txcheck` clear, `epoch=1/mask=0xff` 8-hart park, and `airoha_npu_wlan_init_session` return (`0`) all matched W32 identically.

## Honest Boundary

Offline CPU-side emulation with modeled kernel services only (`physical: false`, `production_selected: false`).
