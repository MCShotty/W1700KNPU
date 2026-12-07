# W32: Source-Reconstructed Bootstrap Resource Setters (`txcheck`, `pkt`, `txpkt`, `ba`)

- **Date:** 2026-12-07
- **Status:** Experimental offline successor to W31 (`production_selected: false`, `physical: false`). Shipping TX7 (`fcc181b2`) is unchanged.
- **Parent W31 CODE SHA-256:** `49403bd9b23398b805f1df16989d86c2c2c69cbeb954b12dd0c7bfd953decb26`
- **Candidate W32 CODE SHA-256:** `41dc813113559a52fcc1bb2eeb6c54b1da4a408ae84332b3dbde1ba85aa9dabe` (`243` changed bytes vs W31)
- **Island reservation:** `0x8405d800..0x8405e000` (unreserved zero island in W31; `.rs_routes` + `.rs_text` occupy `270` bytes).

## What W32 Source-Reconstructs

All four native bootstrap resource setters in `firmware/npu/bootstrap-resources/` (`resources.c`, `routes.S`, `setters.S`, `resources.ld`):

| Setter | Mailbox Op | Native Entry | Bytes | SRAM Cell | C Store Function | Transform |
|---|---:|---|---:|---|---|---|
| `txcheck` | 32 | `0x8400e30e` | 34 | `0x3e90469c` | `w32_store_txcheck` (`0x8405d8dc`) | `(incoming & 0x3fffffff) | 0x40000000` |
| `pkt` | 8 | `0x8400dbbe` | 80 | `0x3e90396c` | `w32_store_pkt` (`0x8405d8f0`) | Direct 32-bit word |
| `txpkt` | 23 | `0x8400e2bc` | 82 | `0x3e902ab8` | `w32_store_txpkt` (`0x8405d8fa`) | Direct 32-bit word (in-range + OOB path) |
| `ba` | 7 | `0x8400dc0e` | 80 | `0x3e902ce4` | `w32_store_ba` (`0x8405d904`) | Direct 32-bit word |

## Offline Verification Summary

- **Stationary Reference & Hosted C (`SOURCE.json`):** `-DW32_REFERENCE` reproduces `276/276` stock setter bytes bit-for-bit; hosted `resources.c` passed all 7 boundary/masking cases.
- **Checked Linux Loader (`PAIR.json`):** Accepted candidate and repeat; refused all 5 malformed pairings pre-copy; refused production selection (`Selected raw CODE/DATA pin mismatch`); rejected all 15 structural bit-flip controls.
- **TX7 Ordering & Inherited W25-W31 Sections (`ORDERING.json`):** TX7 `rx-publish.S` fences and every W25-W31 section verified byte-identical.
- **Isolated RV32 CPU Cases (`SETTER_CASES.json`):** All 16 in-range and out-of-range (`>= 0xc0000000`) Unicorn RV32 cases matched W31 resident words and `FUN_ram_840048f4` diagnostic calls identically while executing stores inside `.rs_text`.
- **REA 7.0.0 / Ghidra 12.2 Linked ELF Analysis (`LINKED.json`):** Independently decompiled and verified all 9 linked C store & route symbols in `resources.elf`.
- **Full Paired AArch64 PCI + 8-Hart RV32 Session (`SESSION.json`):** Unmodified compiled `mt7996e.ko`/`mt76.ko`/`airoha_npu.ko`/`mt76-connac-lib.ko` executed all 6 ordinary SETs + DISCOVER/BIND/STOP/STATUS through W32's four C store functions (`w32_store_txcheck` -> `w32_store_pkt` -> `w32_store_txpkt` -> `w32_store_ba`), producing identical resident cell hashes, 28,672 halfword clear, 65,536 L2 clear, 2,048 RX ID descriptor events, `epoch=1/mask=0xff` 8-hart park, and `airoha_npu_wlan_init_session` return (`0`) to `mt76_npu_init` (`285274604`).

## Honest Boundary

Offline CPU-side emulation with modeled kernel services only (`physical: false`, `production_selected: false`). Does not prove physical DMA/TXFREE retirement, GIC IRQ assertion, deployable FIT, or board traffic.
