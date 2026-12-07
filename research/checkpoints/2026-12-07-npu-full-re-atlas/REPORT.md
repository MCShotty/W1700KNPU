# Full Offline RV32 Binary, Resource-User, MMIO, and IRQ/Drain RE Atlas

- **Date:** 2026-12-07
- **Status:** Offline static disassembly + Ghidra decompiler + Linux `airoha_npu.c` cross-reference (`physical: false`).
- **Stock RV32 binary:** `.local/npu-quiescence/firmware/en7581_MT7996_npu_rv32.bin` (`122336` bytes, SHA-256 `e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643`)
- **Stock DATA binary:** `.local/npu-quiescence/firmware/en7581_MT7996_npu_data.bin` (`3084` bytes, SHA-256 `61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1`)
- **Ghidra listing SHA-256:** `2463d12cd1fb95f4731089618b48206a3b2dacbe6a7b13063c0c66ee1a1b04e3`

## 1. Complete 424-Function Coverage Summary

- Total cataloged stock functions: **424** (`0x84000000` .. `0x8401a2ea`, `107242` bytes, `36352` RV32IC instructions; `15094` bytes `.rodata`/tables).
- Unlisted code gaps between Ghidra function extents: **53** gaps totaling **8644** bytes (including two newly discovered `pkt` readers at `0x8400a7c4` and `0x8400a8b6` inside the `0x8400a7bc..0x8400ac30` gap).
- Shipping **TX7 (`fcc181b2`)** patches **54** stock functions (`702` changed bytes inside stock `.text`).
- Experimental **W31** touches **70** stock functions (`840` changed bytes inside stock `.text`, `35` spans beyond TX7), leaving **354** untouched native stock functions.

| Subsystem | Functions | Bytes | TX7 Hooked | W31 Touched |
|---|---:|---:|---:|---:|
| `wlan_offload_core` | 197 | 40068 | 15 | 21 |
| `rro_ba_reorder` | 37 | 12360 | 12 | 14 |
| `debug_printf_console` | 46 | 11022 | 7 | 8 |
| `fe_qdma_ppe_offload` | 27 | 9550 | 1 | 2 |
| `libc_math_runtime` | 10 | 8646 | 0 | 0 |
| `rx_pool_and_rings` | 25 | 8162 | 6 | 10 |
| `irq_plic_timer` | 19 | 3312 | 3 | 3 |
| `mailbox_rro_config` | 14 | 2812 | 2 | 2 |
| `tx_pool_and_txdone` | 7 | 2662 | 3 | 5 |
| `boot_reset_dispatch` | 6 | 2460 | 2 | 2 |
| `soc_pcie_platform` | 7 | 2390 | 0 | 0 |
| `mailbox_ipc` | 14 | 1250 | 2 | 2 |
| `sync_spinlock` | 9 | 1118 | 0 | 0 |
| `wlan_wfdma_and_irq` | 3 | 976 | 1 | 1 |
| `npu_core_control` | 3 | 454 | 0 | 0 |

## 2. Exhaustive Four-Cell Resource User Closure (`RESOURCE_USERS.json`)

Cross-checked against W31 `INVENTORY.json` (**27** distinct stock functions across the four SRAM cells):

| Cell | SRAM Address | Op | Setter Entry | Static Functions | W31 Inventory Match | W31 Bounded Window Events |
|---|---|---:|---|---:|---|---:|
| `txcheck` | `0x3e90469c` | `32` | `0x8400e30e` | 3 | `True` (W31=3, Atlas=3) | 4 |
| `pkt` | `0x3e90396c` | `8` | `0x8400dbbe` | 14 | `False` (W31=13, Atlas=14) | 2 |
| `txpkt` | `0x3e902ab8` | `23` | `0x8400e2bc` | 5 | `True` (W31=5, Atlas=5) | 2051 |
| `ba` | `0x3e902ce4` | `7` | `0x8400dc0e` | 6 | `True` (W31=6, Atlas=6) | 2 |

**Why `pkt` and `ba` have zero reads in W31's bounded public-return window:**
- Every static reader of `pkt` (`0x3e90396c`) and `ba` (`0x3e902ce4`) resides in runtime RX/TX/BA/RRO packet-handling and post-endpoint descriptor/ring routines that are only entered *after* `airoha_npu_wlan_init_session` returns to `mt76_npu_init` and `mt76` configures queues, RRO, and active Wi-Fi rings.
- By contrast, `txcheck` (`0x3e90469c`) is polled immediately by the cold builder (`0x84004e76` / W31 `0x8405d030`) to clear 28,672 halfwords, and `txpkt` (`0x3e902ab8`) is read immediately by the cold RX descriptor initializer (W19 `0x84055bc6` / `0x84055c3c`, 2,049 reads).

## 3. Hardware MMIO & 8-Hart Map (`MMIO_ATLAS.json`)

- Verified `gp` base from `rv32_reset`: **`0x3e9013a8`**.
- 8 RV32 harts (`mhartid` 0..7) use 16 KiB stacks from `0x84021e00` to `0x8403de00`; hart 0 clears BSS `0x3e900c10..0x3e904754` unless `0x1ec0c140 == -1`.

| MMIO Block | Range | Distinct Registers | Description |
|---|---|---:|---|
| `plic` | `0xc000000..0xc300000` | 7 | RISC-V PLIC interrupt controller (priorities, enables, claim/complete) |
| `npu_core` | `0x1ec00000..0x1ec03000` | 11 | NPU core / L2 / CSR control registers |
| `npu_spinlock` | `0x1ec03000..0x1ec04000` | 6 | NPU hardware spinlock unit (0x1ec03000 lock/0x1ec03180 acquire/0x1ec03200 release) |
| `npu_cluster_dbg` | `0x1ec04000..0x1ec0c000` | 2 | NPU cluster boot / PC debug / system control |
| `npu_mbox` | `0x1ec0c000..0x1ec0d000` | 15 | NPU host/RV32 mailbox & MIB registers (host offset 0x30c000) |
| `npu_wlan_ring_irq` | `0x1ec0d000..0x1ec0e000` | 10 | NPU WLAN TX/RX rings & host RX-done IRQ status/mask (host offset 0x30d000) |
| `npu_misc` | `0x1ec0e000..0x1ec10000` | 1 | NPU auxiliary control / bus registers |
| `npu_timer_offload` | `0x1ec10000..0x1ec20000` | 48 | NPU timers / watchdog (host 0x310100) & WLAN offload/RRO accelerator registers |
| `pcie_bus_bridge` | `0x1fa00000..0x1fb00000` | 12 | PCIe RC / SerDes / bus bridge registers |
| `soc_scu` | `0x1fb00000..0x1fb30000` | 4 | AN7581 SoC SCU / chip ID / clock / reset control |
| `gdma_ppe_aux` | `0x1fb30000..0x1fb40000` | 4 | GDMA / PPE auxiliary offload control |
| `fe_qdma_ppe` | `0x1fb50000..0x1fb60000` | 104 | Frame Engine / CDM / GDM / PPE / QDMA offload engine registers |
| `uart_systick` | `0x1fbf0000..0x1fc00000` | 7 | UART / console / system timer registers |
| `mt7996_pcie_wfdma` | `0x1fc00000..0x1fc60000` | 6 | MT7996 PCIe BAR0 / WFDMA direct register windows (bands/rings) |

## 4. Exact Software vs Physical-Silicon Boundary (`IRQ_AND_DRAIN_ANALYSIS.json`)

- **RX Producer -> Host GIC SPI 118/119 (INTID 150/151):** Software/firmware registers (`0x1ec0d030` status, `0x1ec0d034`/`0x1ec0d038` masks bits 16/17, `0x1ec0d180..` RX ring pointers, TX7 `rx-publish.S` `fence w,w`, Linux `airoha_npu_wlan_irq_*_checked`) are 100% mapped. Electrical GIC assertion, live `REG_IRQ_STATUS` race behavior, and coherent physical DMA visibility remain physical-hardware-only gates.
- **Generation-Matched 5-Engine DMA/TXFREE Drain:** All 5 engine register groups (MT7996 PCIe/WFDMA `0x1fc0/2/4xxxx`, NPU WLAN rings `0x1ec0d080..`, Frame Engine/QDMA/PPE `0x1fb5xxxx`, Mailbox `0x1ec0c000..`, Hardware spinlocks `0x1ec03000..` IDs `0x13`/`0x14`/`0x1c`/`0x1d`) and 8-hart software parking (`epoch=1, mask=0xff`) are mapped and emulated offline. Physical DMA idle and live TXFREE retirement remain hardware-only gates.
