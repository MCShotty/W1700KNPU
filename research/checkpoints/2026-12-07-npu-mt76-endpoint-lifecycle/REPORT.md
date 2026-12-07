# W33: `mt76` Endpoint Lifecycle Past Public Provider Return on Live W32 RV32 Guest

- **Date:** 2026-12-07
- **Status:** Offline compiled AArch64 (`mt7996e.ko`, `mt76.ko`, `airoha_npu.ko`, `mt76-connac-lib.ko`) paired with live reset-started 8-hart **W32** RV32 guest (`physical: false`, `fabricated_radio_ready: false`).
- **W32 CODE SHA-256:** `41dc813113559a52fcc1bb2eeb6c54b1da4a408ae84332b3dbde1ba85aa9dabe`
- **Honest stop boundary:** `mt7996_mcu_init` — Genuine unmodeled MT7996 radio MCU hardware boundary; no fabricated READY or physical radio replies.

## Lifecycle Progression Past W31/W32 Public Provider Return

- `airoha_npu_wlan_bind_endpoint_session` entered: **1** time(s).
- `mt76_npu_init` returned to `mt7996_pci_probe`: `[{'resume_pc': '0x1500086c', 'result': 0, 'wire_count': 12}]`.
- Total live RV32 NPU mailbox exchanges executed: **23** (up from 10 in W31/W32 bounded public-return!).
- Total compiled `mt76`/`mt7996` queues constructed: **16**, coherent DMA allocations: **24**, streaming pages: **7680**, BAR0 MMIO writes: **153**.
- Companion dual-HIF recognition & setup: `[['write', 2147483649], ['read', 2147483649], ['read', 2147483649]]` (15 companion PCI actions).
- W32 freestanding C setter calls observed: `['w32_store_txcheck', 'w32_store_pkt', 'w32_store_txpkt', 'w32_store_ba']`; W31 C reader calls: **2**.
- Runtime RX ID pop calls observed during endpoint/DMA init: `{'primary_0x84004c16': 0, 'secondary_0x84004d80': 0}`.

## Downstream Four-Cell Resource Observations (`DOWNSTREAM_RESOURCES.json`)

| Cell | SRAM Address | Total Writes | Total Reads | Post-Session Reads (`wire >= 10`) | Read Sites |
|---|---|---:|---:|---:|---|
| `txcheck` | `0x3e90469c` | 2 | 2 | 0 | `w31:resource-wait@0x8405d030` (2) |
| `pkt` | `0x3e90396c` | 2 | 0 | 0 | none |
| `txpkt` | `0x3e902ab8` | 2 | 2049 | 0 | `w19:rx-consumer@0x84055bc6` (1), `w19:rx-consumer@0x84055c3c` (2048) |
| `ba` | `0x3e902ce4` | 2 | 0 | 0 | none |

## Honest Boundary

Even across all 23 live NPU mailbox wires through `airoha_npu_wlan_bind_endpoint_session`, `mt76_npu_init` return (`0`), `mt7996_register_device`, `mt7996_dma_init`, and `mt7996_npu_rx_queues_init` (16 queues, 24 coherent allocations, 153 BAR0 writes), the NPU remains in closed admission (`parked=0xff` across all 3 `STATUS` replies `[255, 255, 255]`) so `pkt` (`0x3e90396c`) and `ba` (`0x3e902ce4`) remain unread prior to `mt7996_mcu_init` — confirming their static readers (`0x8400b432`, `0x8400b6ba`, `0x8400b7e8`, `0x8400bc02` via `0x8400dd82`) belong to post-MCU Wi-Fi ring/RRO hardware activation.

Stops cleanly at `mt7996_mcu_init` before unmodeled MT7996 radio MCU firmware execution. Does not fabricate radio `READY`, physical GIC SPI 118/119 assertion, physical DMA/TXFREE retirement, or board traffic.
