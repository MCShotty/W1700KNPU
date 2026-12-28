# W1700K NPU Firmware & Provider Components (`firmware/npu/`)

**R6 counter update.** Use the [QDMA v4 Ethernet overlay](../../research/checkpoints/2026-12-28-tx8-g2-direct/REPORT.md) and [release 10 radio patches](../../research/checkpoints/2026-12-28-tx8-counters/REPORT.md) with the unchanged r6 RV32 pair. The checked dispatcher still refuses PPE selector 4. The optional wired and Wi-Fi accounting backend uses two regular QDMA families. The driver can independently check direct G2 IDs per wired bank, or run paired diagnostics. Both G2 modes default to off. The WMM guard uses radio TX airtime alongside host completions. Read [the matched inputs](../tx8-r6.json) before preparing the candidate.

**R6 radio update.** [WMM replay and performance controls](../../research/checkpoints/2026-12-28-tx8-admission/REPORT.md) cover the mt76 release 9 companion patch. The radio revision changes TXFREE cleanup and adds an opt-in best-effort burst limit. R6 CODE and DATA retain their previous hashes. Use the updated manifest and matching modules.

**Opt-in TX8 r6.** [Verified group mapping and ring geometry](../../research/checkpoints/2026-12-28-tx8-triband/REPORT.md) use 1,024 host entries per group and downstream depths of 512/1,024. The dual-HIF startup gate requires the r6 radio queue layout. Never mix r5 and r6 modules or payloads.

**December 28 update.** The [TX8 r5 candidate](../../research/checkpoints/2026-12-28-tx8-live-rro/REPORT.md) adds the guarded [live RRO path](tx8-rro.c) and [cold setup checks](tx8-guard.h) to the [first-start and PPE work](../../research/checkpoints/2026-12-28-tx8-first-start/REPORT.md). Only TX8 defines `W1700K_TX8`. Export the [matched provider and firmware](../tx8.json) together. The default TX7 pair below is unchanged.

**Reconciled:** 2026-12-07  
**Shipping Lock:** `r38728-merged-3e2654d3e6-tx7` (`fcc181b2`, profile `mt7996-native-cold-v3`, loader ABI `2`)  
**Master RE Architecture & Address Map:** [docs/NPU_REVERSE_ENGINEERING_MAP.md](../../docs/NPU_REVERSE_ENGINEERING_MAP.md)

This directory holds:
1. The **26** freestanding RV32 C sources compiled into `libw1700k-npu.a` by [Makefile](Makefile), plus the shipping TX7 standalone adapters ([cold-ring-gate.c](cold-ring-gate.c), [rx-publish.S](rx-publish.S), [rx-publish.ld](rx-publish.ld)).
2. The **31** host-side C/H files copied into the canonical Linux `airoha_npu.ko` provider (pinned by SHA-256 in [firmware/source-lock.json](../source-lock.json)).
3. The **21** experimental RV32 source-reconstruction subdirectories (`rx-ring/` through `runtime-pops/`, `0x8405403c`..`0x8405e800`, `production_selected: false`).
4. The **8** protocol, ABI, and ownership contract documents.

> **Evidence boundary:** Offline compilation, checked-loader replay, Unicorn RV32 emulation, and ARM64 module tests verify software ordering and CPU-side ownership only. Physical DMA/TXFREE retirement, electrical RX-to-GIC IRQ assertion, device-origin radio `READY`, a sealed December FIT image, and real-client Wi-Fi traffic remain open.

---

## 1. Shipping RV32 Core Archive (`Makefile` — 26 Objects)

[Makefile](Makefile) compiles 26 freestanding `rv32imac_zicsr` (`ilp32`, `-Os -Wall -Wextra -Werror`) objects into `.local/npu-core/libw1700k-npu.a`:

| Group | Sources | Role |
| --- | --- | --- |
| **Barrier, Admission & V2 Control** | `barrier.c`, `admission.c`, `control-v2.c`, `startup.c`, `allocator.c` | 8-hart barrier & coordinator admission gate, `NQC2`/`NQR2` 80-byte V2 control protocol (`0x27` caps; `SAFE_RECLAIM`/`RESTART` clear), cold startup/allocator checks. |
| **Bootstrap & Cold Setup** | `bootstrap.c`, `bootstrap-v2.c`, `cold-setup.c` | 6-message MT7996 bootstrap gate, V2 BIND ordering, `NCS2`/`NCR2` 80-byte authenticated cold-command lane. |
| **Cold Resource Owners** | `cold-page.c`, `cold-packet.c`, `cold-indication.c`, `cold-tx.c`, `cold-descriptor.c`, `cold-tx-buffer.c`, `cold-rx-event.c`, `cold-txdone.c`, `cold-rx-pcie.c`, `cold-pcie-tail.c`, `cold-inode.c` | Retained one-shot ownership & readback-gated publication for BA/page rings, packet claims, 1,536 indication records, TX0/TX2/token limit, descriptor GETs, API21 TX buffers, API22 RX-event enrollment, DESC10/TXDONE, RX-PCIe, PCIe-tail, and INODE frames. |
| **RRO & Tunnel / GDMA** | `rro-lifetime.c`, `rro-native.c`, `rro-wire.c`, `rro-session.c`, `gdma.c`, `tunnel-header.c`, `tunnel-packet.c` | V3 RRO ownership journal (`30,588 B` session, 139 extents / 129 publications), typed RRO codec/wire broker, GDMA bounds, SRv6/tunnel header & packet extent checks. |

### Shipping TX7 Checked Pair (`tools/build_npu_pair.py` — 23 Linked Components, 173 Hooks)

[tools/build_npu_pair.py](../../tools/build_npu_pair.py) and [tools/npu_image.py](../../tools/npu_image.py) assemble the shipping TX7 pair from the pinned stock vendor blobs (`122,336 B` CODE `e743d1b5…`, `3,084 B` DATA `61a75afb…`) plus 23 linked RV32 components:
- 21 base/cold-owner/RRO/tunnel components (`base`, `bridge`, `reset`, `allocator`, `txdone`, `order`, `headers`, `egress`, `packets`, `cold-pages`, `rx-stats`, `cold-packets`, `cold-tx`, `cold-descriptor`, `cold-tx-buffer`, `cold-rx-event`, `cold-txdone`, `cold-rx-pcie`, `cold-pcie-tail`, `cold-inode`, `rro-wire`), including TXDONE retry (`0x8400b0a8`/`0x8400b1e8`) and RX0 defer (`0x8400a5b6`).
- `cold-rings` ([cold-ring-gate.c](cold-ring-gate.c) at `0x84047000`, hooking `0x8400e37a`): parks the coordinator before Linux publishes cold ring addresses (`tx6`).
- `rx-publish` ([rx-publish.S](rx-publish.S) / [rx-publish.ld](rx-publish.ld) at `0x8405402c`, hooking `0x8400f5fe`): orders descriptor metadata before ownership and ownership before producer index on both host RX rings (`tx7`).
- Resulting pins: CODE `3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b` (`1,099,244 B`), DATA `0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf` (`25,728 B`), manifest `52d0b81e…`.

---

## 2. Canonical Linux Provider Sources (31 Synced Files)

Pinned under `component_sources` in [firmware/source-lock.json](../source-lock.json) and installed into `target/linux/airoha/files-6.18/drivers/net/ethernet/airoha/w1700k/` for `airoha_npu.ko`:
- **Host C modules (10):** `provider-main.c`, `control-client.c`, `control-v2-client.c`, `linux-control.c`, `cold-client.c`, `rro-client.c`, `rro-lifetime.c`, `rro-native.c`, `rro-session.c`, `rro-wire.c`.
- **Shared headers (20):** `admission.h`, `barrier.h`, `bootstrap.h`, `control-client.h`, `control-v2.h`, `linux-control.h`, `cold-setup.h`, `cold-descriptor.h`, `cold-inode.h`, `cold-packet.h`, `cold-pcie-tail.h`, `cold-rx-event.h`, `cold-rx-pcie.h`, `cold-tx.h`, `cold-tx-buffer.h`, `cold-txdone.h`, `rro-lifetime.h`, `rro-native.h`, `rro-session.h`, `rro-wire.h`.
- **Kernel shim (1):** `kernel-include/stdint.h` (scoped solely to selected kernel provider objects).

---

## 3. Experimental RV32 Source-Reconstruction Subdirectories (21 Dirs)

These subdirectories progressively replace proprietary RV32 routines with compiled C/RV32 assembly in experimental descendant pairs (`production_selected: false`, non-overlapping VMA windows `0x8405403c`..`0x8405e800`; `0x84056000` is reserved by TX7's packet-header component):

| Directory | VMA Reservation | Hooked / Stationary Stock Sites | Summary | Status |
| --- | --- | --- | --- | --- |
| `rx-ring/` | `0x8405403c` (`<=0x200`) | `0x8400f528` | Host RX ring scheduler (`w1700k_rx_ring_publish`) | Qualified (exp) |
| `rx-staging/` | `0x84054200` (`<=0x400`) | `0x840064b4`/`651c` | 358 B RX staging enqueue (`w1700k_rx_enqueue`) | Qualified (exp) |
| `rx-reader/` | `0x84054400` (`<=0x1c00`) | `0x8400c284` | Composed indication reader & single-owner block credits (`w1700k_rx_read`) | Qualified (exp) |
| `rx-consumer/` | `0x84054b00` (`<=0x1500`) | `0x8400e636`/`f8be`/`4d0e` | Secondary 128-entry staging FIFO consumer (`w1700k_stage_enter`) | Qualified (exp) |
| `rx-primary/` | `0x84055200` (`<=0xe00`) | `0x8400a3f6`, defer `0x8400a5b6` | Primary 512-entry two-lane FIFO consumer (`rxp_consume`) | Qualified (exp) |
| `cold-prefix/` | `0x84055600` (`194 B`) | `0x8400e336`..`e37a` | W17 cold setup prefix before `cold-ring-gate` | Qualified (exp) |
| `cold-init/` | `0x84055800` (`536 B`) | Replaces W17 calls | W18 cold-start leaves (`l2_init`, `tables_init`, `aux_init`) | Qualified (exp) |
| `rx-startup/` | `0x84055b00` (`696 B`) | Stationary `0x8400b928`, `0x8400baae` | W19–W21 `id_ring`, `memfill`, `ring_lookup`, `rx_setup` | Qualified (exp) |
| `rx-buffers/` | `0x84057000` (`144 B`) | Startup target `0x84055bf2` | W22 startup ordinary ID pop (runtime `0x84004c16` stays native) | Qualified (exp) |
| `band-handoff/` | `0x84057200` (`48 B`) | `0x84009f58`/`9f9e`/`f386`/`f508` | W23 two-band TX cursor publisher & packed record | Qualified (exp) |
| `band-forward/` | `0x84057400`..`58000` (`514 B`) | `0x84009eb6` | W23 two-band TX forwarder (`w23_band_forward`) | Qualified (exp) |
| `outer-service/` | `0x84058800`..`58c00` (`490 B` C) | `0x84009da4` | W24 ordinary two-ring outer RX service (`w24_rx_service`) | Qualified (exp) |
| `id-return/` | `0x84058c00`..`59000` (`78 B` C) | `0x84004baa` (in `0x84004b96`) | W25 regular CPU-owned RX ID return (`w25_put_owned`) | Qualified (exp) |
| `pool-init/` | `0x84059000`..`59800` (`58 B` C) | `0x84004e42`/`4ed2`/`4ef6`/`4f1e` | W26 cold regular (28,672) & secondary (16,384) pool fills | Qualified (exp) |
| `secondary-return/` | `0x84059800`..`59c00` (`56 B` C) | `0x84004d22` (in `0x84004d0e`) | W27 secondary CPU-owned RX ID return (`w27_put_owned`) | Qualified (exp) |
| `pool-setup/` | `0x8405b000`..`5b800` (`82 B` C) | `0x84004ccc` (66 B), `0x84004e76` (212 B) | W28 complete cold pool setup & standalone descriptor init | Qualified (exp) |
| `bootstrap-delivery/` | `0x8405c000`..`5c800` (`10 B` C) | `0x8400fb2e..ff88` (6 wrappers) | W29 joined Linux provider → 6 RV32 bootstrap callbacks | Qualified (exp) |
| `bootstrap-scalars/` | `0x8405c800`..`5d000` (`28 B` C) | `0x8400dace` (100 B), `0x8400dcc0` (26 B) | W30 5 scalar ops + paired PCI probe through 6 callbacks | Qualified (exp, `main`) |
| `resource-wait/` | `0x8405d000`..`5d800` (`10 B` C) | `0x84004f0a`, `0x84004f16` | W31 read-only `TXcheck` (`0x3e90469c`) wait reader + public provider return (12/12 workers) | Qualified (exp) |
| `bootstrap-resources/` | `0x8405d800`..`5e000` (`50 B` C + `220 B`) | `0x8400e30e`/`dbbe`/`e2bc`/`dc0e` | W32 all 4 bootstrap resource setters in C (`txcheck`, `pkt`, `txpkt`, `ba`) | Qualified (exp) |
| `runtime-pops/` | `0x8405e000`..`5e800` (`238 B` C + `24 B`) | `0x84004c16`, `0x84004d9a` (TX7 hooks preserved) | W34 runtime primary (`0x84004c16`) & secondary (`0x84004d80`) RX ID pops in C | Qualified (exp) |

---

## 4. Protocol & Ownership Contract Documents

All 8 contracts retain their original wire/ABI specifications and carry reconciled 2026-12-07 integration notes:

- [ADMISSION_ABI.md](ADMISSION_ABI.md) — Coordinator admission gate & V1 `NQC1`/`NQR1` 64-byte baseline (integrated in canonical TX7 `base` component; `SAFE_RECLAIM`/`RESTART` remain clear).
- [CONTROL_CLIENT_CONTRACT.md](CONTROL_CLIENT_CONTRACT.md) — Host V1 control client (`control-client.c/.h`, linked into `airoha_npu.ko` beneath V2).
- [CONTROL_V2_CONTRACT.md](CONTROL_V2_CONTRACT.md) — V2 `NQC2`/`NQR2` 80-byte identity/sequence protocol (`0x27` caps, canonical in TX7 & `airoha_npu.ko`).
- [BOOTSTRAP_CONTRACT.md](BOOTSTRAP_CONTRACT.md) — 6-message MT7996 cold bootstrap policy (`bootstrap.c`, canonical in TX7).
- [BOOTSTRAP_V2_CONTRACT.md](BOOTSTRAP_V2_CONTRACT.md) — V2 cold-bootstrap BIND gate (`bootstrap-v2.c`, folded into canonical V2 server & TX7).
- [LINUX_CONTROL_CONTRACT.md](LINUX_CONTROL_CONTRACT.md) — `airoha_npu.ko` mutex-serialized V2 executor & `NCS2`/`NCR2` cold-command lane (`linux-control.c`, `cold-client.c`, `provider-main.c`).
- [RRO_LIFETIME_CONTRACT.md](RRO_LIFETIME_CONTRACT.md) & [RRO_LIFETIME_REQUIREMENTS.md](RRO_LIFETIME_REQUIREMENTS.md) — V3 RRO ownership journal, BA binding, tracked NAPI/IRQ/PCI CPU cleanup, and checked CLOSE ack.

---

## 5. Build & Verification Commands

```sh
# Build all 26 RV32 core objects into .local/npu-core/libw1700k-npu.a
make -C firmware/npu

# Rebuild and verify the shipping TX7 checked CODE/DATA pair
PYTHONPATH=.local/npu-reset/python-lib make -C firmware/npu pair
PYTHONPATH=.local/npu-reset/python-lib make -C firmware/npu pair-check

# Run the complete repository test suite (708 tests)
PYTHONPATH=.local/npu-reset/python-lib python3 -m unittest discover -s tests
```

For full chronological history of how each component was built and verified, see [docs/W1700K_STOCK_PORT_LEDGER.md](../../docs/W1700K_STOCK_PORT_LEDGER.md) and [docs/NPU_REVERSE_ENGINEERING_MAP.md](../../docs/NPU_REVERSE_ENGINEERING_MAP.md).
