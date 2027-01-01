# W1700K NPU Reverse-Engineering Architecture & Reconciliation Map

**TX8 r6 on r39987.** The [linked driver replay](../research/checkpoints/2027-01-01-tx8-image/REPORT.md) exercises the current provider, mailbox and reorder-start guard. Under both Clang and OpenWrt GCC the checked path made no generic RX queue callbacks across 128 state combinations. The two controls reached six and five callbacks. The ARM64 wait loops protected a pending transaction after timeout. The 500 ms device response margin, interrupt assertion and physical retirement remain open. The private image packages the same CDM4 v4 CODE/DATA pair. The separate 26-object RV32 archive is not bootable on its own.

**r39977 verification.** The [network payload check](../tests/npu/tx8/check_offload_build.py) can follow the selected FIT through its actual kernel and stripped network modules, including the PPE and per-peer flowtable code. The ucode release change does not affect the checked RV32 workers or driver ABI.

**TX8 r6 · January 1, 2027.** [The r39976 replay](../research/checkpoints/2027-01-01-tx8-network/REPORT.md) checks the current host radio under RCU, then reuses that PHY for the queue check within one decision. A cached preference could not override any of 576 state changes. Ghidra verified the revised Clang image and all 18 direct calls across both drivers. The firmware pair, PPE admission policy, fixed bound destinations and third-WCID restriction are unchanged.

**TX8 r6 · December 31.** The [guest tests](../research/checkpoints/2026-12-31-tx8-virt/REPORT.md) separate radio association, software flow offload and the linked ARM64/RV32 handoff. The standalone link sampler reads nl80211 counters by link ID and current frequency. The original vendor instruction and ownership boundaries are unchanged.

**TX8 r6 · OpenWrt main, December 30.** The [admission path](../research/checkpoints/2026-12-30-tx8-mainline/REPORT.md#hardware-admission) carries an AP QoS hint from netfilter to mac80211, revalidates the firmware-approved pair at an UNBIND hit and publishes one WCID, BSS and output group. The physical band remains distinct from the shared high-band group. Once bound, packets bypass the host selector. The on-demand debugfs reader checks the committed row before reporting the radio. This work changes host code only. The v4 RV32 pair and the clean-room coverage figures below are unchanged.

**TX8 r6 · CDM4 v4.** The [optimized handoff](../research/checkpoints/2026-12-29-tx8-latency/REPORT.md#rx-implementation) keeps the call at `0x84009eb6`, observer at `0x84055000`, and local and external data extents from v3. The new private submitter at `0x84055600` replaces the general writer only for this ordinary RX service. The original writer at `0x8400f1ea` remains in the image for other callers and direct comparison. The paired QDMA v8 driver encodes two independent fallback selectors and two spill bits in each hint byte. The worker checks at most three local sets and a single bounded directory cell. Firmware and Ethernet modules must agree.

**TX8 r6 · CDM4 v3.** The [placement map](../research/checkpoints/2026-12-29-tx8-placement/REPORT.md#memory-and-ownership) supersedes v2 for that build. The gate, hints, 512 leases, sequence words, cache and 64-bit totals remain in local SRAM. The checked CODE window reserves `[0x84110000,0x84150000)` for an index written by Linux. Only hart 2 reads its modeled uncached alias. The shared header starts at local offset `0x4758`, after the one-use host claim. The worker can bypass local searches for groups with exclusively indexed leases. Verify alias visibility and ownership on the board.

**TX8 r6 · CDM4 v2 and MLD role changes.** The [v2 map](../research/checkpoints/2026-12-29-tx8-scale/REPORT.md) supersedes the 128-slot range below. 512 owner/key records at `0x3e905000` share 128 set sequence words at `0x3e904e00`. The counter segments start at `0x3e904800`, `0x3e906500` and `0x3e907100`. The loader descriptor and scratch remain outside those regions. The two firmware transmit roles can change as station membership changes. Gemtek’s HIF helper at text offset `0x80d0` searches three peer pointers to replace a departing role. Its host update cannot establish MCU acceptance.

**TX8 r6 · Three radio requests and CDM4.** The [December 29 checkpoint](../research/checkpoints/2026-12-29-tx8-air-cdm4/REPORT.md) separates the two MCU-approved transmit WCIDs from the three physical links. The optional STR path serializes trials and validates the target band through TXS. Ordinary hart 2 service at `0x84009da4` now calls `0x84055000` from `0x84009eb6`. The wrapper preserves `0x8400f1ea` and accounts successful calls in `[0x3e904800, 0x3e905c28)`. The recovery walk and host-copy path bypass this hook. A clean r6 image has 24 components and 174 hooks. Shipping TX7 and the clean-room reconstruction totals are unchanged.

**TX8 r6 · December 29.** The [r6 multi-link forwarding](../research/checkpoints/2026-12-29-tx8-mlo/REPORT.md) update carries the client’s NSTR partner IDs from hostapd into the MT7996 EHT station record. Factory `UniCmdStaRecEhtMld` at module offset `0xb11c0` builds a physical-band STR matrix in bytes 7–9 and copies EML capabilities into bytes 10–11. The r6 AP now selects a transmit station before locking the queue. The firmware accepts the primary and secondary link WCIDs for each client, independently of the number of radios.

**TX8 r6 QDMA v4.** [Direct G2 accounting](../research/checkpoints/2026-12-28-tx8-g2-direct/REPORT.md) uses two allocation words per bank and preserves bits 0–6 of each ID from the PPE entry to the QDMA selector. The replacement driver verifies five tags on each requested bank before standalone accounting. The v3 paired diagnostics remain available in a separate mode.

**TX8 r6 QDMA v3.** [The G2 trace](../research/checkpoints/2026-12-28-tx8-g2/REPORT.md) supersedes the earlier interpretation of the register at offset `0x800`. Bit 31 enables counting, bit 3 selects CPU RX and bits 0–2 include drops. The stock frame engine initializes G2 to mode 5. A forced table lookup sets bit 6 of the tag while the counter reader requests the original index. The v3 driver paired the two candidates for diagnostics only.

**TX8 r6 statistics.** The [wireless selector-4 callback and QDMA accounting](../research/checkpoints/2026-12-28-tx8-counters/REPORT.md) use separate interfaces. The wireless firmware callback at `0x84005df2` leaves the statistics address empty. Factory HIR 0xe code packs two group IDs into IB2 bits 23 through 13. The [r6 QDMA v2 driver](../research/checkpoints/2026-12-28-tx8-wifi-accounting/REPORT.md) uses both fields, with independent LAN and WAN pools. The factory kernel initializes `TCSUPPORT_DP_MVAL` to `0x4665a361` with its second word zero, disabling the separate seven-bit allocation branch. Per-class TX airtime comes from the MT7996 station event.

**Factory profile update.** [Focused admission analysis](../research/checkpoints/2026-12-28-tx8-admission/REPORT.md) recovers `BSSACM` at 0x00283f40 and the diagnostic call at 0x00283f8c in the ARM64 Wi-Fi module. WMM admission, AP queue timing and the RV32 worker admission gate have distinct roles.

**TX8 r6 correction.** [Factory queue selection](../research/checkpoints/2026-12-28-tx8-triband/REPORT.md) uses masks 0x01 and 0x06 for the two active data rings. Thus radio bands 1 and 2 share group 1. The unused register 0xd4430 is rejected by the stock NPU predicate. Treat the July group-0 alias description as a superseded hypothesis.

**December 28 update.** [TX8 r5](../research/checkpoints/2026-12-28-tx8-live-rro/REPORT.md) adds per-session signature reset after first admission and reduces cold setup work. The [initial TX8 experiment](../research/checkpoints/2026-12-28-tx8-first-start/REPORT.md) covers function 5 SET and first launch. The addresses and hashes below describe TX7. Use the matching TX8 manifest for its linked addresses.

**Reconciled:** 2026-12-07  
**Canonical Workspace:** `/home/captain/W1700KNPU` (`Ubuntu` WSL2 on `D:\WSL\Ubuntu`)  
**Shipping Lock:** `r38728-merged-3e2654d3e6-tx7` (lock `fcc181b2`, Linux `6.18.64`, `mt76` `r7`, profile `mt7996-native-cold-v3`)  
**Main Branch:** `main` (includes shipping TX7 `fcc181b2` + verified **W12–W34** + **Full RV32 RE Atlas** + **W33** endpoint lifecycle; `708/708` tests OK)

This document is the single reconciled map of all reverse-engineering artifacts in this repository: 243 dated checkpoints under `research/checkpoints/` (55 in Sep, 105 in Oct, 19 in Nov, 64 in Dec 2026), the 26-object RV32 archive and 31 host provider sources under `firmware/npu/`, the 23-component shipping **TX7** checked firmware pair, the 21-directory **W12–W34** experimental RV32 source-reconstruction chain, the 424-function / 237-MMIO full RV32 RE Atlas, the 16 kernel/`mt76` driver patches, and the verified evidence boundaries separating offline emulation from physical hardware qualification.

---

## 1. Stock Vendor Firmware & Memory Layout

Both our pinned upstream base (`r38728`) and the live official OpenWrt snapshot (`r38868-e4f75793b0`, Linux `6.18.66`, verified locally in `.local/openwrt-snapshots/r38868-e4f75793b0/INSPECT.json`) ship the exact same unmodified proprietary vendor NPU blobs:

| Artifact | Size | Base / Aperture | SHA-256 |
| --- | ---: | --- | --- |
| `en7581_MT7996_npu_rv32.bin` (stock CODE) | 122,336 B | `0x84000000` (limit `0x200000`) | `e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643` |
| `en7581_MT7996_npu_data.bin` (stock DATA) | 3,084 B | `0x3e900000` SRAM (limit `0x10000`) | `61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1` |

### Device-Tree Reserved Memory (Stock vs. W1700KNPU)

| Region Name | Official OpenWrt (`r38868`) | W1700KNPU ([an7581-w1700k-ubi.dts](../firmware/overlay/openwrt/target/linux/airoha/dts/an7581-w1700k-ubi.dts)) | Role |
| --- | --- | --- | --- |
| `binary` | `0x84000000` (`0xa00000`) | Same | RV32 CODE image |
| `pkt` | `0x8a000000` (`0x2c00000`) | Same | NPU packet buffer arena |
| `tx-pkt` | `0x8cc00000` (`0x4000000`) | Same | NPU TX packet arena |
| `tx-bufid` | `0x90c00000` (`0x6800`) | `0x90c00000` (`0xe000`) | TXcheck / buffer-ID table |
| `ba` | `0x90c06800` (`0x200000`) | Adjusted after `0xe000` `tx-bufid` | Block-Ack / RRO metadata |
| `dma` | **Absent** | **16 MiB `shared-dma-pool`** (`alloc-ranges` `0x80000000..0xc0000000`, `no-map`) | Retained coherent NPU DMA pool (cold ceiling `13.48 MiB`, `2.52 MiB` modeled headroom) |

---

## 2. Shipping Checked Firmware Pair (TX7 — `fcc181b2`)

The selected production-lock firmware is reproducibly built by [tools/build_npu_pair.py](../tools/build_npu_pair.py) and validated by [tools/npu_image.py](../tools/npu_image.py) (loader ABI v2, image profile `mt7996-native-cold-v3`, package `20261124_p4-r3`):

- **Checked CODE:** `3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b` (`1,099,244 B`)
- **Checked DATA:** `0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf` (`25,728 B`)
- **Manifest:** `52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54`
- **Structure:** **23** linked RV32 components, **173** hooks, **1** bridge constant edit (`0x8401b230`: `58879 → 69632`), SRAM startup header at `0x3e906180`, loader slots at `0x3e906300` (48 B plan), `0x3e906380` (20 B V2 session), `0x3e9063a0` (8 B boot identity), pair tag at CODE offset `0x3f000`, descriptor at DATA offset `0x6400` (128 B).

### Key Functional Changes Over Stock Vendor Blobs in TX7

1. **Checked Boot & Admission / Barrier (`base`, `bridge`, `reset`, `allocator`):** Strict cold startup, V2 control identity (`NQC2`/`NQR2` 80-byte envelope), 8-hart barrier & admission gate, 68 KiB bridge envelope, checked allocator/reset ordering.
2. **Cold Resource & Wire Ownership (`cold-pages`, `rx-stats`, `cold-packets`, `cold-tx`, `cold-descriptor`, `cold-tx-buffer`, `cold-rx-event`, `cold-txdone`, `cold-rx-pcie`, `cold-pcie-tail`, `cold-inode`, `rro-wire`, `order`, `headers`, `egress`, `packets`):** Enforces ordered cold-setup reservations, BAR0 window bounds, readback-gated publication, and RRO ownership journal (`30,588 B` session, veneers at `0x84100000`/`0x84100004`).
3. **TXDONE Retry & RX0 Defer (`txdone`, hooks at `0x8400b0a8`, `0x8400b1e8`, `0x8400a5b6`):** Retains TXFREE completions when private or host rings are full and preserves lane-0 RX head ownership on refusal (`tx4`).
4. **Cold Ring Startup Gate (`cold-rings`, [cold-ring-gate.c](../firmware/npu/cold-ring-gate.c) at `0x84047000`, hooking `0x8400e37a`):** Parks the coordinator before Linux publishes ring addresses (`tx6`).
5. **RX Publication Ordering Fences (`rx-publish`, [rx-publish.S](../firmware/npu/rx-publish.S) at `0x8405402c`, hooking `0x8400f5fe`):** Orders descriptor metadata before ownership and ownership before producer-index publication on both host RX rings (`tx7`).

---

## 3. Experimental RV32 Source Reconstruction Chain (`firmware/npu/*/`)

All 21 experimental RV32 source-reconstruction directories build on top of TX7 without modifying the shipping lock (`production_selected: false`). Every linked placement occupies a non-overlapping VMA window above `rx-publish` (`0x8405402c`), verified against TX7/parent images through the checked Linux loader and Unicorn RV32 emulation (with live REA 7.0.0 / Ghidra 12.2 corroboration):

| Stage | Source Dir (`firmware/npu/`) | CODE VMA Window | Hooked / Stationary Stock Sites | Reconstructed Scope | Checkpoint & Portable Test | Status |
| --- | --- | --- | --- | --- | --- | --- |
| RX Sched | `rx-ring/` | `0x8405403c` (`<=0x200`) | `0x8400f528` caller sites | Host RX ring scheduler (`w1700k_rx_ring_publish`) | [2026-12-04-rx-delivery](../research/checkpoints/2026-12-04-rx-delivery/REPORT.md) / [test_tx7_rx_delivery.py](../tests/test_tx7_rx_delivery.py) | Qualified (exp) |
| RX Enqueue | `rx-staging/` | `0x84054200` (`<=0x400`) | `0x840064b4`/`651c` FIFO locks | 358 B C RX staging enqueue dispatcher (`w1700k_rx_enqueue`) | [2026-12-04-rx-staging-ingress](../research/checkpoints/2026-12-04-rx-staging-ingress/REPORT.md) / [test_tx7_rx_ingress.py](../tests/test_tx7_rx_ingress.py) | Qualified (exp) |
| RX Reader | `rx-reader/` | `0x84054400` (`<=0x1c00`) | `0x8400c284` entry (`0x8400ac30`/`4d0e`) | Composed RX indication reader & single-owner block credits (`w1700k_rx_read`) | [2026-12-04-rx-reader](../research/checkpoints/2026-12-04-rx-reader/REPORT.md) / [test_npu_rx_reader.py](../tests/test_npu_rx_reader.py) | Qualified (exp) |
| RX Stage | `rx-consumer/` | `0x84054b00` (`<=0x1500`) | `0x8400e636`/`f8be`/`4d0e` | Secondary 128-entry staging FIFO gather/retry/retire (`w1700k_stage_enter`) | [2026-12-04-npu-stage-consumer](../research/checkpoints/2026-12-04-npu-stage-consumer/REPORT.md) / [test_npu_stage_consumer.py](../tests/test_npu_stage_consumer.py) | Qualified (exp) |
| RX Primary | `rx-primary/` | `0x84055200` (`<=0xe00`) | `0x8400a3f6`, defer `0x8400a5b6` | 460 B primary 512-entry two-lane FIFO consumer (`rxp_consume`, preserves lane-0 defer) | [2026-12-04-primary-rx-workers](../research/checkpoints/2026-12-04-primary-rx-workers/REPORT.md) / [test_npu_primary_consumer.py](../tests/test_npu_primary_consumer.py) | Qualified (exp) |
| W17 | `cold-prefix/` | `0x84055600` (`194 B`) | `0x8400e336`..`0x8400e37a` | Cold startup prefix immediately before `cold-ring-gate` (`w17_enter`) | [2026-12-04-npu-cold-admission](../research/checkpoints/2026-12-04-npu-cold-admission/REPORT.md) / [test_npu_cold_admission.py](../tests/test_npu_cold_admission.py) | Qualified (exp) |
| W18 | `cold-init/` | `0x84055800` (`536 B`) | Replaces W17 calls (`0x8400d1a0`/`d1d4`/`981c`) | Three cold-start leaf initializers (`w18_l2_init`, `w18_tables_init`, `w18_aux_init`) | [2026-12-05-cold-init-leaves](../research/checkpoints/2026-12-05-cold-init-leaves/REPORT.md) / [test_npu_cold_init_leaves.py](../tests/test_npu_cold_init_leaves.py) | Qualified (exp) |
| W19–W21 | `rx-startup/` | `0x84055b00` (`696 B`) + `0x8400b928`/`baae` | Stationary return-address callers `0x8400b928`, `0x8400baae` | `w19_id_ring_init`, `w19_memfill`, `w19_ring_lookup`, `w19_rx_setup_9fc8` (2,048 real RX IDs) | [2026-12-05-npu-rx-startup-integration](../research/checkpoints/2026-12-05-npu-rx-startup-integration/REPORT.md) / [test_npu_rx_startup_integration.py](../tests/test_npu_rx_startup_integration.py) | Qualified (exp) |
| W22 | `rx-buffers/` | `0x84057000` (`144 B`) | Startup target `0x84055bf2` (runtime `0x84004c16` stays native) | Ordinary RX ID pop for startup caller (`w19_rx_id_pop_4c16`, 2,048 pops / 144 two-hart histories) | [2026-12-05-npu-buffer-ownership](../research/checkpoints/2026-12-05-npu-buffer-ownership/REPORT.md) / [test_npu_buffer_ownership.py](../tests/test_npu_buffer_ownership.py) | Qualified (exp) |
| W23 | `band-handoff/`, `band-forward/` | `0x84057200` (`48 B`), `0x84057400`..`0x84058000` (`514 B`) | `0x84009eb6`, `9f58`, `9f9e`, `f386` (94 B), `f508` (8 B) | Two-band TX handoff forwarder (`w23_band_forward`) & cursor publisher (`w23_band_publish`) | [2026-12-05-npu-band-handoff](../research/checkpoints/2026-12-05-npu-band-handoff/REPORT.md) / [test_npu_band_handoff.py](../tests/test_npu_band_handoff.py) | Qualified (exp) |
| W24 | `outer-service/` | `0x84058800`..`0x84058c00` (`490 B` C + `20 B`) | `0x84009da4` (4 B public entry) | Two-ring ordinary outer RX service (`w24_rx_service`, calls native `0x84004c16` pop + W23) | [2026-12-05-npu-outer-service](../research/checkpoints/2026-12-05-npu-outer-service/REPORT.md) / [test_npu_outer_service.py](../tests/test_npu_outer_service.py) | Qualified (exp) |
| W25 | `id-return/` | `0x84058c00`..`0x84059000` (`78 B` C + `24 B`) | `0x84004baa` (4 B inside `0x84004b96`) | Regular CPU-owned RX ID return (`w25_put_owned`, retains native acquire/release; 1 held-back slot) | [2026-12-05-npu-id-return](../research/checkpoints/2026-12-05-npu-id-return/REPORT.md) / [test_npu_id_return.py](../tests/test_npu_id_return.py) | Qualified (exp) |
| W26 | `pool-init/` | `0x84059000`..`0x84059800` (`58 B` C + `644 B`) | `0x84004e42`, `4ed2`, `4ef6`, `4f1e` (4x4 B) | Cold regular (28,672) & secondary (16,384) pool fill loops (73,728 halfword stores) | [2026-12-05-npu-pool-init](../research/checkpoints/2026-12-05-npu-pool-init/REPORT.md) / [test_npu_pool_init.py](../tests/test_npu_pool_init.py) | Qualified (exp) |
| W27 | `secondary-return/` | `0x84059800`..`0x84059c00` (`56 B` C + `28 B`) | `0x84004d22` (4 B inside `0x84004d0e`) | Secondary CPU-owned RX ID return (`w27_put_owned`, stat precedes cursor store) | [2026-12-05-npu-secondary-return](../research/checkpoints/2026-12-05-npu-secondary-return/REPORT.md) / [test_npu_secondary_return.py](../tests/test_npu_secondary_return.py) | Qualified (exp) |
| W28 | `pool-setup/` | `0x8405b000`..`0x8405b800` (`82 B` C + `952 B`) | Stationary `0x84004ccc` (66 B), `0x84004e76` (212 B) | Complete cold pool setup & standalone descriptor initializer (15 fixed stores + W26 fills) | [2026-12-05-npu-pool-setup](../research/checkpoints/2026-12-05-npu-pool-setup/REPORT.md) / [test_npu_pool_setup.py](../tests/test_npu_pool_setup.py) | Qualified (exp) |
| W29 | `bootstrap-delivery/` | `0x8405c000`..`0x8405c800` (`10 B` C + `132 B`) | 6 stationary wrappers `0x8400fb2e..ff88` (142 B) | Joined AArch64 provider → 6 RV32 bootstrap callbacks (local value reads in C; setters native) | [2026-12-05-npu-bootstrap-delivery](../research/checkpoints/2026-12-05-npu-bootstrap-delivery/REPORT.md) / [test_npu_bootstrap_delivery.py](../tests/test_npu_bootstrap_delivery.py) | Qualified (exp) |
| W30 | `bootstrap-scalars/` | `0x8405c800`..`0x8405d000` (`28 B` C + `216 B`) | `0x8400dace` (100 B), `0x8400dcc0` (26 B) | 5 scalar ops (`force` flag + `band0` no-op) + paired PCI probe through 6 callbacks | [2026-12-05-npu-bootstrap-scalars](../research/checkpoints/2026-12-05-npu-bootstrap-scalars/REPORT.md) / [test_npu_bootstrap_scalars.py](../tests/test_npu_bootstrap_scalars.py) | Qualified (exp, `main`) |
| W31 | `resource-wait/` | `0x8405d000`..`0x8405d800` (`10 B` C + `44 B`) | `0x84004f0a`, `0x84004f16` (2x4 B in W28 builder) | Read-only `TXcheck` (`0x3e90469c`) wait reader + public provider return to `mt76` (12/12 workers, 155 tests) | [2026-12-05-npu-resource-wait](../research/checkpoints/2026-12-05-npu-resource-wait/REPORT.md) / [test_npu_resource_wait.py](../tests/test_npu_resource_wait.py) | Qualified (exp) |
| Atlas | *(static/RE atlas)* | Full stock `0x84000000`..`0x8401a2ea` | 424 functions + 53 unlisted gaps (8,644 B) + 237 MMIO regs | Exhaustive 4-cell resource closure (2 unlisted `pkt` readers at `0x8400a7bc`/`0x8400a8ac`) & `FUN_ram_8400f8be` HW IRQ doorbell proof | [2026-12-07-npu-full-re-atlas](../research/checkpoints/2026-12-07-npu-full-re-atlas/REPORT.md) / [test_npu_re_atlas.py](../tests/test_npu_re_atlas.py) | Verified (offline) |
| W32 | `bootstrap-resources/` | `0x8405d800`..`0x8405e000` (`50 B` C + `220 B`) | `0x8400e30e` (34 B), `dbbe` (80 B), `e2bc` (82 B), `dc0e` (80 B) | All 4 bootstrap resource setters in C (`txcheck`, `pkt`, `txpkt`, `ba`; `276/276` B ref match, REA/Ghidra + paired session) | [2026-12-07-npu-bootstrap-resources](../research/checkpoints/2026-12-07-npu-bootstrap-resources/REPORT.md) / [test_npu_bootstrap_resources.py](../tests/test_npu_bootstrap_resources.py) | Qualified (exp) |
| W33 | *(AArch64+W32 trace)* | Live W32 guest + compiled `mt76`/`mt7996e` | Past `airoha_npu_wlan_init_session` → `mt7996_mcu_init` | `airoha_npu_wlan_bind_endpoint_session`, `mt76_npu_init` return `0`, 16 queues, 24 coherent allocs, 23 live wires, `pkt`/`ba` unread until post-MCU | [2026-12-07-npu-mt76-endpoint-lifecycle](../research/checkpoints/2026-12-07-npu-mt76-endpoint-lifecycle/REPORT.md) / [test_npu_mt76_endpoint_lifecycle.py](../tests/test_npu_mt76_endpoint_lifecycle.py) | Verified (offline) |
| W34 | `runtime-pops/` | `0x8405e000`..`0x8405e800` (`238 B` C + `24 B`) | `0x84004c16` (4 B), `0x84004d9a` (4 B; preserves both TX7 hooks at `4d80`/`4d92`) | Runtime primary (`w34_primary_pop_c`) & secondary (`w34_secondary_pop_c`) RX ID pops; 29 W24 outer RX scenes (901 pops) + W25/W27 FIFO round-trips + REA/Ghidra | [2026-12-07-npu-runtime-pops](../research/checkpoints/2026-12-07-npu-runtime-pops/REPORT.md) / [test_npu_runtime_pops.py](../tests/test_npu_runtime_pops.py) | Qualified (exp) |

*Note on `0x84056000`..`0x84056fff`:* Reserved by TX7's packet-header component (which is why W22 placed `rx-buffers` at `0x84057000`).  
*Note on local untracked draft helpers:* W31 is now fully qualified across all 12/12 worker roles (`QUALIFIED.json` / `CHECKS.json`, 155 worker tests, 0 skips, plus `tests/test_npu_resource_wait.py`). Pre-existing untracked `research/checkpoints/2026-12-05-npu-resource-wait/guest_control.py` and three untracked TX4 RRO helper files (`research/checkpoints/2026-12-03-tx4-rro-close/{activation.py,launch.py,observe.c}`) remain local and outside qualification.

### Key Architectural Findings From the Full RV32 RE Atlas (`2026-12-07-npu-full-re-atlas`)

1. **Exhaustive 424-function & 53-gap coverage:** All 424 Ghidra stock functions (`0x84000000`..`0x8401a2ea`, `107,242 B`, `36,352` RV32IC instructions; `15,094 B` `.rodata`/tables; verified `gp = 0x3e9013a8`), 53 unlisted code gaps (`8,644 B`), and 237 distinct MMIO registers across 14 hardware blocks are cataloged. Raw disassembly uncovered **two unlisted `pkt` (`0x3e90396c`) reader functions** at `0x8400a7bc` (load PC `0x8400a7c4`) and `0x8400a8ac` (load PC `0x8400a8b6`) inside the 1,140-byte gap `0x8400a7bc..0x8400ac30` after `FUN_ram_8400a718` (14 static `pkt` spans vs. 13 named in W31's `INVENTORY.json`).
2. **Host RX-done IRQ doorbell mechanism (`0x1ec0d030`..`0x1ec0d198`):** Exhaustive scan across all 424 functions confirms **zero RV32 instructions write `REG_IRQ_STATUS` (`0x1ec0d030`) or `REG_IRQ_RXDONE` (`0x1ec0d034`/`0x1ec0d038`)**. Instead, `FUN_ram_8400f8be` writes `REG_RX_CPU_IDX(0/1)` (`0x1ec0d188`/`0x1ec0d198`) after `FUN_ram_8400f528`, including an intentional `(idx-1)` → `idx` write-back on ring-full to re-kick the silicon IRQ doorbell toward host GIC SPI `118`/`119` (INTID `150`/`151`).
3. **Why `pkt` & `ba` stay unread through `mt76_npu_init` / `mt7996_npu_rx_queues_init` (W33):** Across 23 live NPU mailbox wires through `airoha_npu_wlan_bind_endpoint_session`, `mt76_npu_init` return `0`, `mt7996_register_device`, `mt7996_dma_init`, and `mt7996_npu_rx_queues_init` (16 queues, 24 coherent allocs, 153 BAR0 writes), the NPU remains in closed admission (`parked=0xff`) so `pkt` (`0x3e90396c`) and `ba` (`0x3e902ce4`) stay unread until post-MCU Wi-Fi ring/RRO activation (`0x8400dd82` → `0x8400b432`/`b6ba`/`b7e8`/`bc02`) after `mt7996_mcu_init`.
4. **Clean-Room Completeness vs. Stock Vendor Blobs:** Across W12–W34 combined, **31 / 424** stock MT7996 RV32 functions (**7.9%** of `107,242 B` named `.text`, `8,458 B`) are source-reconstructed in freestanding C (`26` funcs / `4,138 B` = `3.9%` in linear W34; `5` funcs / `4,320 B` = `4.0%` in separate W12–W16 TX7 branches). The remaining **393 / 424** named functions (**92.1%**, `98,784 B`), 53 unlisted code gaps (`8,644 B`), `.rodata` (`15,094 B`), `.data` (`3,084 B`), and the separate Ethernet-only `en7581_npu_rv32.bin` (`120,272 B`, `0%`) remain proprietary vendor binary and form the active `Wave 0` → `Wave 5` clean-room reconstruction roadmap in [docs/REMAINING_WORK.md](REMAINING_WORK.md).

---

## 4. Linux Kernel, Provider & `mt76` Driver Stack

### Airoha Kernel Patches (`firmware/overlay/openwrt/target/linux/airoha/patches-6.18/`)
1. `999-w1700k-integrated-npu.patch` (2,957 lines): Checked firmware loader (pre-copy CODE/DATA/manifest validation), V2 control transport (`airoha_npu_wlan_control()`), embedded Linux executor & cold-setup session, RRO lifetime/session/wire integration.
2. `9999-w1700k-npu-coherent-pool-binding.patch` (58 lines) + `9999-w1700k-npu-coherent-provider.patch` (320 lines): Dedicated 16 MiB `"dma"` coherent pool binding & retained provider attachment while firmware may own allocations.
3. `9999-w1700k-npu-session-frame.patch` (56 lines): Provider session stack-frame fix.
4. `9999-w1700k-ppe-table-owner.patch` (306 lines): Retains exposed PPE tables across uncertain teardown.
5. `9999-w1700k-qdma-owner.patch` (990 lines): Retains exposed Ethernet QDMA rings and packet backing across uncertain teardown.
6. `9999-w1700k-rx-event-admission.patch` (231 lines): Fixes failed RX-event queue allocation retry/admission.
7. `9999-w1700k-zz-rro-close-ack.patch` (61 lines): Preserves transport errors on unacknowledged RRO CLOSE instead of turning a second call into success.

*Synced Provider C/H Sources:* 31 files copied verbatim from `firmware/npu/` into `target/linux/airoha/files-6.18/drivers/net/ethernet/airoha/w1700k/` (tracked by SHA-256 in [firmware/source-lock.json](../firmware/source-lock.json)).

### `mt76` / `mt7996e` Patches (`firmware/overlay/openwrt/package/kernel/mt76/patches/`, release `r7`)
1. `900-w1700k-integrated-npu.patch` (3,920 lines) + `901-w1700k-checked-dma-owner.patch` (638 lines): Checked queue/packet DMA owner, hot-reset retention, >4 GiB FW-TXP DMA decode fix, RXWI metadata drain, RRO reset join, NAPI/IRQ/PCI tracked CPU cleanup.
2. `902-w1700k-host-tx-publication.patch` (361 lines): TX slot/span validation, multi-TXP single-DMA-owner (>4,095 B frames), device-visible publication ordering.
3. `903-w1700k-require-cold-rx-refill.patch` (14 lines): Rejects empty/partial cold NPU RX ring before enabling polling.
4. `904-w1700k-bound-fwdl-retirement.patch` (51 lines): Bounds normal MT7996 FWDL cleanup to observed consumer prefix.
5. `905-w1700k-preserve-checked-rro-credits.patch` (27 lines): Stops generic Linux refill from overwriting firmware-owned V3 RRO receive credits.
6. `906-w1700k-quiesce-checked-radio-dma.patch` (127 lines): Stops TX/RX fetch on both WFDMA windows after host quiescence while retaining shared NPU ownership.
7. `907-w1700k-join-checked-npu-publishers.patch` (144 lines): Joins checked CPU publishers to prevent late TX doorbells after stop.

---

## 5. Evidence & Qualification Boundaries

| Capability | Offline / Emulation Evidence | Physical Hardware / Full-Image Status |
| --- | --- | --- |
| Checked CODE/DATA/manifest build & loader | **Verified** (23 ELFs, 173 hooks, TX7 + W17–W34 loader acceptance & negative controls, 708/708 repo tests pass) | No sealed December FIT built or flashed yet (last board-tested image is September `Daybreak21-R1` on `r36536` / `6.18.52`) |
| Cold startup, 339-exchange setup, 8-hart park & `mt76` lifecycle | **Verified** on compiled ARM64 modules + Unicorn RV32 (`2026-12-04-tx7-joint-irq`, W30–W34; W33 reaches `mt7996_mcu_init` over 23 live wires / 16 queues) | Modeled MMIO/bus/clock; device-origin radio `READY` not proven on `6.18.64+` |
| RX descriptor ordering, runtime ID rings & mac80211 handoff | **Verified** in TX7 + W12–W34 (`rx-publish.S` fences, full C put+pop across primary & secondary ID rings, 901 W34 pops across 29 W24 outer RX scenes) | Electrical SoC RX producer → host GIC IRQ (SPI 118/119, INTID 150/151) assertion unproven |
| TX submission, TXFREE retry, RRO CLOSE retention | **Verified** offline (TX1 token 8192 retained across 4 stop paths; V3 RRO 139 extents / 129 publications) | Generation-matched physical DMA/TXFREE engine drain across all 5 engines unproven; `SAFE_RECLAIM` / `RESTART` remain clear |
| Upstream OpenWrt snapshot parity | **Verified** against live `r38868-e4f75793b0` (`6.18.66`, 2026-12-07): 0 upstream NPU/`mt76` changes; upstream leads on shared `wifi-scripts` MAC allocator | Shared MAC allocator still unported into our MLO `wifi-scripts`; real bidirectional client traffic unproven |
