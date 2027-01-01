# Remaining W1700K Work

## January 1, 2027 · Qualify r39987 on a W1700K

Read the [current build and emulation report](../research/checkpoints/2027-01-01-tx8-image/REPORT.md) and [hardware procedure](../research/checkpoints/2026-12-30-tx8-mainline/REPORT.md#board-checks). The private development FIT passed offline checks. Before separately authorized hardware work, qualify the intended image and recovery path, retain TX7 and verify the board identity and signing provenance.

- Time the 3,415-request mailbox sequence on the board, including command `cold-17-24`. A simulated final poll 100 µs beyond the nominal interval cannot bound device or scheduler latency. Require actual RX interrupts, descriptor and TXFREE retirement, warm recovery and a fresh boot.
- Compare `tx8_latency_tids=0` with `0xf9` on the same clients. Test both cold admissions and established flows. Record receiver latency, jitter, goodput and CPU alongside per-radio counters and RF observations. Respect the installation's regulatory limits and `NO_IR`.
- Repeat after a client reconnect and a link change. Require stale hardware destinations to retire and unrelated leases to advance. In separate trials validate 512 distinct egress leases, forwarding at 513, and VLAN, PPPoE and path MTU behavior against the actual WAN. The [guest regressions](../research/checkpoints/2027-01-01-tx8-image/GUESTS.json) only exercised Linux forwarding.
- Keep TC credit, G2 qualification and third-WCID experiments separate. A three-link simulator does not establish three simultaneous RF transmit roles.

## December 29, 2026 · Compare v4 RX and MLO under load on the board

Follow the [matched board procedure](../research/checkpoints/2026-12-29-tx8-latency/REPORT.md#board-checks). Recheck 512 stable leases, full-table turnover, actual RX throughput, busy-slot recovery and shared-memory visibility against v3. For AP MLO compare a fixed split and steering on the same two awake links. Measure game and call p95/p99 latency, loss, jitter, per-link completions and bulk goodput, including degraded signal, channel changes and sleep. No synchronized three-radio RF result or physical DMA retirement has been established.

## December 29, 2026 · Earlier v3 checks for turnover

Use the [CDM4 v3 procedure](../research/checkpoints/2026-12-29-tx8-placement/REPORT.md#board-checks) with QDMA v7. Verify actual MSG1 identity, cache and directory visibility, upper SRAM, same-hash reuse and the new lookup order. Measure goodput, packet rate, queue loss, CPU and latency on the same offered traffic with the observer off, local-only and fully enabled. Include replacement at full occupancy. Save both redacted samples and require all 512 leases to advance. Continue the MLO and hardware evidence gates below.

## December 29, 2026 · Measure scaled accounting and station rejoin

For the previous layout, follow the [v2 checks](../research/checkpoints/2026-12-29-tx8-scale/REPORT.md#reproduction-and-board-checks). Compare observer off, 128 and 512 on the same candidate and identical offered flows. Verify upper SRAM access, attribution at live hash reuse, set exhaustion, packet rate and tail latency. Repeat primary loss, simultaneous replacement, rejoin and sleep while a trial is pending. Preserve the two approved TX IDs. Synchronized RF overlap, on-board DMA behavior and live-client throughput remain open.

## December 29, 2026 · Prove third-radio use and Wi-Fi handoff attribution

Follow the [board checks](../research/checkpoints/2026-12-29-tx8-air-cdm4/BOARD.md) on the matched [r6 candidate](../research/checkpoints/2026-12-29-tx8-air-cdm4/REPORT.md). Verify the CDM4 MSG1 identifier against controlled wired and Wi-Fi ingress, including bridging, overflow, queue pressure and binding reuse. Compare observer modes 0 and 1 for forwarding cost before considering TC mode 2. Keep direct third-WCID transmission blocked. Use separate baseline and opt-in STR boots. Require clean trial status and synchronized over-the-air evidence for the same client before claiming three simultaneous transmit links.

## December 29, 2026 · Earlier hardware offload and MLO checks

Retain the [previous MLO checks](../research/checkpoints/2026-12-29-tx8-mlo/REPORT.md) with the current package set above. Verify a clean configuration and a preserved upgrade separately. Confirm the nft hardware flag, real PPE hits and sustained per-client progress under simultaneous load. Check peer pair restrictions and eMLSR transitions with radio captures and test sleep, wake, link removal and rejoin. A third transmit WCID can stall the radio. Keep ambiguous MLD flows on the host. Negotiated TID maps, aligned multi-link TWT and eMLMR still need firmware support and on-air validation.

## December 28, 2026 · Direct G2 acceptance

[Validate QDMA v4 on the W1700K](../research/checkpoints/2026-12-28-tx8-g2-direct/REPORT.md#hardware-validation). Keep G2 off in the baseline. Test LAN and WAN independently. Compare the five reference tags and live counts around 63/64 to external captures. Verify rebinds, drops, meter isolation, CPU overhead and throughput. The offline ARM64 test covers 434 simultaneous directional assignments under modeled MMIO. No physical attribution or performance result is available.

## December 28, 2026 · Paired G2 diagnostics

For the separate paired mode, use the [QDMA v3 checks](../research/checkpoints/2026-12-28-tx8-g2/REPORT.md) with a fresh r6 export. Start with both experimental probe budgets at zero. Verify G0/G1 movement and dropped-packet exclusion first. For G2, isolate one wired flow and determine whether the low or high ID alone follows the measured packets on each bank. Check meter isolation, reuse, contention and unrelated traffic. Paired probes never feed TC or WMM.

## December 28, 2026 · Wi-Fi PPE accounting

Retain the [Wi-Fi test cases from QDMA v2](../research/checkpoints/2026-12-28-tx8-wifi-accounting/REPORT.md). Independently verify Wi-Fi ingress on each wired output and the two accounting families using controlled traffic. Start direct downlink experiments with a single paired probe. A silent or ambiguous pair supplies no packet count. Check group reuse and compare throughput with accounting disabled. The 91 slots per bank limit measurement coverage only.

## December 28, 2026 · TX8 r6 counter validation

Retain the [radio counter checks](../research/checkpoints/2026-12-28-tx8-counters/REPORT.md) for r6 exports. Verify airtime units, interval resets, link attribution, class ordering and MCU reporting on the NPU path. Correlate each QDMA bank with controlled wired traffic, including binding reuse. Compare guard off, host-only and combined inputs under mixed traffic. Keep optional counters and the guard off in the baseline. Hardware throughput and a verified full FIT are outstanding.

## December 28, 2026 · TX8 r6 admission and queue checks

[The focused Ghidra and ARM64 checks](../research/checkpoints/2026-12-28-tx8-admission/REPORT.md) resolved both earlier profile analysis sites and verified equivalent WMM access-category bytes on all three bands. Compare the default-off `tx8_wmm_guard` on and off under mixed traffic on real clients. Measure the traffic missing from host-only TXFREE samples, verify negotiated limits through channel changes and confirm queue reclamation progresses during a sustained burst. Keep the existing rollback and hardware gates.

## December 28, 2026 · TX8 r6 tri-band follow-up

[The r6 experiment](../research/checkpoints/2026-12-28-tx8-triband/REPORT.md) supersedes the old group assignment assumption. The recovered secondary mask is 6, which selects bands 1 and 2. Physical PPE installation, runtime queue behavior and simultaneous-client parity remain open.

1. Build the full matched r6 image and verify the radio module tags, provider, firmware, board and rollback path.
2. On separately authorized hardware, compare factory, r5 and both r6 shared-PPE settings under the [per-band test protocol](../research/checkpoints/2026-12-28-tx8-triband/HARDWARE.md). Correlate WCID, BSS, live queue indices, PPE hits, TXFREE, interrupts and device MCU results. Check each band under simultaneous load.
3. Characterize MLO lookups at the mac80211 boundary. Log whether a link address reaches the driver. Keep ambiguous multi-link addresses on the host until the chosen link and stale-flow invalidation can be demonstrated. Continue the r5 lifecycle checks below.

## December 28, 2026 · TX8 r5 development status

The [TX8 r5 replay](../research/checkpoints/2026-12-28-tx8-live-rro/REPORT.md) covers first start, per-command RV32 instruction counts, the 500 ms host timeout model and one live RRO reset per retained session ID. TX7 stays selected. Before promotion, complete the following work.

1. Build and verify the complete r5 FIT, modules, firmware pair and rollback path. Keep the r5 Linux patch and firmware together.
2. On an authorized W1700K test, time cold setup through the final INODE reply. Check Linux poll warnings at 400 ms, correlate sequence and operation with firmware progress, and measure the margin to 500 ms under load.
3. Exercise real DELBA and MCU completions under traffic, including delayed and failed replies. Check unrelated sessions and queue progress. Keep BA ID reuse and warm restart disabled pending physical retirement evidence.
4. Verify radio startup, host IRQ delivery, DMA progress, PPE installation, teardown and bidirectional performance with real clients.

W35's restored digest reconciles its four evidence files. The 908–910 Wi-Fi patches are staged separately. The following December 7 reconstruction plan is historical where superseded by later checkpoints.

**Reconciled:** 2026-12-07  
**Shipping Lock:** `r38728-merged-3e2654d3e6-tx7` (`fcc181b2`, Linux `6.18.64`, `mt76` `r7`, checked TX7 pair `3b28d3f2…`/`0d34c8c8…`)  
**Main Branch Status:** `main` includes shipping TX7 (`fcc181b2`) + verified offline experimental milestones **W12–W34** + **Full RV32 RE Atlas** (`708/708` tests OK)  
**Full RE Map:** [docs/NPU_REVERSE_ENGINEERING_MAP.md](NPU_REVERSE_ENGINEERING_MAP.md)

This checklist replaces stacked reverse-chronological handoffs with the current reconciled queue. Historical per-checkpoint task snapshots remain preserved in [docs/W1700K_STOCK_PORT_LEDGER.md](W1700K_STOCK_PORT_LEDGER.md) and `research/checkpoints/*/REPORT.md`.

---

## Priority 1: Full Clean-Room C Reconstruction of the Remaining ~92% of the RV32 Binary (`W35+`)

**Measured Baseline vs. Stock `en7581_MT7996_npu_rv32.bin` (`122,336 B` in upstream OpenWrt `r38868`):**
- **Already C-reconstructed (`W12–W34`):** **31 / 424** named functions (**7.9%** of `107,242 B` named `.text`, `8,458 B`) — `26` funcs (`4,138 B` = `3.9%`) in linear **W34** plus `5` funcs (`4,320 B` = `4.0%`) in separate TX7-branch RX workers (`W12–W16`).
- **Remaining proprietary vendor binary to clean-room reconstruct:** **393 / 424** named functions (**92.1%**, `98,784 B`) + **53** unlisted code gaps (`8,644 B`) + `.rodata`/tables (`15,094 B`) + stock `.data` (`3,084 B`), plus secondary tracking of the separate Ethernet/PPE-only `en7581_npu_rv32.bin` (`120,272 B`, currently **0%**).
- **Qualification bar per wave:** Freestanding RV32 C/asm build (Clang/LLD `rv32imac`), checked Linux loader + structural negative controls, Unicorn RV32 / paired AArch64+RV32 bit-for-bit equivalence, live REA 7.0.0 / Ghidra 12.2 verification, portable `tests/` coverage, and strict `production_selected: false` / `physical: false` boundaries (never altering shipping TX7 `fcc181b2`).

- [ ] **Wave 0 — Unify W12–W16 RX workers onto linear W34 (`+5` funcs, `+4,320 B` → `31` funcs / `8,458 B` in one image):**
  - Integrate `rx-ring` (`0x8400f528`), `rx-staging` (`0x8400ac30`), `rx-reader` (`0x8400c284`), `rx-consumer` (`0x8400e636`), and `rx-primary` (`0x8400a3f6`) cleanly onto W34 while preserving TX7's `rx-publish.S` fences and lane-0 defer (`0x8400a5b6`).
- [ ] **Wave 1 — Low-level hardware primitives & doorbells (`29` funcs, `3,798 B`):**
  - `sync_spinlock` (9 funcs, `1,118 B`, incl. `0x840064b4`/`0x8400651c` HW spinlock unit `0x1ec03000..33ff`).
  - `npu_core_control` (3 funcs, `454 B`, `0x1ec00000..2fff` core/L2/CSR control).
  - `wlan_wfdma_and_irq` (3 funcs, `976 B`, incl. `FUN_ram_8400f8be` `REG_RX_CPU_IDX` doorbell & ring-full re-kick).
  - `mailbox_ipc` (14 funcs, `1,250 B`, `0x1ec0c000..cfff` host↔NPU mailbox ISR/queue mechanics).
- [ ] **Wave 2 — Boot, trap/PLIC/timer, PCIe platform & CRT/math (`42` funcs, `16,808 B`):**
  - `boot_reset_dispatch` (6 funcs, `2,460 B` — `rv32_reset`, BSS init, 8-hart main scheduler/dispatch loop).
  - `irq_plic_timer` (19 funcs, `3,312 B` — RISC-V PLIC `0x0c000000..`, trap vectors, timers/watchdog).
  - `soc_pcie_platform` (7 funcs, `2,390 B` — AN7581 SCU/PCIe RC bridge setup `0x1fa00000..1fb2ffff`).
  - `libc_math_runtime` (10 funcs, `8,646 B` — freestanding `memcpy`/`memset`/div/mod/soft-math helpers).
- [ ] **Wave 3 — Remaining RX/TX pools, TXDONE core & runtime mailbox config (`31` remaining funcs, `9,918 B`):**
  - Remaining `rx_pool_and_rings` (17 funcs, `5,950 B`).
  - Remaining `tx_pool_and_txdone` (3 funcs, `1,398 B` — runtime TXFREE/TXDONE processing core preserving TX7 retry hooks `0x8400b0a8`/`0x8400b1e8`).
  - Remaining `mailbox_rro_config` (11 funcs, `2,570 B` — post-bootstrap Wi-Fi ring/RRO/BA mailbox command dispatchers).
- [ ] **Wave 4 — Hardware offload engines (`59` remaining funcs, `19,510 B`):**
  - Remaining `rro_ba_reorder` (34 funcs, `10,228 B` — RRO/BA reorder engine, session/page management, preserving TX7's 12 RRO hooks).
  - Remaining `fe_qdma_ppe_offload` (25 funcs, `9,282 B` — Ethernet Frame Engine, PPE flow offload, QDMA `0x1fb50000..`).
- [ ] **Wave 5 — WLAN core, console, unlisted gaps & standalone vendor-free ELF (`232` remaining funcs + `53` gaps + `.rodata`/`.data`):**
  - Remaining `wlan_offload_core` (190 funcs, `38,754 B` — full WLAN TX/RX fast-path, station/ring/WFDMA state machine).
  - Remaining `debug_printf_console` (42 funcs, `9,996 B` — UART console/printf/diagnostics, incl. `0x840048f4`).
  - All **53** unlisted code gaps (`8,644 B`, including the 2 newly discovered `pkt` readers at `0x8400a7bc` and `0x8400a8ac`), plus clean-room `.rodata` (`15,094 B`) and `.data` (`3,084 B`) tables to link a **100% standalone vendor-blob-free RV32 ELF**.
- [ ] **Secondary track — Ethernet-only `en7581_npu_rv32.bin` (`120,272 B`) & `en7581_npu_data.bin` (`3,100 B`):**
  - Diff against `en7581_MT7996_npu_rv32.bin` to separate shared FE/PPE/QDMA core from MT7996 WLAN modules and track clean-room parity for the non-WLAN blob as well.

### Completed Offline RE Milestones (W31–W34 + Full Atlas — Merged on `main`)

- [x] **W31 qualification (`2026-12-05-npu-resource-wait`):** **12/12** worker roles (`155` tests, `0` skips, `QUALIFIED.json`/`CHECKS.json`) + [tests/test_npu_resource_wait.py](../tests/test_npu_resource_wait.py) (`5/5 OK`).
- [x] **Full RV32 RE Atlas (`2026-12-07-npu-full-re-atlas`):** **424** functions, **53** gaps (`8,644 B`), **237** MMIO registers, 2 unlisted `pkt` readers (`0x8400a7bc`/`0x8400a8ac`), `FUN_ram_8400f8be` IRQ doorbell proof + [tests/test_npu_re_atlas.py](../tests/test_npu_re_atlas.py) (`4/4 OK`).
- [x] **W32 bootstrap resource setters (`firmware/npu/bootstrap-resources/`, `2026-12-07-npu-bootstrap-resources`):** All 4 setters (`txcheck`/`pkt`/`txpkt`/`ba`) in C (CODE `41dc8131…`, `276/276` B ref, REA/Ghidra + paired session) + [tests/test_npu_bootstrap_resources.py](../tests/test_npu_bootstrap_resources.py) (`3/3 OK`).
- [x] **W33 `mt76` endpoint lifecycle (`2026-12-07-npu-mt76-endpoint-lifecycle`):** Compiled AArch64 `mt76`/`mt7996e`/`airoha_npu` + live W32 through `mt76_npu_init` return `0` and `mt7996_npu_rx_queues_init` (**23** live wires, **16** queues, honest stop at `mt7996_mcu_init`) + [tests/test_npu_mt76_endpoint_lifecycle.py](../tests/test_npu_mt76_endpoint_lifecycle.py) (`2/2 OK`).
- [x] **W34 runtime primary & secondary RX ID pops (`firmware/npu/runtime-pops/`, `2026-12-07-npu-runtime-pops`):** Primary `0x84004c16` & secondary `0x84004d80` (both TX7 hooks preserved) in C (CODE `09bd03f3…`, **901** live pops across 29 W24 outer RX scenes + W25/W27 FIFO round-trips + REA/Ghidra + paired session) + [tests/test_npu_runtime_pops.py](../tests/test_npu_runtime_pops.py) (`3/3 OK`).
- [ ] **Local untracked helper disposition (user-directed):** Decide whether to separately qualify or retire the 4 pre-existing local untracked draft helpers (`research/checkpoints/2026-12-05-npu-resource-wait/guest_control.py` and `research/checkpoints/2026-12-03-tx4-rro-close/{activation.py,launch.py,observe.c}`). Keep shipping TX7 (`fcc181b2`) unchanged until explicitly promoted, sealed, and board-qualified.

---

## Priority 2: Upstream Sync, Wi-Fi Userspace & Tooling Maintenance

- [ ] **Port upstream's shared Wi-Fi MAC allocator (`wifi-scripts`):**
  - Migrate the 20 diverged `wifi-scripts` files (`lib/netifd/wireless.uc`, `hostapd.uc`, `wpa_supplicant.uc`, etc.) so `netifd` registers and uses the four upstream MAC-allocator RPC methods (`get`, `sync`, `release`, `list` + owner disconnect) while preserving W1700K MLO transaction/rollback behavior and passing all `tests/wifi/` checks.
- [ ] **Evaluate OpenWrt `r38868` / Linux `6.18.66` rebase:**
  - Official snapshot `r38868-e4f75793b0` (`.local/openwrt-snapshots/latest`) is 172 commits ahead of our `3e2654d3` pin (`6.18.64 → 6.18.66`, Airoha SerDes/thermal/patch refreshes; **0** upstream NPU or `mt76` changes). Rebase only when ready to re-verify all 16 kernel/`mt76` patches and source lock hashes.
- [ ] **Update legacy single-distro storage scripts (when needed):**
  - Update `tools/npu_storage_budget.py`, `tools/link_npu_successor.py`, `tools/npu_successor_replay.py`, and `.local/maintenance-disk-20261203/mount_state.py` if invoked directly, since `W1700K-BuildScratch-20261021` (UUID `b0b1bc48-…`) was retired onto standalone `Ubuntu` (`D:`) on 2026-12-07.

---

## Priority 3: Full Candidate World Build & Offline FIT Sealing

- [ ] **Build and seal a complete current TX7 / `mt76` `r7` FIT image:**
  - Run a clean full `make world` from the locked source (now with `100.70 GB` free on `D:` inside standalone `Ubuntu`).
  - Seal offline via `tools/seal_npu_image.py`, verifying exact packaged bytes for all 5 kernel modules (including world-built `airoha_eth`), the checked TX7 CODE/DATA/manifest pair, DTB (`npu-dma-pool` 16 MiB `"dma"` pool, `0xe000` `tx-bufid`, 15 stock non-OC OPPs `500–1200 MHz`), `wpad-openssl`, and LuCI packages.
  - Offline FIT sealing is a build gate only — not hardware boot or physical DMA acceptance.

---

## Priority 4: Physical Containment, IRQ & Engine Drain Gates (Hardware Disconnected Until Authorized)

- [ ] **Electrical RX producer → host GIC IRQ path:**
  - Offline verification confirms table offsets, register bits, SPI `118`/`119`, and GIC INTIDs `150`/`151`, and `rx-publish.S` enforces hart store ordering. Still prove what physically asserts the peripheral RX IRQ status across bus masters/cache fabric and excludes stale-generation writes.
- [ ] **Generation-matched physical DMA & TXFREE retirement across all engines:**
  - Prove independent physical drain witnesses for all five affected engines (NPU, MT7996 WFDMA TX/RX, PPE SRAM/tables, Ethernet QDMA, and shared GDMA copy-controller) before ever enabling `NPU_CAP_SAFE_RECLAIM` (`0x08`), `NPU_CAP_RESTART` (`0x10`), queue rearm, or pending TX token/DMA reuse across L1/full reset or device removal.
  - Neither parked-hart mask `0xff`, masked/W1C IRQs, HIF idle polls, software `STOP`/`CLOSE` replies, nor carrier lost-TXFREE timers establish physical retirement.
- [ ] **Device-origin current-radio `READY`:**
  - Establish positive device-origin MT7996 firmware `READY` (state `7`) on the `6.18.64+` / `mt76` `r7` stack without relying on modeled replies or September's older `6.18.52` boot.

---

## Priority 5: Authorized Hardware Boot, Services & Real-Client Wi-Fi Acceptance

- [ ] **Serial-backed boot & rollback validation:** Verify boot, FIT readback, protected calibration/bootloader integrity, and rollback readiness (`Daybreak21-R1` / `V6.87-rollback`) once board access is authorized.
- [ ] **Platform & UI checks on the final image:**
  - Resolve CPUFreq SMC clock readback (never reinstate a fabricated 1.2 GHz fallback).
  - Verify regulatory/channel/width transitions (retiring the old blocked `SA` / channel 161 config), LuCI MLO save/apply & mobile views, realtime CPU/NPU counters (backed only by real measurement sources), and SQM / adblock / SoftEther server end to end.
- [ ] **Real-client bidirectional Wi-Fi & MLO qualification:**
  - Measure standalone 2.4 / 5 / 6 GHz, two-link, and tri-band MLO association, client-to-client and wired-to-Wi-Fi throughput, AddBA, max-size frames, long-running stability, and fault recovery with real clients (never switching this workstation's own Wi-Fi uplink).

---

## Preserve Always

- Canonical sources, patches, tests, ledger/reference docs, `releases/Daybreak21-R1`, and `releases/V6.87-rollback`.
- `.local/signing-key-archive/`, `.local/npu-qualified-images/`, `.local/npu-build-scratch/native-c2/host-tools/` (REA 7.0.0 / Ghidra 12.2), `.build/openwrt/dl`, `C:\Users\captain\W1700K-Archives\`, and `C:\Users\captain\W1700K-BuildScratch\maintenance\`.
