# W1700KNPU Workspace Instructions (`AGENTS.md`)

This repository is the canonical workspace for the **Gemtek W1700K** OpenWrt and Airoha AN7581 / MT7996 NPU reverse-engineering project.

**Start-of-session reading order:**
1. [docs/NPU_REVERSE_ENGINEERING_MAP.md](docs/NPU_REVERSE_ENGINEERING_MAP.md) — reconciled RV32 memory map, TX7 components, W12–W34 reconstruction chain, 424-function / 237-MMIO RE Atlas, and driver patches.
2. [docs/REMAINING_WORK.md](docs/REMAINING_WORK.md) — active prioritized gates.
3. [docs/NONOC_MERGE.md](docs/NONOC_MERGE.md) — upstream OpenWrt / `OpenW1700k` / live snapshot comparison.
4. [docs/W1700K_STOCK_PORT_CURRENT_REFERENCE.md](docs/W1700K_STOCK_PORT_CURRENT_REFERENCE.md), [docs/W1700K_STOCK_PORT_LEDGER.md](docs/W1700K_STOCK_PORT_LEDGER.md), and [docs/W1700K_STOCK_PORT_LOGGING_SESSION_20260625.md](docs/W1700K_STOCK_PORT_LOGGING_SESSION_20260625.md) for full chronological provenance.

Update the ledger and resume documents for substantive work; explicitly state when a read-only session leaves them unchanged.

---

## 1. Objective & Source Track

- Pursue full NPU reverse engineering and implementation: **100% clean-room freestanding RV32 C/assembly reconstruction of the remaining ~92.1% of `en7581_MT7996_npu_rv32.bin`** (replacing all remaining proprietary vendor routines, unlisted code gaps, `.rodata`, and `.data` until a standalone open-source RV32 firmware can replace the vendor blob, plus secondary tracking of the Ethernet-only `en7581_npu_rv32.bin`), alongside Linux provider / Ethernet / PPE / `mt76` integration, complete lifecycle safety, and hardware acceptance. Keep this objective intact across turns and checkpoints.
- **Clean-room reconstruction standard:** Every wave (`Wave 0` unifying W12–W16 onto W34 through `Wave 5` standalone clean-room link, tracked in [docs/REMAINING_WORK.md](docs/REMAINING_WORK.md)) must compile with freestanding Clang/LLD (`rv32imac`), pass checked Linux loader & structural bit-flip controls, match parent/stock behavior bit-for-bit in Unicorn RV32 / paired AArch64+RV32 emulation, carry live REA 7.0.0 / Ghidra 12.2 verification, add portable `tests/` coverage, and keep `production_selected: false` / `physical: false` without modifying shipping TX7 (`fcc181b2`) unless explicitly authorized.
- The whole project is experimental. Integrate qualified changes into canonical patches, overlays, and [firmware/source-lock.json](firmware/source-lock.json) with explicit validation scope.
- Continue from authoritative source, git, and test state. A completed checkpoint closes only its documented scope. Full NPU completion requires actual firmware/host behavior, physical ownership/drains, and real-client evidence.

---

## 2. Current Authoritative State (Reconciled 2026-12-07)

- **Shipping Source Lock:** `r38728-merged-3e2654d3e6-tx7` (lock `fcc181b2`), OpenWrt `3e2654d3`, carrier `e5a5b349`, Linux `6.18.64`, `mt76` `0936617d` (`r7`), checked NPU firmware package `20261124_p4-r3`.
  - Shipping TX7 checked pair (`mt7996-native-cold-v3`, loader ABI v2): CODE `3b28d3f2…` (`1,099,244 B`), DATA `0d34c8c8…` (`25,728 B`), 23 components, 173 hooks, park-before-rings (`cold-ring-gate.c`), TXFREE retry, and RX publication fences (`rx-publish.S`). Do **not** mix old CODE/DATA/manifest files with this bundle or alter shipping TX7 without explicit user instruction.
  - Key TX7 checkpoints: [2026-12-04-rx-order-pair](research/checkpoints/2026-12-04-rx-order-pair/REPORT.md) and [2026-12-04-tx7-joint-irq](research/checkpoints/2026-12-04-tx7-joint-irq/REPORT.md) (339 setup exchanges, 7 pending-packet stop schedules, TX1 token `8192` retained).
- **Experimental RV32 Reconstruction (`production_selected: false`, `physical: false`) — merged on `main`:**
  - Completed offline baseline through **W34** + **Full RV32 RE Atlas** + **W33** endpoint lifecycle:
    - **W31** ([2026-12-05-npu-resource-wait](research/checkpoints/2026-12-05-npu-resource-wait/REPORT.md)): **12/12** worker roles qualified (`QUALIFIED.json`/`CHECKS.json`, 155 worker tests, 0 skips) + portable `tests/test_npu_resource_wait.py`.
    - **Full RV32 RE Atlas** ([2026-12-07-npu-full-re-atlas](research/checkpoints/2026-12-07-npu-full-re-atlas/REPORT.md)): exhaustive 424-function (`107,242 B`) / 53-gap (`8,644 B`) / 237-MMIO map, discovering 2 unlisted `pkt` (`0x3e90396c`) readers (`0x8400a7bc`, `0x8400a8ac`) and proving 0 RV32 writes to `REG_IRQ_STATUS`/`REG_IRQ_RXDONE` (`FUN_ram_8400f8be` kicks `REG_RX_CPU_IDX` hardware doorbell).
    - **W32** ([2026-12-07-npu-bootstrap-resources](research/checkpoints/2026-12-07-npu-bootstrap-resources/REPORT.md)): all 4 bootstrap resource setters (`txcheck`, `pkt`, `txpkt`, `ba`) source-reconstructed in freestanding C (`firmware/npu/bootstrap-resources/`, CODE `41dc8131…`, `276/276` B ref match, live REA 7.0.0/Ghidra 12.2 + paired AArch64/RV32 session).
    - **W33** ([2026-12-07-npu-mt76-endpoint-lifecycle](research/checkpoints/2026-12-07-npu-mt76-endpoint-lifecycle/REPORT.md)): live compiled `mt7996e.ko`/`mt76.ko`/`airoha_npu.ko` + live W32 RV32 guest traced past `airoha_npu_wlan_init_session` through `airoha_npu_wlan_bind_endpoint_session`, `mt76_npu_init` return `0`, `mt7996_dma_init`, and `mt7996_npu_rx_queues_init` (23 live wires, 16 queues, 24 coherent allocs, 153 BAR0 writes), stopping honestly at `mt7996_mcu_init` (`fabricated_radio_ready: false`) and proving `pkt`/`ba` remain unread until post-MCU activation.
    - **W34** ([2026-12-07-npu-runtime-pops](research/checkpoints/2026-12-07-npu-runtime-pops/REPORT.md)): runtime primary (`0x84004c16`) & secondary (`0x84004d80`, preserving both TX7 hooks at `0x84004d80`/`0x84004d92`) RX ID pops source-reconstructed in C (`firmware/npu/runtime-pops/`, CODE `09bd03f3…`, 901 live pops across all 29 W24 outer RX scenes + W25/W27 C put↔pop round-trips + REA 7.0.0/Ghidra 12.2 + paired session).
  - **Measured Clean-Room Completeness vs. Stock `en7581_MT7996_npu_rv32.bin` (`122,336 B`):** **31 / 424** named functions (**7.9%** of `107,242 B` `.text`, `8,458 B`) are C-reconstructed across W12–W34 (`26 / 424` = `3.9%` in linear W34; `5 / 424` = `4.0%` in separate W12–W16 TX7 branches). **393 / 424** named functions (**92.1%**, `98,784 B`) plus 53 unlisted code gaps (`8,644 B`), `.rodata` (`15,094 B`), `.data` (`3,084 B`), and 100% of the separate Ethernet-only `en7581_npu_rv32.bin` (`120,272 B`) remain proprietary vendor binary — **active next goal: `Wave 0` → `Wave 5` clean-room reconstruction in [docs/REMAINING_WORK.md](docs/REMAINING_WORK.md)**.
  - Preserve the 4 pre-existing local untracked files unless explicitly asked to qualify or retire them: `research/checkpoints/2026-12-05-npu-resource-wait/guest_control.py` and `research/checkpoints/2026-12-03-tx4-rro-close/{activation.py,launch.py,observe.c}`.
- **Official OpenWrt Snapshot Reference:** Live `r38868-e4f75793b0` (Linux `6.18.66`, built `2026-12-07`) is verified locally under `.local/openwrt-snapshots/r38868-e4f75793b0/` (`latest`). Upstream had **0** NPU/`mt76` changes across 172 commits since `3e2654d3`; upstream leads on the `wifi-scripts` shared MAC allocator.
- **Test Baseline:** `PYTHONPATH=.local/npu-reset/python-lib python3 -m unittest discover -s tests` (708 tests).

---

## 3. Workstation & Single-Distro WSL Layout

- **Canonical checkout:** `/home/captain/W1700KNPU` inside the standalone `Ubuntu` (WSL2) distribution backed by `D:\WSL\Ubuntu\ext4.vhdx` (Windows path `\\wsl.localhost\Ubuntu\home\captain\W1700KNPU`).
- **Retired `C:` scratch distro:** `W1700K-BuildScratch-20261021` (UUID `b0b1bc48-d684-4090-a8cf-1ecb2939c36d`, transient `/mnt/wsl/w1700k-native-c2`) was consolidated into `Ubuntu` on `D:` and unregistered on 2026-12-07 ([reconcile-20261207/REPORT.md](docs/maintenance/reconcile-20261207/REPORT.md)). Do **not** expect `/mnt/wsl/w1700k-native-c2` or the old `dec03-*` worktrees. Legacy scripts that hard-assert UUID `b0b1bc48-…` (`tools/npu_storage_budget.py`, `tools/link_npu_successor.py`, `tools/npu_successor_replay.py`) need updating before direct reuse.
- **Active local directories (all inside `Ubuntu` on `D:`):**
  - `.build/merged-openwrt` (working OpenWrt build tree) and `.build/openwrt/dl` (shared download cache, symlink target of `.build/merged-openwrt/dl`).
  - `.local/npu-build-scratch/native-c2/` (migrated active RE/audit/replay assets + `host-tools/`).
  - `~/.local/bin/rea` (on login & interactive `PATH`) → **REA 7.0.0** + native Linux **Ghidra 12.2** + Temurin **JDK 25.0.5.1+2** + **Node 22.23.5** under `.local/npu-build-scratch/native-c2/host-tools/` (protected — do not prune as scratch).
  - `.local/signing-key-archive/` (14 archived `.pem` keys), `.local/npu-qualified-images/` (protected historical `.itb` archives), `.local/npu-validation-capsules/` (`world-txp-20261118-a`, `world-checked-irq-v5`), `.local/openwrt-snapshots/latest/`.
- Always build on native Linux ext4, never directly on NTFS. Keep generated builds and private inputs under ignored `.build/` and `.local/`.

---

## 4. Strict Evidence & Truth Boundaries

- Always distinguish **modeled**, **compiled/linked**, **Ghidra-corroborated**, **Unicorn-emulated**, **flashed**, **synthetic-router-tested**, and **actual-client-tested** behavior. Stock NPU parity remains incomplete; never label a WLAN-NPU-disabled baseline as stock parity.
- **Never** claim or imply any of the following from offline emulation, CPU readbacks, parked-hart masks (`0xff`), masked/W1C IRQs, HIF idle polls, or software `STOP`/`CLOSE` replies:
  - natural hardware admission or endpoint registration,
  - electrical SoC RX producer → host GIC IRQ assertion (SPI 118/119, INTIDs 150/151),
  - physical DMA or TXFREE engine retirement/drain across NPU, WFDMA, PPE, Ethernet QDMA, or GDMA,
  - permission to set `SAFE_RECLAIM`/`RESTART`, recycle pending TX tokens/mappings, or rearm queues,
  - device-origin radio `READY`, a deployable/sealed December FIT, physical board boot, or bidirectional real-client Wi-Fi acceptance.
- Keep the router/Ethernet management cable disconnected during offline work. Never force `READY`, substitute modeled replies for device-origin transitions, or promote an experimental W-series pair over TX7 without explicit user authorization.

---

## 5. Preservation, Safety & Engineering Rules

- **Protected assets:** Preserve bootloader dumps, factory/calibration data, `releases/Daybreak21-R1`, `releases/V6.87-rollback`, `.local/signing-key-archive/`, `C:\Users\captain\W1700K-Archives\`, and `C:\Users\captain\W1700K-BuildScratch\maintenance\`. Never upload keys, credentials, or raw device backups.
- **Hardware safety:** Verify actual device model (`gemtek,w1700k-ubi`), FIT/DTB metadata, build status, and SHA-256 hashes before any user-authorized flash. Do not assume `192.168.1.1` is the W1700K. Never switch this computer's Wi-Fi uplink for router testing or override radio transmit power.
- **Historical evidence integrity:** Historical archives (`research/checkpoints/*`, `releases/*`, older maintenance reports) are immutable provenance, not an instruction to apply superseded patches. Keep edits surgical; do not apply global path rewrites to archived evidence or delete an only copy during cleanup.
- **Subagents & credentials:** Use bounded standalone prompts for subagents; keep large evidence in files and return concise summaries/hashes. Never print, persist, commit, or put into prompts any API key or credential value (including `Typesafe API` or GitHub credentials). Reuse existing configured Git/GitHub authentication and verify remote refs/trees after any authorized publication.
