# W1700K NPU & OpenWrt Workbench

Canonical workspace for the **Gemtek MXF-W1700K** (Airoha AN7581 / EN7581 SoC + MediaTek MT7996 tri-band Wi-Fi 7) non-overclocked OpenWrt port and full NPU reverse-engineering and implementation effort.

## TX8 r6 on OpenWrt main · January 1, 2027

[Build and emulation report](research/checkpoints/2027-01-01-tx8-image/REPORT.md) · [Validation](research/checkpoints/2027-01-01-tx8-image/CHECKS.json) · [Instruction counts](research/checkpoints/2027-01-01-tx8-image/PERFORMANCE.json) · [Image comparison](research/checkpoints/2027-01-01-tx8-image/IMAGE.json) · [Guest results](research/checkpoints/2027-01-01-tx8-image/GUESTS.json) · [Source pins](firmware/tx8/r6-mainline.json)

**Use a fresh experimental export.** This version follows OpenWrt main `r39987-dc90bac4ce`, Linux `6.18.71` and mt76 `8ff5a5a1`. The shipping source lock stays on TX7. The r5 comparison is separate. RF delivery, hardware throughput and cold recovery require physical testing.

| Matched r6 components | Revision |
| --- | --- |
| mt76 / mac80211 / hostapd | r18 / r27 / r8 |
| wifi-scripts / firewall4 / ucode / FlowSense | r15 / r3 / r3 / r8 |
| Ethernet and radio module tags | `qdma-v10`, `w1700k_mlo=v3`, `w1700k_latency=v5`, `w1700k_roles=v2` |
| [Checked firmware](firmware/tx8-r6.json) | CDM4 v4, CODE `bd72e29a…`, DATA `833d83cf…` |

The private development image passed 80 kernel module ABI checks. Its kernel and symbol-bearing board tree matched the local build byte for byte. The [network payload check](tests/npu/tx8/check_offload_build.py) compared 33 files, including 14 driver modules after OpenWrt stripping. This is an offline result. No router was contacted or flashed.

**Hardware forwarding.** Fresh r6 configurations request routed and trusted LAN bridge hardware offload. Existing UCI settings survive upgrades. LuCI can control LAN bridge offload separately. Offload can bypass SQM/CAKE. Unsupported flows can still use the host. If the bridge hook fails, the firewall retries with routed hardware offload before its normal recovery path.

**Adaptive multi-link operation.** The host schedules eligible bursts using the two firmware-approved transmit roles. At PPE admission, the AP can choose an eligible link using current queues, channel occupancy and signal. A bound flow keeps its radio until aging or teardown. No extra per-packet ARM selector runs on the bound path. The 2.4 GHz radio uses group 0. Both 5 and 6 GHz use group 1. All three bands participated in emulation across different pairs. A third simultaneous transmit station ID for one client remains unverified and disabled.

The 6,425-decision Clang replay reduced the mean adaptive overhead from **185.02 to 57.99 ARM64 instructions** at 250 Hz. The target uses 100 Hz. Its OpenWrt GCC build measured **82.98 extra instructions**, down from 87.41 in the earlier GCC build. Four overlapping flows took four PPE lookups across 754 packets in each arm. Use `tx8_latency_tids=0xf9` for best effort, voice and video, `0xf0` for voice and video, or `0` for the fixed split. Priorities cannot distinguish applications that share a TID.

**Virtual networking.** The [wired](tests/npu/tx8/virt_net.py) and [Wi-Fi](tests/npu/tx8/virt_wifi.py) guests checked IP forwarding, NAT, bridge offload, PPPoE and VLAN 201. All four wired runs preserved 257 neighboring software flows while retiring 256 for a single peer. All 16 Wi-Fi runs restored traffic after reconnecting. The 20 boots delivered 42,212 test IP packets. The guests use a test initramfs. The optional `--fit` check compares their kernel and packaged files against a trusted local image.

**Link counters.** Run `ucode tx8_mlo_stats.uc <interface> 1000` using the [read-only sampler](tools/tx8_mlo_stats.uc) for a one-second interval on a matched running build. Omit `1000` for cumulative readings. The sampler checks the individual peers before summing and omits their identities from the report.

**Accounting.** The NPU retains 512 shared directional counters for wired-to-Wi-Fi and Wi-Fi-to-Wi-Fi handoffs. A 513th eligible flow can still bind. For observation use `tx8_cdm4_accounting=1`, `tx8_cdm4_limit=512` and `tx8_cdm4_spill=1`. Leave TC credit off pending board validation. FlowSense separates currently bound MLO slots from cumulative bind decisions. The [redacted snapshot tool](tools/tx8_counter_snapshot.sh) and [interval checker](tools/tx8_wifi_delta.py) support `--mlo-binds` and `--all-active 512` in separate runs.

```sh
# Use the pinned carrier and mt76 stores described in the mainline report.
python3 tests/npu/tx8/replay.py --revision r6
python3 tools/tx8_candidate.py --revision r6 --destination .build/tx8-r6
```

**Package check.** For a trusted local r6 build, the [offload checker](tests/npu/tx8/check_offload_build.py) accepts `--openwrt` and `--fit` alongside its kernel and wireless build paths. It compares the selected FIT kernel and network files with Kbuild and unpacked APKs. Run the complete image verifier separately.

The [RX benchmark](research/checkpoints/2026-12-29-tx8-latency/REPORT.md) covered ten 512-flow workloads. The concentrated case fell from 492.32 to 358.24 RV32 instructions per packet. [G0/G1 and optional G2](research/checkpoints/2026-12-28-tx8-g2-direct/REPORT.md) are separate from the 512 Wi-Fi egress counters. G2 defaults to off. The emulator held 434 directional bindings with both banks qualified. Physical attribution remains open.

Earlier evidence covers the [upstream guest comparison](research/checkpoints/2027-01-01-tx8-network/REPORT.md), [channel and switch port](research/checkpoints/2026-12-31-tx8-virt/REPORT.md), [mainline admission code](research/checkpoints/2026-12-30-tx8-mainline/REPORT.md), [counter placement](research/checkpoints/2026-12-29-tx8-placement/REPORT.md), [MLD station roles](research/checkpoints/2026-12-29-tx8-scale/REPORT.md), [Wi-Fi 7](research/checkpoints/2026-12-29-tx8-mlo/REPORT.md), [factory G2](research/checkpoints/2026-12-28-tx8-g2/REPORT.md), [accounting](research/checkpoints/2026-12-28-tx8-wifi-accounting/REPORT.md), [radio counters](research/checkpoints/2026-12-28-tx8-counters/REPORT.md), [admission](research/checkpoints/2026-12-28-tx8-admission/REPORT.md), [factory replay](research/checkpoints/2026-12-28-tx8-triband/REPORT.md) and the [hardware protocol](research/checkpoints/2026-12-28-tx8-triband/HARDWARE.md).

## TX8 r5 development candidate · December 28, 2026

The **opt-in TX8 r5** firmware and Linux driver completed 339 setup exchanges, started all eight workers and recovered one live reorder session for each of 1,025 IDs in emulation. TXDONE setup used 98.2% fewer guest instructions than r4. The driver retains its 500 ms mailbox deadline. Physical timing, radio behavior and client throughput still need a W1700K test. The default build stays on TX7.

```sh
# Rebuild twice and run the checked loader, mailbox, recovery and traffic tests
python3 tests/npu/tx8/replay.py

# Export a matched driver, firmware recipe and lock to a fresh directory
python3 tools/tx8_candidate.py --destination .build/tx8-r5
```

See the [r5 results and hardware checks](research/checkpoints/2026-12-28-tx8-live-rro/REPORT.md), [first-start experiments](research/checkpoints/2026-12-28-tx8-first-start/REPORT.md) and [candidate pins](firmware/tx8.json). The branch reconciliation restored the W35 evidence digest. The [908–910 eMLSR patch series](firmware/r38877-mlo-npu/mt76-patches) stays experimental and outside the selected driver build. Earlier Daybreak21-R1 hardware results used WLAN NPU support compiled out.

---

## TX7 baseline and reconstruction history

| Track | Current Pin / Artifact | Verified Scope | Open Gates |
| --- | --- | --- | --- |
| **Shipping Source Lock** | `r38728-merged-3e2654d3e6-tx7` (lock `fcc181b2`, [source-lock.json](firmware/source-lock.json)) | OpenWrt `3e2654d3`, carrier `e5a5b349`, Linux `6.18.64`, `mt76` `0936617d` (`r7`), 15 stock non-OC OPPs (`500–1200 MHz`), 16 MiB NPU `"dma"` pool, `0xe000` `tx-bufid` | Full December world/FIT build & seal; upstream shared Wi-Fi MAC allocator migration |
| **Shipping Checked NPU Pair (TX7)** | CODE `3b28d3f2…` (`1,099,244 B`), DATA `0d34c8c8…` (`25,728 B`), profile `mt7996-native-cold-v3` | 23 linked RV32 components, 173 hooks, park-before-rings (`cold-ring-gate.c`), TXFREE retry, RX publication fences (`rx-publish.S`), 339-exchange r7/TX7 joint run ([2026-12-04-tx7-joint-irq](research/checkpoints/2026-12-04-tx7-joint-irq/REPORT.md)) | Electrical RX producer → GIC IRQ assertion; generation-matched physical DMA/TXFREE drain across all 5 engines; `SAFE_RECLAIM`/`RESTART` remain clear |
| **Experimental RV32 Reconstruction** | Merged on `main` through **W34** + Full RE Atlas + W33 endpoint trace | 21 subdirectories under [firmware/npu/](firmware/npu/README.md) (`0x8405403c`..`0x8405e800`): **31 / 424** named stock functions (**7.9%** of `.text`, `8,458 B`) reconstructed in C (W12–W34), plus full 424-function / 53-gap / 237-MMIO Atlas and W33 live `mt76_npu_init` → `mt7996_mcu_init` trace (23 wires / 16 queues) | **Active next goal (`Wave 0` → `Wave 5`):** unify W12–W16 onto W34 and clean-room reconstruct the remaining **~92.1%** (`393` funcs + `53` gaps + `.rodata`/`.data`) of `en7581_MT7996_npu_rv32.bin` (plus track Ethernet-only `en7581_npu_rv32.bin`); physical silicon gates remain open |
| **Live Official OpenWrt Snapshot** | `r38868-e4f75793b0` (Linux `6.18.66`, built `2026-12-07`, local `.local/openwrt-snapshots/latest`) | Verified vs. `sha256sums`, `profiles.json`, and `tools/inspect_w1700k_snapshot.py` ([NONOC_MERGE.md](docs/NONOC_MERGE.md)): 172 upstream commits since `3e2654d3`, **0** NPU/`mt76` changes; ships unmodified vendor RV32/DATA blobs (`e743d1b5…` / `61a75afb…`) | Upstream has wired the shared Wi-Fi MAC allocator in `wifi-scripts` (still unported here); lacks our 16 MiB `"dma"` pool, checked loader, and DMA/RRO retention fixes |
| **Protected Board Releases** | [releases/Daybreak21-R1](releases/Daybreak21-R1/REPORT.md), [releases/V6.87-rollback](releases/V6.87-rollback/README.md) | September wired-management boot verified on `Daybreak21-R1`; checksums verified | Historical rollback/provenance only; predates TX1–TX7 and December `6.18.64` stack |

---

## Authoritative Documentation

- **Master RE Architecture & Address Map:** [docs/NPU_REVERSE_ENGINEERING_MAP.md](docs/NPU_REVERSE_ENGINEERING_MAP.md) — unified map of all 243 checkpoints, TX7's 23 components, W12–W34's 21 RV32 directories, the 424-function / 237-MMIO RV32 RE Atlas, and all 16 kernel/`mt76` patches.
- **NPU Firmware & Contracts Index:** [firmware/npu/README.md](firmware/npu/README.md) — 26-object RV32 archive, 31 synced Linux provider files, 21 experimental RV32 directories, and all 8 reconciled ABI/ownership contracts.
- **Prioritized Resume Plan:** [docs/REMAINING_WORK.md](docs/REMAINING_WORK.md) — current open engineering and hardware gates.
- **Upstream & Snapshot Comparison:** [docs/NONOC_MERGE.md](docs/NONOC_MERGE.md) — W1700KNPU vs. official OpenWrt `r38868-e4f75793b0` (`6.18.66`) and `OpenW1700k` `ubi2`.
- **Agent & Workspace Rules:** [AGENTS.md](AGENTS.md) — engineering constraints, evidence boundaries, and single-distro WSL layout.
- **Host / Storage / REA Maintenance:** [docs/maintenance/reconcile-20261207/REPORT.md](docs/maintenance/reconcile-20261207/REPORT.md) (supersedes the retired `C:` scratch layout from [rea-20261203](docs/maintenance/rea-20261203/REPORT.md), [cleanup-20261203](docs/maintenance/cleanup-20261203/REPORT.md), [audit-20261118](docs/maintenance/audit-20261118/REPORT.md), and [migration](docs/migration/REPORT.md)).
- **Complete Chronological History (append-at-top):**
  - [docs/W1700K_STOCK_PORT_CURRENT_REFERENCE.md](docs/W1700K_STOCK_PORT_CURRENT_REFERENCE.md)
  - [docs/W1700K_STOCK_PORT_LEDGER.md](docs/W1700K_STOCK_PORT_LEDGER.md)
  - [docs/W1700K_STOCK_PORT_LOGGING_SESSION_20260625.md](docs/W1700K_STOCK_PORT_LOGGING_SESSION_20260625.md)

---

## Repository Layout

- `firmware/`: pinned [source-lock.json](firmware/source-lock.json), cumulative [openwrt.patch](firmware/patches/openwrt.patch) & [luci.patch](firmware/patches/luci.patch), tracked OpenWrt overlays (8 Airoha kernel patches, 8 `mt76` patches, W1700K DTS, MLO/LuCI packages), RV32/provider C & assembly under `firmware/npu/`, and `build.config`.
- `tests/`: Automated host, sanitizer, ELF/source-replay, Unicorn RV32/ARM64 emulation, and Wi-Fi/MLO tests.
- `tools/`: build preparation, checked firmware assembly (`build_npu_pair.py`, `npu_image.py`), FIT verification (`verify_merged_image.py`, `inspect_w1700k_snapshot.py`, `seal_npu_image.py`), and multi-part artifact restoration (`restore_artifact.py`).
- `research/`: Dated checkpoint directories through `research/checkpoints/2026-12-28-tx8-g2-direct`, stock split inputs (`research/stock/`), and checksummed historical archives. Archived experiments are provenance, not active build inputs.
- `releases/`: immutable `Daybreak21-R1` and `V6.87-rollback` release bundles with checksums and verification receipts.
- `.build/`, `.local/` *(gitignored)*: active local OpenWrt tree (`.build/merged-openwrt`), shared download cache (`.build/openwrt/dl`), reconciled RE/REA runtime (`.local/npu-build-scratch/native-c2/host-tools/`), signing-key archive (`.local/signing-key-archive/`), historical `.itb` archives (`.local/npu-qualified-images/`), and downloaded official snapshots (`.local/openwrt-snapshots/latest`).

---

## Local Environment, Build & Verification

- **Workstation WSL Layout:** Single standalone `Ubuntu` (WSL2) distribution at `D:\WSL\Ubuntu\ext4.vhdx` (`/home/captain/W1700KNPU`, Windows path `\\wsl.localhost\Ubuntu\home\captain\W1700KNPU`). Build exclusively on native Linux ext4, never directly on NTFS.
- **Reverse-Engineering Toolchain (REA 7.0.0 + Ghidra 12.2):** Installed on `D:` under `.local/npu-build-scratch/native-c2/host-tools/` (Node `22.23.5`, Ghidra `12.2`, Temurin JDK `25.0.5.1+2`) and exposed on `PATH` via `~/.local/bin/rea` (`rea doctor --provider ghidra --json`).
- **Python Emulation Dependencies:** Unicorn, Capstone, and `pyelftools` are provided in `.local/npu-reset/python-lib`.

```sh
# 1. Run the repository discovery suite
PYTHONPATH=.local/npu-reset/python-lib python3 -m unittest discover -s tests

# 2. Rebuild the 26-object RV32 archive and verify the shipping TX7 checked pair
make -C firmware/npu
PYTHONPATH=.local/npu-reset/python-lib make -C firmware/npu pair
PYTHONPATH=.local/npu-reset/python-lib make -C firmware/npu pair-check

# 3. Run the portable provider/loader/retry/V2 host sanitizer suite (ASan/UBSan/LSan)
python3 tests/npu/test_cold_memory_plan.py --name readme-cold-replay

# 4. Inspect a downloaded official OpenWrt W1700K snapshot
PYTHONPATH=tools:.local/npu-reset/python-lib python3 -B tools/inspect_w1700k_snapshot.py \
  .local/openwrt-snapshots/latest/profiles.json \
  .local/openwrt-snapshots/latest/openwrt-airoha-an7581-gemtek_w1700k-ubi-squashfs-sysupgrade.itb

# 5. Prepare and build from a fresh OpenWrt destination (never contacts a router)
python3 tools/prepare_build.py --destination .build/local-openwrt
python3 tools/build_firmware.py --destination .build/local-openwrt --target tools/install --name local-tools
make -C .build/local-openwrt package/firmware/linux-firmware/prepare V=s
PYTHONPATH=.local/npu-reset/python-lib:tests/npu python3 tools/build_firmware.py --destination .build/local-openwrt --name local-build
```

Large split artifacts use `.parts.json` manifests; reassemble with `python3 tools/restore_artifact.py <manifest> --output <dest>` (end-to-end SHA-256 verified).

---

## Preservation & Safety Rules

- Keep private router backups, factory/calibration, bootloader dumps, `.pem` signing keys, and recovery archives local — never upload keys, credentials, or raw device backups.
- Target board identity is `gemtek,w1700k-ubi` (OpenWrt U-Boot layout); always verify actual device model, FIT/DTB metadata, and SHA-256 digests before any authorized flash.
- Never silently rewrite historical checkpoint evidence into claims of current support; keep shipping TX7, experimental W-series pairs, and physical hardware status strictly separated.
- Upstream source licenses apply to source/diffs; proprietary stock vendor blobs are analysis inputs, not a redistribution license.
