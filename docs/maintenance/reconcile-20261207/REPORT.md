# December 7, 2026 WSL Reconciliation, Storage Compaction, REA & Snapshot Update

This maintenance record documents the host/WSL consolidation, REA 7.0.0 migration, official OpenWrt snapshot acquisition, and repository documentation reconciliation completed on 2026-12-07. No shipping firmware bytes (`TX7` lock `fcc181b2`), production kernel/driver patches, or hardware qualification claims were changed.

## 1. Single-Distro WSL Consolidation (`D:` SSD)

The previous dual-distro layout (`Ubuntu` on `D:\WSL\Ubuntu` plus `W1700K-BuildScratch-20261021` on `C:`, ext4 UUID `b0b1bc48-d684-4090-a8cf-1ecb2939c36d`, transiently bind-mounted at `/mnt/wsl/w1700k-native-c2` and `.local/npu-build-scratch/native-c2`) was consolidated into a single standalone `Ubuntu` distribution on `D:`.

### Preserved & Migrated Assets (SHA-256 Verified)
- **Signing keys (14 `.pem` files):** Archived under `.local/signing-key-archive/SHA256SUMS` (`0700` dir, `0600` private keys).
- **Historical `.itb` images:** 5 Oct 2026 isolated-world images archived to `.local/npu-qualified-images/historical-isolated-world-20261020/SHA256SUMS` (`0444`); 3 Dec 2–3 scratch images (`dec03-2cca-audit`, `openwrt-upgrade-20261202`, `rebase-ff3d-20261202`) archived to `.local/npu-qualified-images/historical-scratch-dec2026/SHA256SUMS` (`0444`).
- **Active scratch & RE assets (`4.1 GB`):** Migrated directly into `.local/npu-build-scratch/native-c2/` inside `Ubuntu` (`storage-marker-q1.json`, `.world-storage.lock`, `dec04-tx6p6-rx-order`, `dec03-*` audit/probe/owner dirs, `current-2cca-*`, `native-memory-hook-{pair-q9,full-q16}`, and `host-tools/` containing REA 7.0.0, Ghidra 12.2, Temurin JDK 25.0.5.1+2, and Node 22.23.5).
- **Protected workspaces & caches kept intact:** `.build/merged-openwrt` (18 GB), `.build/openwrt/dl` (2.3 GB, 165 files, symlink target of `.build/merged-openwrt/dl`), `.build/openwrt/{private,public}-key.pem`, `.local/npu-validation-capsules/{world-txp-20261118-a,world-checked-irq-v5,verify-live-isolation-q1.py}`, `releases/{Daybreak21-R1,V6.87-rollback}`, Windows `C:\Users\captain\W1700K-Archives\`, and `C:\Users\captain\W1700K-BuildScratch\maintenance\`.

### Retired Junk & Storage Recovery
- Removed ~92 GB of superseded build/audit/capsule junk inside `Ubuntu` (legacy `/home/captain/w1700k-*` / `patch85-*`, `.build/openwrt/{build_dir,staging_dir,bin,tmp,logs}`, 7 superseded `.build/openwrt-ubi2-20261201..20261202*` trees, `.local/npu-isolated-world`, `.local/archives/build-cache`, 42 obsolete Oct validation capsules, 10 orphaned `dec03-*` git worktrees, and APT/ccache/npm caches).
- Compacted `D:\WSL\Ubuntu\ext4.vhdx` offline via `fstrim -v /` + Win32 `CompactVirtualDisk`: **163.74 GB → 82.17 GB** (`D:` free space **16.8 GB → 100.70 GB** / 238.5 GB).
- Unregistered `W1700K-BuildScratch-20261021` and removed its `71.98 GB` VHDX plus the old `24.0 GB` quarantined loop image on `C:` (`C:` free space **41.8 GB → 146.25 GB** / 464.8 GB).

*Legacy script note:* Older scratch-mount helpers (`tools/npu_storage_budget.py`, `tools/link_npu_successor.py`, `tools/npu_successor_replay.py`, `.local/maintenance-disk-20261203/mount_state.py`) still contain historical checks for UUID `b0b1bc48-…` if invoked directly; they are not exercised by the 691-test suite.

## 2. REA 7.0.0 & Ghidra 12.2 Launcher on `D:`

- Updated `~/.local/bin/rea` (original backed up at `~/.local/bin/rea.pre-reconcile.bak`) to invoke the reconciled runtime directly inside `Ubuntu` at `/home/captain/W1700KNPU/.local/npu-build-scratch/native-c2/host-tools/` without requiring the retired `C:` mount.
- Verified `rea-agents` `7.0.0` (matches npm `latest`), Node `22.23.5`, Ghidra `12.2` (`analyzeHeadless` + Linux `x86_64` native decompiler), and Temurin JDK `25.0.5.1+2`: `rea doctor --provider ghidra --json` exits `0` with `healthy: true` (all 9 checks pass).
- Restored Ubuntu's default `~/.profile` and `~/.bashrc` with `~/.local/bin` on `PATH` so `rea` runs directly in both login (`bash -lc`) and interactive (`bash -ic`) WSL shells.
- Historical 2026-12-03 provenance in [docs/maintenance/rea-20261203/](../rea-20261203/REPORT.md) and its test [tests/test_rea_launcher_proof.py](../../../tests/test_rea_launcher_proof.py) remain intact.

## 3. Official OpenWrt Snapshot Acquisition (`r38868-e4f75793b0`)

Downloaded and verified the latest official OpenWrt `airoha/an7581` snapshot for `gemtek_w1700k-ubi` (built `2026-12-07 01:59:29 UTC`) into `.local/openwrt-snapshots/r38868-e4f75793b0/` (symlinked at `.local/openwrt-snapshots/latest`):

- `openwrt-airoha-an7581-gemtek_w1700k-ubi-squashfs-sysupgrade.itb` (`13,534,019 B`, SHA-256 `337516ce8b1910c7a4e5de7167b587c1facfe22e3b36e906512bcfdfe5d190bd`)
- `openwrt-airoha-an7581-gemtek_w1700k-ubi-initramfs-recovery.itb` (`11,665,408 B`, SHA-256 `89dfd1d48a5ce4b059c1f3159669f0469f449874cfc852cbc2ea0c30fa4b34a2`)
- `openwrt-airoha-an7581-gemtek_w1700k-ubi-chainload-uboot.itb` (`287,572 B`, SHA-256 `cfa9ffa86f729409718497efa249861f1bb9f66c91dfdba77032f8527250fddf`)
- Metadata verified (`sha256sum -c SHA256SUMS.verified` → 7/7 `OK`, matching `profiles.json`) and inspected with `tools/inspect_w1700k_snapshot.py` → `INSPECT.json`.
- **Delta vs. `r38728` / Dec 3 snapshot (`r38668`):** 172 upstream OpenWrt commits bumped Linux `6.18.64 → 6.18.66` and refreshed Airoha thermal/SerDes/UART patches with **zero NPU or `mt76` changes**; vendor RV32/DATA blobs (`e743d1b5…` / `61a75afb…`), 5 DT memory regions, `tx-bufid` `0x6800`, and missing `mt76_npu_alloc_queue_mem` / `mt7996_npu_rro_reset_join` symbols are unchanged.

## 4. Documentation & RE Reconciliation

- Added [docs/NPU_REVERSE_ENGINEERING_MAP.md](../../NPU_REVERSE_ENGINEERING_MAP.md) unifying all 239 checkpoints, TX7's 23 RV32 components, W12–W31's 19 experimental source directories, and the 16 kernel/`mt76` patches.
- Rewrote [firmware/npu/README.md](../../../firmware/npu/README.md) (fixing stale 22-vs-26 object counts, formatting typos, and adding all 19 experimental RV32 directories) and reconciled status headers across all 8 `firmware/npu/` contract documents without altering protocol wire specs.
- Rewrote [README.md](../../../README.md), [AGENTS.md](../../../AGENTS.md), and [docs/REMAINING_WORK.md](../../REMAINING_WORK.md) to eliminate multi-thousand-line reverse-chronological contradiction and stale `C:` scratch / dead-unit references while preserving full historical logs in [docs/W1700K_STOCK_PORT_LEDGER.md](../../W1700K_STOCK_PORT_LEDGER.md), [docs/W1700K_STOCK_PORT_CURRENT_REFERENCE.md](../../W1700K_STOCK_PORT_CURRENT_REFERENCE.md), and [docs/W1700K_STOCK_PORT_LOGGING_SESSION_20260625.md](../../W1700K_STOCK_PORT_LOGGING_SESSION_20260625.md).
- Updated [docs/NONOC_MERGE.md](../../NONOC_MERGE.md) with the verified 2026-12-07 `r38868-e4f75793b0` snapshot comparison and current TX7/W31 state.
