# W1700K source refresh and GitHub audit, December 2

Source: **r38712-merged-c3f6c66f87**, Linux **6.18.64**, mt76 `0936617d`.
This is the project's non-overclocked UBI2 source snapshot, not a published
OpenWrt version or a flashable image. The board build was pinned at
`3863ce34`; the final official source pin is `5b668056`. The subsequent
commit touches only Qualcomm patches, so the board build ID stays the same.
[Exact pins and checks](EVIDENCE.json).

## Upstream changes

| Source | Diff | Decision |
| --- | --- | --- |
| [UBI2 carrier](https://github.com/OpenWRT-fanboy/OpenW1700k/commit/c3f6c66f87df6a1b601ff6d85a4c213e9b61d12b) | Of 30 carrier patches, 29 are patch-equivalent and one changed. The tip-to-tip tree diff is one clock patch. | Use the upstream MMIO selector directly; remove our duplicate. Its resulting C differs only by one wrapped line. |
| [Official OpenWrt](https://github.com/openwrt/openwrt/compare/15863887fdd301a59e94bef4ce8f89b09be1d233...5b668056892720a8b45c7d329b8718900bfa7ce5) | Four commits: IPQ50xx config, generic AN7581 PCM default-off, Allwinner U-Boot 2026.10, and a Qualcomm CPR patch refresh. | Carry the exact net change to 21 files (rename-aware). The UBI2 Git ancestor is still `15863887`; the integrated official tip is not the carrier's Git parent. The full 106-file Qualcomm patch directory, including deletions and modes, matches upstream. |
| [Board recipe](https://github.com/w1700k/builds/commit/24fa3c16f1b3691f3fb2a7cf3ef6c4d2444241b2) | Disables AN7581 PCM for UBI2 and SNAPSHOT. | The official generic config now supplies this default. No board-local override is necessary. The target config, SoC DTS and CPU power-domain patch equal the carrier's pre-boost parent. |
| [Packages](https://github.com/openwrt/packages/commit/29ddb79f928677fe7f3b7ddd2a75b280b89ea334) | PBR 1.2.4-2. | Updated the feed; PBR is not selected. LuCI, routing, telephony and video were already current at the cutoff. |

None of the three official commits replaces the W1700K packet-offload
implementation. Upstream BQL/TX mapping, PPE/QDMA handling and mt76 link/scan
improvements are already present. The checked firmware, queue ownership,
MLO transaction controller and LuCI changes remain. The official shared-MAC
MLO controller is not a proven replacement for our transition/rollback paths.
[Full upstream NPU comparison](../2026-12-02-openwrt-upgrade/REPORT.md).

## Project branches

Compared every local and remote topic head with `main` using merge-base
diffs and incoming commit counts. Both had **zero incoming commits and zero
changed files**. GitHub lists [PR #1](https://github.com/MCShotty/W1700KNPU/pull/1)
and [PR #2](https://github.com/MCShotty/W1700KNPU/pull/2) as merged;
both merge commits are in main's history. There was no open PR or distinct
topic change to merge. No branch was deleted or force-pushed.

## What is qualified

The preceding project commit `b41596c` fixed RX-event admission and bound
eight raw 6.18.64 modules with 1,371 resolved imports. That binary receipt
belongs to its own lock. The refreshed source has a new backports
`compat_version`; matching kernel versions alone do not requalify it.
[Queue fix and eight-module readback](../2026-12-02-rx-event-admission/REPORT.md).

- The cumulative patch replay checked 122 OpenWrt and five LuCI file pins.
  The refreshed kernel configuration independently resolved to `97646c6b`,
  the same effective configuration as the linked parent. The clock, Ethernet
  and corrected NPU provider each compiled to an ARM64 object. The later
  Qualcomm-only update changes none of their inputs.
- The actual provider and clock functions passed the host allocation and
  512 reset/status checks. The hostapd transaction suite selected the active
  checkout: 32 cases, 1,195 assertions and seven rejected mutations. Five
  LuCI files parsed and 254 host tests passed. No router was contacted.
- The first 640 MiB preparation hit its cgroup limit during parallel XZ
  decompression. A fresh, single-threaded XZ run passed under the same
  640 MiB cap, with swap disabled; original failure logs were kept.
- The final [source inventory](SOURCE-SCOPE.json) checked 97,581 kernel
  entries, all 349 mt76 payload entries, and all 3,133 backports entries.
  Relative to the original December kernel input, only the provider fix
  and the clock line join differ. Only the revision label differs in
  backports. The actual install rule accepted the 168-hook firmware pair
  and rejected missing DATA. The source-built board DTB was byte-identical
  to its checked predecessor: five fixed reservations, a 16 MiB coherent
  pool, and 15 stock OPPs from 500 to 1,200 MHz. It was not read from a FIT.

For a read-only comparison with the original kernel and radio inventories,
use `verify_refresh.py --kernel-build-dir <native-kernel-build-directory>`.
The verified native directory is
`.local/npu-build-scratch/native-c2/december-upstream-refresh-d/linux-airoha_an7581`.
The comparison permits the verified clock line join, corrected provider and
exact version label only; checks still cover path sets, file bytes, modes,
ownership, symlinks and empty preparation markers. This does not substitute
for a linked producer, RV32 replay, packaged FIT or hardware test.
