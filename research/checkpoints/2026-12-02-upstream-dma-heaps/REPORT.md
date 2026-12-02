# OpenWrt and project branch sync, December 2

Current source: **r38716-merged-c3f6c66f87**, Linux 6.18.64, mt76 `0936617d`.
This is a W1700K non-OC source snapshot, not an official release or a
boot-tested image. The [lock, readbacks and branch evidence](EVIDENCE.json)
are distinct from the [preceding kernel build](../2026-12-02-current-module-link/KERNEL.json).

## What changed

| Input | Upstream diff | Result for this board |
| --- | --- | --- |
| [Official OpenWrt](https://github.com/openwrt/openwrt/compare/5b668056892720a8b45c7d329b8718900bfa7ce5...9fdf81defe107103244874a1fda6f8c7ed5070e1) | Three commits, four files: optional DMA-BUF heap modules, including the system heap, and the RTL8214FC cable test. | Carried the exact official diff. The heaps expose userspace allocation; they do not provide the board's NPU coherent pool or prove DMA retirement. The PHY change is under the Realtek target, not Airoha. |
| [Packages feed](https://github.com/openwrt/packages/compare/29ddb79f928677fe7f3b7ddd2a75b280b89ea334...3d60cb11768eb1a5c1a4b508f82f7f5187582a01) | Updates kitty-terminfo and fixes keepalived hotplug synchronization of unlisted files. | Updated to `3d60cb11`; neither package is selected. LuCI, routing, telephony and video pins already matched their remote heads. |
| [Non-OC UBI2](https://github.com/OpenWRT-fanboy/OpenW1700k/tree/c3f6c66f87df6a1b601ff6d85a4c213e9b61d12b) and [builder](https://github.com/w1700k/builds/tree/24fa3c16f1b3691f3fb2a7cf3ef6c4d2444241b2) | Neither head moved. The last published UBI2 release is still [December 1](https://github.com/w1700k/builds/releases/tag/ubi2_2026.12.01_r38698-59bcffd57f). | Kept the carrier, pre-boost profile, NPU, Wi-Fi and UI work. The snapshot revision advances four increments from the board version stamp at `3863ce34`; the preceding Qualcomm-only commit did not change that stamp. |

The [official firmware package](https://github.com/openwrt/openwrt/blob/9fdf81defe107103244874a1fda6f8c7ed5070e1/package/kernel/mt76/Makefile) still pins
mt76 `0936617d`. Its [separate development branch](https://github.com/openwrt/mt76/compare/0936617dc529ff9da0385221d3fa6de732231177...10be1829783cff271f5e81111258387a72b5192b)
is 248 commits ahead at this cutoff. That is not the driver in the official
firmware. See the [NPU feature comparison](../2026-12-02-openwrt-upgrade/REPORT.md)
for the distinction between official offload and our checked lifecycle.

## Validation

- Replayed the cumulative export in a fresh tree: 126 OpenWrt file pins
  and five LuCI pins. From the carrier's official ancestor `15863887`
  through all seven official commits, all 25 final paths match official
  bytes and modes, and all ten deleted paths are absent.
  [Repeat the readback](verify_upstream.py) with the official Git repository
  as its argument after running `tools/prepare_build.py` at this revision.
- Native OpenWrt defconfig reproduced the tracked config exactly. Only the
  board version label changed relative to the prior config. Kernel and both
  radio packages prepared cleanly. Recursively comparing the prepared trees
  found six changed DMA-BUF/TEE files, no mt76 payload change and only
  `compat_version` in backports, apart from the preparation stamps.
- The generated kernel seed adds exactly `# CONFIG_DMABUF_HEAPS_SYSTEM is not set`.
  Linux olddefconfig still yields `97646c6b`. The clock, Ethernet and NPU
  provider compiled as AArch64 relocatable objects. All 512 modeled reset
  and status cases, the RX-admission check, and the close/token controls passed.
- The freshly compiled board DTB is byte-identical (`31a060d7`); it passes
  the reservation-aware 16 MiB pool check and retains all 15 stock OPPs,
  500 to 1,200 MHz. This was source DTB verification, not a FIT extraction.
- 281 host tests passed. All five changed LuCI scripts parsed. The retained
  hostapd MLO transaction suite passed 32 cases and 1,195 assertions, and
  rejected seven faulty variants. The current firmware package install rule
  accepted the checked CODE/DATA and manifest and rejected missing DATA.

## Branches and PRs

Compared all advertised project heads and their local counterparts, including
the merge-base file diff, not just branch names. At project main `258990b`
both topic branches had zero incoming commits and zero incoming paths.
[PR #1](https://github.com/MCShotty/W1700KNPU/pull/1) and
[PR #2](https://github.com/MCShotty/W1700KNPU/pull/2) are merged; their head
commits **and** recorded GitHub merge commits are ancestors of main. There
were no open PRs. No redundant merge, force-push or branch deletion was needed.

The predecessor firmware APK, completed kernel and RRO OPEN have their
own receipts. A new full kernel/radio link, package readback, three-profile
replay and world/FIT are still needed for this lock. No board was contacted
or flashed, and no protected device files are part of this sync.
