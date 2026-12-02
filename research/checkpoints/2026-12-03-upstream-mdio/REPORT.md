# W1700K upstream sync: r38719

The selected non-OC source is **r38719-merged-2cca8e9143**, kernel 6.18.64,
mt76 `0936617d`, project lock `bef7735e`. This is a source and configuration
sync, not a release of a new project FIT. [Checks and full hashes](EVIDENCE.json).

## What changed

| Source | Diff against our preceding lock | Decision |
| --- | --- | --- |
| [Official OpenWrt](https://github.com/openwrt/openwrt/commit/a825b1c559c02f144c2b914d5a55d6e87b9f91a0) | Two MDIO reset identifiers in the AN7583 device tree. | Inherit the fix. The old sibling EVB DTS fails to compile against these bindings; the corrected one resolves the clock/reset controller and reset IDs 23 and 24. W1700K is AN7581. |
| [Non-OC UBI2 carrier](https://github.com/OpenWRT-fanboy/OpenW1700k/commit/facf891d729e709ed42852c791f0ad942e91c4d0) | All 31 previous carrier patches pair unchanged. One new prerequisite gives MediaTek ASoC IRQs an optional dedicated regmap; the existing AN7581 audio driver uses it. | Inherit it verbatim. With the board's selected kernel configuration sound is off. It is not an NPU driver, reset, or retirement fix. |
| [Packages](https://github.com/openwrt/packages/compare/d9e0d5664244ee3743b0b588f90c56ff3ff1c2ed...b8aaef49a306783d6c5b96e7fdb19338ad53695a) and [LuCI](https://github.com/openwrt/luci/compare/48f93bd9beb6060f9950b261e494f16f572e1a2b...69a3d3c2c84350d505d427bae91d8d94c44353c8) | C17 build fixes for libowfat and wifidog; travelmate frame protection and default-setting handling. | Advance both feeds. The affected packages are not selected. Routing, telephony, video and the builder did not change. |

Both cumulative patches stayed byte-identical. Fresh OpenWrt preparation,
feed installation and defconfig reproduced the checked configuration exactly.
[Source verification](verify_sync.py) recomputes both patched Git trees on each
side, checks the mode and bytes of all 101 OpenWrt and five LuCI export paths,
and confirms that no local modification masks an upstream change.

## NPU, wireless and UI

- [Native source readback](verify_native.py): of 97,582 kernel entries, only the
  two common ASoC files changed, plus an empty preparation stamp rename.
  Applying the new audio patch with zero fuzz to the old files reproduced
  both new files byte-for-byte. Across 3,134 backports entries only the
  revision label and stamp changed. Across 350 mt76 entries only empty
  stamps changed; the prepared driver sources, including teardown, are identical.
- The W1700K device tree reproduced byte-for-byte (`31a060d7`), retaining
  the 16 MiB coherent pool and all 15 stock OPPs, capped at 1.2 GHz. The
  freshly generated kernel seed and resolved configuration also matched.
  This is not proof of a newly linked kernel or of physical DMA retirement.
- All 294 host tests passed. The actual prepared mixed-band driver functions
  passed 560 modeled cases and rejected four mutants. Native ucode exercised
  the selected hostapd MLO helpers: 32 cases, 1,195 assertions, seven rejected
  mutants. The five modified LuCI scripts and the project NPU view passed
  `node --check`. No radio, client, or router was used.
- The [published non-OC r38718 FIT](https://github.com/w1700k/builds/releases/tag/ubi2_2026.12.02_r38718-5f46dfd279)
  is a distinct artifact: 22,774,591 bytes, SHA-256 `3ef0ae1a`. The selected
  FIT components and embedded SquashFS release, board, module architecture
  and firmware hashes were [independently read back](inspect_release.py).
  The artifact's source differs from r38719 only at the sibling MDIO DTS.
  Its RV32 CODE/DATA (`7068a987`/`6fd9506e`) match three successive carrier
  trees, not official OpenWrt's original pair (`e743d1b5`/`61a75afb`).
  The carrier image has five named NPU memory regions; its radio module
  does not define the project's checked RRO reset/join symbol. Keep the
  project's checked package and sixth reservation. No claim about the
  safety or speed of the alternative firmware follows from its hash.

## Project merges

GitHub reports no open PRs. Both remaining topic branches match GitHub and
have zero incoming commits. For [PR #1](https://github.com/MCShotty/W1700KNPU/pull/1)
(80 files) and [PR #2](https://github.com/MCShotty/W1700KNPU/pull/2) (32),
the original binary diffs equal the first-parent merge diffs and both heads
and merges are ancestors of this update. No repeat merge or branch deletion.

## Qualification boundary

See the [local worktree locations and return procedure](../2026-12-02-upstream-band-bypass/LOCAL-REPLAY.md).

On the preceding lock, [V3 completed its real initialization under emulation](PREDECESSOR-V3.json):
the independent readback matched all 270 calls and 19 full-pool comparisons.
The next recorded caller operation was the first reset, not a terminal pass.

The three [producer-bound raw replays](../2026-12-02-upstream-band-bypass/RAW-START.json)
use the previous lock `82d3f929` and repeat its hash checks on exit. Do not
move that checkout or relabel its eventual results. [Native Wi-Fi userspace](../2026-12-02-upstream-band-bypass/USERSPACE.json)
and module producer `9e0eb8d7` also belong to that lock. The new pin still
needs a qualified producer and project world/FIT; board/recovery, physical
DMA retirement and real-client offload remain untested. Keep the cable
disconnected and preserve rollback materials.
