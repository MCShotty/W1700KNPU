# r38721 non-OC sync

The selected development snapshot is **r38721-merged-e5a5b349ed**, lock
`e4e47ec3`, Linux 6.18.64. This updates source and package selections on
project main; it is not a project firmware release. [Exact source and merge checks](SOURCE.json).

| Upstream range | What was inherited |
| --- | --- |
| [Official OpenWrt](https://github.com/openwrt/openwrt/compare/a825b1c559c02f144c2b914d5a55d6e87b9f91a0...8f4c921a7a322563a63dc4b140a2159aadff5bab) | Two changes: read the 10GBase-R link from the Realtek PCS and use the PIE rule's CPU priority on RTL838x. Neither driver is on the selected Airoha target. |
| [Non-OC carrier](https://github.com/OpenWRT-fanboy/OpenW1700k/commit/e5a5b349ede66094990e7518f35c34cc86e1cad0) | Rebased onto that exact official commit. All 32 carrier patches paired unchanged; the end-to-end tree diff contains only the same two Realtek paths. No new NPU, WED, clock or Wi-Fi change was hidden by the rebase. |
| [Packages](https://github.com/openwrt/packages/compare/b8aaef49a306783d6c5b96e7fdb19338ad53695a...0173baa15f9e3c38170590dd6a6ce15d25da8926) and [LuCI](https://github.com/openwrt/luci/compare/69a3d3c2c84350d505d427bae91d8d94c44353c8...a04e0786ce180ac13465015ab6e5a58b416bf4d3) | Selected adblock and its LuCI UI move to 4.5.11, with remote allowlists. The selected LuCI base change is a parameter documentation fix. Other changes include banIP, OLSR, Unbound and an authentication example; their corresponding apps are not selected. Routing, telephony, video and the build workflow stayed pinned. |

The [source verifier](qualify.py) reapplied both cumulative patches to
both sides of their respective ranges in temporary indexes. The original
upstream diffs survived exactly. It then checked the real prepared modes
and hashes for 101 OpenWrt and five LuCI export paths and 31 installed NPU
components. The Airoha target, mt76, mac80211, hostapd, Wi-Fi scripts and
firmware package Git subtrees are identical across the carrier update.
A fresh checkout of all six repositories, feed installation and OpenWrt
`defconfig` reproduced the entire selected configuration. Only the revision
string differs from the preceding configuration. The checked firmware pair,
project LuCI changes and non-OC 1.2 GHz target remain selected.

## Selected behavior

- [Adblock fixture](adblock_check.py): the actual upstream parser, URL-host
  extraction, list merge and descendant filter ran on files in a temporary
  directory. A fixture supplied downloads; DNS output was captured rather
  than installed. Six checks cover fresh data, storing only the remote
  portion, restoring it without stale local entries, DNS-label boundaries,
  replacing a backup with an empty remote list, and local-only operation.
- Fourteen upstream or project JavaScript files passed syntax checks.
  The selected hostapd MLO code passed 32 cases / 1,195 assertions and
  rejected seven mutants under native ucode. The 294 host tests passed.
- From an empty output directory the selected mt76 package prepared its
  actual source with the pinned archive and upstream/project patches.
  Its forwarding harness passed 560 cases across four WED/netfilter
  configurations and rejected four mutants. The first preparation lacked
  the host zstd tool; the second correctly refused to update a read-only
  host stamp. A separate writable stage with the existing read-only tool
  binaries succeeded. No management or radio settings were changed.

The [native file comparison](NATIVE.json) read modes, ownership, links and
contents across all 97,582 kernel, 3,134 backports and 350 mt76 entries.
Apart from renamed empty build stamps, the only change was the backports
release string. The newly compiled symbolized W1700K DTB matched
`31a060d7`, including its 16 MiB coherent pool and all 15 CPU OPPs.
[Native configure, UAPI and runtime test evidence](BUILD-CHECKS.json):
the new target configure rule reproduced the kernel seed and package ABI
`5885329a92085617fefd000dd7650e1e`. An independent Kbuild
`olddefconfig` reproduced the resolved configuration. All 1,057 installed
UAPI header entries matched. This does not relabel an older linked binary.

In a separate empty Kbuild output, r38721 also [compiled both AArch64 driver
objects](DRIVERS.json) using this reproducing config. Compared with the
verified r38719 kernel, both were byte-identical after removing debug
information. The [ELF readback](check_drivers.py) checked all 42 NPU and
45 Ethernet sections and resolved 4,211 and 13,974 debug relocations
respectively. The checked NPU allocation/reset and Ethernet PPE functions
are present. These are new composite objects, not loadable r38721 modules.

## Branches and builds

GitHub lists two project topic branches and no open pull requests.
For [PR #1](https://github.com/MCShotty/W1700KNPU/pull/1) (80 files) and
[PR #2](https://github.com/MCShotty/W1700KNPU/pull/2) (32 files), both
the topic tip and merge are main ancestors. Original binary patch and
first-parent merge patch match in each case. Zero incoming commits on
either branch; no repeat merge or branch deletion.

The normal WSL checkout is `/home/captain/W1700KNPU` on `main`. The
prepared r38721 checkout is under
`.local/npu-build-scratch/native-c2/dec03-e5a5-source/.build/openwrt-ubi2-20261203-e5a5`
relative to it. Run build tools from that linked project's root. The
separate `dec03-2cca-main` worktree retains the r38719 producer's original
source. Do not remove either as a cache or copy its prepared trees over
the recovery-volume reserve.

The [three complete raw profiles](../2026-12-03-current-producer/RAW-MATRIX.json)
belong to r38717; the [eight real APKs](../2026-12-03-current-producer/PACKAGE-READBACK.json)
and the [verified terminal kernel](../2026-12-03-current-producer/KERNEL-TERMINAL.json)
belong to r38719. The [published non-OC r38718 FIT](https://github.com/w1700k/builds/releases/tag/ubi2_2026.12.02_r38718-5f46dfd279)
is not the project's image. A complete r38721 world/FIT, physical DMA
retirement, boot/recovery and real-client offload have not been demonstrated.
After restoring `main`, the private historical verifier reproduced all three
predecessor profiles again. Its output was byte-identical to `RAW-MATRIX.json`
(SHA-256 `2fb3652d`); it did not change the canonical source lock.
