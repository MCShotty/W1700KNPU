# W1700K UBI2 rebase and project merge audit

**Source:** `r38717-merged-ff3d7f0d5d`, lock `82d3f929`. This is the project's non-OC
board snapshot, not an official release or a boot-tested image. The exact source, tests,
public FIT readback and branch identities are in [EVIDENCE.json](EVIDENCE.json).

## Upstream decisions

- [Official OpenWrt](https://github.com/openwrt/openwrt/tree/9fdf81defe107103244874a1fda6f8c7ed5070e1)
  remained at `9fdf81de`, Linux 6.18.64. The official package still selects
  mt76 `0936617d`; the separate mt76 development head is not the firmware package.
- The [UBI2 carrier](https://github.com/OpenWRT-fanboy/OpenW1700k/tree/ff3d7f0d5d02557c8fc15d4eda524de1f5f31bdf)
  rebased onto that official commit. A range-diff pairs all 30 old carrier patches
  and identifies [one new MT7996 fix](https://github.com/OpenWRT-fanboy/OpenW1700k/commit/fb6f7cf968cfcd1b460a095ec2895514e052ee45).
  Eligible 5 GHz forwarding now falls back to host DMA by default when 5 and 6 GHz
  stations coexist. The state uses single-copy reads/writes; transitions clean flow
  entries for eligible interfaces enumerated by mac80211 instead of caching netdev
  references per band. WED and other bands keep their forwarding paths. This is not
  a general offload disable, a measured speedup or a DMA-retirement witness.
  The driver recomputes the state on station add/remove; the source does not
  promise an immediate table rebuild merely from writing the module parameter.
- The [builder](https://github.com/w1700k/builds/compare/b110c93e3702ad4c5ce05293198f34715296b4ac...24fa3c16f1b3691f3fb2a7cf3ef6c4d2444241b2)
  moved back one commit, dropping only its temporary PCM overrides. The official
  kernel already supplies the default-off setting. Refreshed
  [packages](https://github.com/openwrt/packages/compare/3d60cb11768eb1a5c1a4b508f82f7f5187582a01...d9e0d5664244ee3743b0b588f90c56ff3ff1c2ed)
  and [LuCI](https://github.com/openwrt/luci/compare/12a630342bcd0ee5bdc16607f8a53d5b7d4acd83...48f93bd9beb6060f9950b261e494f16f572e1a2b)
  update adguardhome, openthread-br and luci-app-pbr; none is selected. Routing,
  telephony and video were already current. The latest published UBI2 image at
  this cutoff is still [December 1](https://github.com/w1700k/builds/releases/tag/ubi2_2026.12.01_r38698-59bcffd57f);
  the kernel73/kernel74 releases are separate tracks.
- The new [official Gemtek image](https://downloads.openwrt.org/snapshots/targets/airoha/an7581/)
  is `r38668-83fbea0d3a`, FIT SHA256 `db9d2bcf`. Its published profile, checksum
  and downloaded bytes agree. Extracting the selected W1700K DTB/rootfs shows
  the raw NPU firmware pair, `mt76.ko` and `mt7996e.ko` are byte-identical to the
  [previously inspected official image](../2026-12-02-openwrt-upgrade/REPORT.md).
  Official includes NPU queue, RX polling, TC and hardware initialization; it does
  not supply our checked RRO reset/join or our sixth coherent DMA reservation.
  Stable [25.12.6](https://downloads.openwrt.org/releases/25.12.6/targets/) still has
  no Airoha target. The relevant comparison is snapshot to snapshot.

## What the merge actually changed

[Rebuild the export](rebase_export.py) with a Git object store containing the two
carrier histories. A temporary index verified 25 official file contents/modes and
10 deletions before removing their duplicate local patch hunks. The two **tracked
OpenWrt trees** then differ only at the new carrier bypass patch. The separate
project overlay needed a real port: native mt76 preparation initially rejected the
teardown hunk because the upstream netdev cache no longer exists. We removed only
its obsolete release loop and refreshed the struct context. The final integrated
patch applies without fuzz; the complete checked shutdown routine is unchanged
and still runs before freeing the device.

Fresh source replay verified 101 OpenWrt and five LuCI export pins. Native defconfig
reproduced the tracked board selections. Relative to the predecessor, the kernel's
97,582-entry byte/mode/owner/symlink inventory changes only one empty preparation
stamp name. Backports changes its revision label and stamp. mt76 changes four
actual source files (`init.c`, `main.c`, `mmio.c`, `mt7996.h`), plus patch backup
and stamp files. The kernel config seed and final olddefconfig match; the symbolized
board DTB is byte-identical, retains 15 stock OPPs up to 1.2 GHz and the 16 MiB pool.

[Actual driver function tests](verify_bypass.py) exercised 560 cases with modeled
kernel services across four netfilter/WED configurations; four incorrect variants
failed. All three changed translation units compiled as AArch64 objects with
the OpenWrt package flags against an explicitly identified prior kernel. This
object check is not a same-lock radio link. All five retained LuCI scripts parsed;
the hostapd MLO suite passed 32 cases, 1,195 checks and seven negative variants.

The [native package readbacks](NATIVE-INPUTS.json) independently extracted the
new firmware and Wi-Fi APKs. Both reproduce the prior archive byte-for-byte:
`080df967` for the checked firmware, `cbcd5914` for all 34 Wi-Fi files. The
negative build without DATA failed. Native target configure reproduced package
ABI `5885329a92085617fefd000dd7650e1e`; it is not a substitute for ELF vermagic.
[The radio link check](link_radio.py) requires a pinned, completed kernel; it
checks the entire old and new prepared input inventories and permits only an
empty kernel preparation-stamp rename. Do not substitute an older radio module.

## Firmware validation

The rebased firmware's [provider, caller and raw RV32 checks](RUNTIME.json)
also pass on their stated scopes. The actual provider passed 60 copy and
publication cases and rejected eight mutants. The current compiled driver
reproduced 270/270/268 initialization frames; 18 startup faults stopped before
the hardware gate. All three current raw first-publication prefixes verified
under the unchanged boot wall limit, including Linux's early version query.
A slower generic observer hit the limit and is recorded separately. The
fresh 19,261-call host reference is not a completed raw guest replay.

### Module and package readback

The [terminal radio and package receipts](DEPLOYMENT.json) bind the verified
predecessor kernel `a5a0a2aa` to the new radio sources. Radio B completed
with eight root modules, a 15-module ELF dependency closure and 1,865 import
entries checked across that closure. Its receipt is `d915d3a9`. The first
attempt reached source admission but stopped when Ubuntu exited; it is not
used as a link result. The one-shot replacement ran with the same memory
and time limits and did not load any module.

[Native package verification](seal_native.py) independently rebuilt and
re-extracted 38 APKs containing 39 kmods and six selected MT7996 firmware
assets. The larger package set includes everything bundled with the kernel
package dependencies, not 39 prerequisites of one module. Normalized raw
and packaged module bytes matched. `depmod` and `modprobe --show-depends`
checked the NPU, Ethernet and radio load ordering in an isolated directory.
The checked NPU pair and the 34 Wi-Fi scripts also passed another extraction.
Producer `9e0eb8d7` is an offline package result, not a world, FIT or boot.
`hostapd-common`, `iw` and `wireless-regdb` are configuration-only dependencies
in that receipt.

The [separate userspace build](USERSPACE.json) upgrades two selection-only
dependencies to extracted packages: `iw` 6.17-r1 and `wireless-regdb`
2026.09.03-r1. A fresh target staging directory supplied the newly built
`libnl-tiny`; independent stripping reproduced the entire packaged AArch64
executable and shared library. OpenWrt's [offline solver](check_userspace.py)
selected exactly five packages, including libc and libgcc, and rejected
both missing-library controls. No target scripts ran. This does not build
`hostapd-common`, `wpad-openssl`, LuCI or a complete image.

All three [producer-bound raw runs](RAW-START.json) started. At the
recorded checkpoints an [independent reconstruction](verify_full.py)
matched 99, 65 and 17 caller RPCs respectively, including 7, 5 and 2
full-pool comparisons. Six [rehash controls](prefix_controls.py) failed
as expected. These are prefixes, not terminal or on-board results.
The [local checkout note](LOCAL-REPLAY.md) identifies the current main worktree
and explains when it is safe to release this lock.

### BA release ABI

[Replaying the actual ARM64 constructors](release_abi.py) checked the stock
driver, the official W1700K image, and our freshly linked `mt7996e.ko`.
[Binary identities and results](RELEASE-ABI.json). All 1,025 legal BA session
IDs were exercised with three modeled transport outcomes per path. Both
Linux senders produced the same 14-byte body / 10-byte TLV; stock produced
12 / 8. Direct senders propagated modeled failures. The stock queued callback
called the actual stock sender but returned zero even when its transport failed.
Eight allocation-failure controls also followed their expected cleanup paths.
This is execution of host-module machine code with modeled OS/transport
services, not execution of WM or a radio drain witness. Do not change the
Linux padding or permit reuse based on this result. REA identified the current
module as ARM64; its decompiler timed out. These findings come from the ELF
relocations and bounded execution, not decompiler output.

## Project branches and PRs

At project head `10308e8`, the live and local heads for
`codex/npu-cold-memory-cloud-validation-20260930` and
`codex/npu-cold-page-ownership-20261001` both had zero incoming commits and
zero incoming files. GitHub [PR #1](https://github.com/MCShotty/W1700KNPU/pull/1)
and [PR #2](https://github.com/MCShotty/W1700KNPU/pull/2) are merged into main.
Both head and merge commits were verified as ancestors, and GitHub returned no
open PRs. No empty merge, force-push or topic branch removal is required.
The complete original patches (80 files for #1, 32 for #2) were independently
compared byte-for-byte with their first-parent merge diffs; both match.

No router was contacted, no Wi-Fi association was changed and no private device
files were exported. Complete three-profile firmware replay, selected world/FIT,
and board/client acceptance are separate from the checked package producer.
