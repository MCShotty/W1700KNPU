# Unified Experimental Non-OC Merge

## OpenWrt main r39987 · January 1, 2027

The [r6 build](../research/checkpoints/2027-01-01-tx8-image/REPORT.md) pins [dc90bac4ce](https://github.com/openwrt/openwrt/commit/dc90bac4ce4525d56c87a16a49ea81c9a59a40aa) and keeps all five feed pins. Ten commits since r39977 added VSC73xx support and updated U-Boot tools and libunwind. The clean replay applied 858 Linux patches. Linux remains at 6.18.71, the normalized selection contains 218 package names and nine additional feature settings and the CPU clock table is unchanged.

Use mt76 `8ff5a5a1` release 18 and require `w1700k_latency=v5` on both TXQ modules. The [image comparison](../research/checkpoints/2027-01-01-tx8-image/IMAGE.json) confirms the kernel, board selection, network payload, firmware and module ABI for a private development build. Shipping remains on TX7.

## OpenWrt main r39977 · January 1, 2027

[OpenWrt 9b32d37015](https://github.com/openwrt/openwrt/commit/9b32d37015cb128db99eeb25725536bc907f7d56) splits `udbg` from ucode and assigns release 2 upstream. The local recipe now uses release 3 for the decoder change. The normalized configuration leaves the optional debugger unselected. All 227 previously selected packages remain selected. The [driver replay](../research/checkpoints/2027-01-01-tx8-network/REPORT.md) predates this packaging-only change by one commit.

## Experimental mainline comparison · January 1, 2027

The [r6 selection](../research/checkpoints/2027-01-01-tx8-network/REPORT.md) follows OpenWrt main `28faa2935cceac26a74835d579a14244a0fcee1b` at r39976. The six commits after r39970 changed Microchip and Qualcomm targets and host Python checks. The fresh export retained all five feed pins, reproduced the package selection and checked 183 OpenWrt and six LuCI files. Local mt76 release 17 reuses the selected PHY during a host burst decision. The CPU table, memory reservations, shipping TX7 lock and r5 comparison remain unchanged.

## Experimental mainline comparison · December 31, 2026

[TX8 r6](../research/checkpoints/2026-12-31-tx8-virt/REPORT.md) now follows `c7f7e5c86f463c81d583aab0ad1bfd8d4cd9c9d6` at r39970. The verified official W1700K image was r39961. The [source manifest](../firmware/tx8/r6-mainline.json) retains 72 carrier inputs. The new DSA changes are upstream backports, while the wifi-scripts r15 fallback and LuCI multi-radio membership handling are local. The CPU table and coherent reservation are unchanged.

## Experimental mainline comparison · December 30, 2026

[TX8 r6](../research/checkpoints/2026-12-30-tx8-mainline/REPORT.md) uses OpenWrt main `218fac3ebf7d68c9277de724252215edafa3085f` (`r39914`), Linux `6.18.71` and mt76 `8ff5a5a1`. The official AN7581 build marker observed during this sync was `r39898-365a1c4be6`. Main was 16 commits ahead. The [input manifest](../firmware/tx8/r6-mainline.json) pins all five feeds, imports 72 named carrier files and replaces the incompatible TX7 radio and decoder overlays. The non-OC CPU table and coherent DMA reservation remain board requirements. The original shipping lock stays at `fcc181b2`.

## Shipping comparison from 2026-12-07

The shipping project source lock is **`r38728-merged-3e2654d3e6-tx7`** (lock `fcc181b2`, [firmware/source-lock.json](../firmware/source-lock.json)): official OpenWrt integrated through `3e2654d3`, carrier `e5a5b349`, Linux **6.18.64**, `mt76` `0936617d` (`r7`, 8 local NPU patches), 8 Airoha kernel NPU/coherent-pool/PPE/QDMA/RRO patches, and the checked **TX7** RV32 pair (`3b28d3f2…` / `0d34c8c8…`, 23 components, 173 hooks, park-before-rings, TXFREE retry, and RX publication fences). Separately, experimental RV32 source reconstruction progressed through **W30** on `main` (`c4e2594`) and the **W31** draft on `codex/w31-npu-resource-wait-draft` (`9c0d677`); see [docs/NPU_REVERSE_ENGINEERING_MAP.md](NPU_REVERSE_ENGINEERING_MAP.md).

On **2026-12-07**, the live official OpenWrt `airoha/an7581` snapshot was downloaded into `.local/openwrt-snapshots/r38868-e4f75793b0/` (`latest`), verified against both `sha256sums` (7/7 `OK`) and `profiles.json`, and inspected with `tools/inspect_w1700k_snapshot.py` (`INSPECT.json`):

| Area | Official OpenWrt Snapshot (`r38868-e4f75793b0`, 2026-12-07) | W1700KNPU (`r38728` / TX7 / `mt76` `r7`) |
| --- | --- | --- |
| **Upstream delta (`3e2654d3…e4f75793`)** | 172 commits ahead: Linux bumped `6.18.64 → 6.18.66` plus Airoha thermal, SerDes SCU PHY, UART, and flowtable patch refreshes. **0 upstream NPU or `mt76` commits.** | Pinned at `3e2654d3` / `6.18.64`; `OpenW1700k` `ubi2` diverged (`220 ahead / 32 behind` vs `e5a5b349` after fork rebase). |
| **Built FIT & kernel modules** | Sysupgrade FIT `337516ce8b1910c7a4e5de7167b587c1facfe22e3b36e906512bcfdfe5d190bd` (`13,534,019 B`, Linux `6.18.66`, `hardware_tested: false`). Rebuilt `mt76.ko` (`91e377d8…`) and `mt7996e.ko` (`de4cb8bc…`) keep the same upstream NPU symbol set (`mt76_npu_alloc_queue_mem` and `mt7996_npu_rro_reset_join` remain absent). | Full December TX7 world/FIT not yet built or sealed (last board-flashed image is September `Daybreak21-R1` on `r36536`). Adds 8 Airoha kernel patches + 8 `mt76` patches (`900`–`907`) for coherent-pool retention, checked DMA/RRO/PPE/QDMA ownership, >4 GiB FW-TXP unmap, RXWI drain, V3 RRO credit preservation, WFDMA fetch stop, and publisher joining. |
| **NPU firmware & DT memory** | Unmodified proprietary vendor blobs (`rv32` `e743d1b5…` 122,336 B, `data` `61a75afb…` 3,084 B); 5 DT memory regions (`tx-bufid` `0x6800`, no dedicated `"dma"` pool). | Reproducibly built checked TX7 pair (`3b28d3f2…` / `0d34c8c8…`) + 6th 16 MiB `shared-dma-pool` (`"dma"`) + `0xe000` `tx-bufid` + W12–W31 experimental RV32 C/asm reconstruction. |
| **Wi-Fi userspace** | Shared Wi-Fi MAC allocator wired across `netifd`/`hostapd`/`wpa_supplicant`. | Still behind on the shared MAC allocator (20 `wifi-scripts` files diverged to preserve MLO transaction/rollback); migration remains queued in [REMAINING_WORK.md](REMAINING_WORK.md). |

## Previous comparison: 2026-12-03

The selected project now integrates **seven newer official commits** through
[`3e2654d3`](https://github.com/openwrt/openwrt/commit/3e2654d3e69b35e07d1648afd049b47ff0fee870).
The last two affect Qualcomm EDMA and IBM EMAC, not the selected Airoha
target. All 1,034 paths in the Airoha, generic Linux, mt76 and linux-firmware
source directories match the preceding prepared tree; only the config's
release label changed.
The live carrier is still `e5a5b349`, with 32 carrier-only commits. The
[source, NPU and PR comparison](../research/checkpoints/2026-12-03-openwrt-ft-sync/REPORT.md)
distinguishes the new roaming and audio integration from the unchanged
kernel, mt76, five feeds and checked NPU pair. No project topic or PR
had outstanding work to merge. Older statements below describe their own checkpoints.

The previous project revision was [tx5](../research/checkpoints/2026-12-03-tx4-rro-close/REPORT.md).
Its provider CLOSE acknowledgement patch is local to the project. The
OpenWrt, ubi2, mt76, kernel, five feed and RV32 pair pins are unchanged
from the tx4 upstream/PR comparison below.

The preceding [tx4 firmware](../research/checkpoints/2026-12-03-npu-txdone-return/REPORT.md)
was **r38721-merged-e5a5b349ed-tx4**, lock `b29287ee`, Linux **6.18.64**.
Rechecked the live Git refs against tx4 on December 3: official main
`8f4c921a`, carrier ubi2 `e5a5b349`, all five feeds, and the build workflow
`b110c93e` match. Official has **0** commits missing from the carrier;
the carrier has **32** board commits on top. There is no version bump to
apply. The tx4 prepared tree matched all 102 OpenWrt exports, five LuCI
exports and 31 component installations, including file modes. Its TXFREE
retry is project implementation, not an upstream change.

At the time of this diff, project `r38721-merged-e5a5b349ed-tx3` (Linux 6.18.64, lock
`0bc1bb2f`) already includes the live [OpenWrt main tip](https://github.com/openwrt/openwrt/commit/8f4c921a7a322563a63dc4b140a2159aadff5bab).
The [non-OC ubi2 tip](https://github.com/OpenWRT-fanboy/OpenW1700k/commit/e5a5b349ede66094990e7518f35c34cc86e1cad0)
has 32 commits on top, with no upstream-only commits. All five feed tips
and the board-build workflow match the lock. Official and carrier mt76
select the same `0936617d` source and archive hash. No source upgrade was
available. The [latest published non-OC release](https://github.com/w1700k/builds/releases/tag/ubi2_2026.12.02_r38718-5f46dfd279)
is r38718; published images and branch tips are separate comparisons.

The higher-numbered carrier release tracks are not new kernels on ubi2.
Its [kernel73 target](https://github.com/OpenWRT-fanboy/OpenW1700k/blob/fb404695ae06d7454123d9f6415683a91135328f/target/linux/airoha/Makefile)
offers testing kernel 7.3.7; the [kernel74 target](https://github.com/OpenWRT-fanboy/OpenW1700k/blob/77decf180297315f113feb7f1ed022fee686d633/target/linux/airoha/Makefile)
offers 7.4-rc5. Both list 6.18 as the default kernel series. Selecting
either testing kernel would be a new kernel port, not a fast-forward of
official main or the selected non-OC board source.

| Area | Verified difference and decision |
| --- | --- |
| Official firmware | [25.12.6](https://downloads.openwrt.org/releases/25.12.6/targets/) does not publish an Airoha target. The [official AN7581 snapshot](https://downloads.openwrt.org/snapshots/targets/airoha/an7581/) does. Its W1700K FIT is now **r38668-83fbea0d3a**, SHA-256 `db9d2bcf1b0436faa49204bb98552150e0384d666fc67d2aec0e10009f46a1cd`. Both the live profile and checksum list matched the downloaded image. The two radio modules, original vendor CODE/DATA and five NPU memory names match the previous official snapshot. The current official source is 21 commits ahead of that image's source. |
| Shared NPU driver | Official already ships NPU RX polling, queue initialization, TC setup and MT7996 HW init/stop. Reuse upstream's coherent mailbox, BA reserved-memory setup, shared-queue BQL, PPE flush-error handling and QDMA retry. These do not replace a checked firmware loader or prove when a radio has stopped reading a TX mapping. |
| Project NPU path | Our build installs the checked CODE/DATA and pair manifest, uses a sixth 16 MiB coherent pool and retains ownership of exposed mappings. The official DT has a `0x6800` TX buffer-ID reservation versus our `0xe000`. Keep our full-length TX and single DMA-owner tracking. The carrier's lost-TXFREE timer is not a completion witness; it must not release held checked mappings. Neither image inspection nor software tests establish physical retirement. |
| Wi-Fi userspace | The netifd package recipe and source pin (`a1e39a45`) are identical. The difference is in **wifi-scripts**: official `lib/netifd/wireless.uc` imports the shared MAC allocator and exposes get, sync, release, list and owner-disconnect handling. Our overlay contains the allocator file but does not wire those calls. Against prepared tx4, 20 of 35 official wifi-scripts files, 19 of 36 carrier files, and both hostapd/supplicant ucode files differ. The allocator and its AP/STA/MLO callers need one tested migration; copying the file alone adds no behavior. |

The [tx4 Wi-Fi contract replay](../research/checkpoints/2026-12-03-tx4-world/WIFI-SYNC.json)
found that the allocator itself and the wpad ACL are byte-identical to
official. Its bookkeeping passed eight offline checks, including a refused
cross-owner collision, retention on rename, and different release semantics
for static versus dynamic entries. The selected service registers **none of
the four** upstream RPC methods. Our existing hostapd transaction and radio
membership paths passed 32 and 24 cases respectively on the locked source.
These are reference and regression checks, not an integrated allocator or
a successful radio connection.

Compared the contents and modes of every upstream file in the Airoha
kernel and mt76 patch directories against prepared tx3: **170/171**
official files match (the carrier modifies the HSUART patch), and **191/192**
carrier files match (our pre-boost CPU power-domain patch differs).
These counts exclude our additional patches. All **102** locked OpenWrt
exports, **5** LuCI exports, **31** component installations and the complete
board configuration matched the prepared tree. [Official FIT readback](../research/checkpoints/2026-12-03-npu-tx-submit/OPENWRT-SNAPSHOT.json);
[earlier driver-level comparison](../research/checkpoints/2026-12-02-openwrt-upgrade/REPORT.md).

**Project branches and PRs.** After fetching all GitHub heads, both topic
tips and their merges were ancestors of project `main` at `5e07bd76`.
There were no open PRs or incoming topic commits. The binary patch from
the original fork point to each tip exactly matched its first-parent
merge diff: [#1](https://github.com/MCShotty/W1700KNPU/pull/1) (80 paths,
SHA-256 `5cd87bfab554b762b7533d9d71a1122d5440c1d9833f6dcd5f28b24b2c8bde02`)
and [#2](https://github.com/MCShotty/W1700KNPU/pull/2) (32 paths,
`056121180317cc84a3827d6077b63e2552a59341a5e25ecb8a3b71cf5700b42d`).
No branch needed merging or deleting. No project FIT or board test was
produced by this comparison.

**Tx4 GitHub recheck.** Fetched every project head before publication.
At local `61a845bd`, remote main `a16da991` was two commits behind and
zero ahead. Both topic tips still had zero incoming commits. GitHub marked
both PRs merged and returned zero open PRs. Recomputed the two binary diffs
above against their actual first-parent merges (`eb31bae`, `87a8a2e`);
both byte comparisons matched. Restored the missing local tracking link
for the second topic; neither topic ref changed. No merge, branch deletion
or forced update was necessary. The official profile and its checksum list still agree on
`db9d2bcf` for r38668; it is not a newly built project image.

**Recheck at project `c2441c03`.** Fresh Git refs still give 0 official-only
and 32 carrier-only commits. The clean-index replay gives OpenWrt tree
`7a0c80e3` and LuCI tree `91b6b066` before our overlays. All 102 OpenWrt
exports, five LuCI exports, 31 installed NPU components and the board
configuration match the prepared tx4 tree. Ten package Makefiles and LuCI
assets had been recorded as executable in project Git although the lock
and prepared files say 0644. Only their repository modes changed. The
export verifier now rejects this drift without writing to upstream Git
object stores. Neither the firmware version nor the checked pair changed.

GitHub advertised three heads. Local/remote main matched; the two topics
had 0 incoming commits (231 and 225 behind respectively), both merge
patches above still matched byte-for-byte, and there were 0 open PRs.
All six detached build worktrees were clean and their tips were ancestors
of main after restoring the scratch mount. No merge or deletion was needed.
The [terminal receipts](../research/checkpoints/2026-12-03-tx4-world/TERMINAL.json)
separate source sync from a successful image build.

## September 2026 record

Status: source merge, complete image build and offline image verification pass.
The subsequent user-authorized flash passes basic boot and wired management,
with matching FIT readback and unchanged protected data. Wi-Fi remains blocked
by a pre-existing retained channel-161/SA validation error. See
`research/checkpoints/2026-09-23-nonoc-flash/REPORT.md`; full hardware/NPU
acceptance remains open.

The 2026-09-30 provider update validates both firmware images before either
copy and rejects empty files. It is included in the main kernel patch/source
lock and passes fault tests, complete provider object builds and source replay.
The September 23 flashed image predates this change. Details:
`research/checkpoints/2026-09-30-npu-loader/REPORT.md`.

The user's 2026-09-23 instruction makes the current implemented changes one
experimental source/build target. Earlier checkpoint labels such as
"unpromoted" describe historical state, not a separate current source track.
Missing implementation and missing hardware proof remain missing; integration
does not turn either into a completed feature.

## Pinned Base

- Non-OC release: [`ubi2_2026.09.23_r36536-288d79449f`](https://github.com/w1700k/builds/releases/tag/ubi2_2026.09.23_r36536-288d79449f).
- OpenW1700k: `288d79449f622a37c727cb12e81e85dba822aecb`.
- Kernel: 6.18.52, replacing 6.18.44.
- mt76 fork: `01367e60db433534ad0aa3d3b6c886de8cb7d44c`.
- LuCI: `d24568155976063c56ad001a0bd5d10ab4880f3e`.
- Other feed pins, source hashes and component mappings: `firmware/source-lock.json`.
- Build tree: `.build/merged-openwrt`. The old `.build/openwrt` remains intact.
- Unified image revision: `r36536-merged-288d79449f` in both the root filesystem
  and upgrade metadata. The standard OpenWrt `version` file prevents shallow
  Git history from reporting `r0`; the final hash suffix also satisfies APK.
- The newer mt76 archive is checksum-pinned rather than using upstream's `skip`.

## Combined Changes

- Their newer kernel, Wi-Fi firmware, PHY/platform/CPU-frequency fixes,
  standalone offload, monitoring and extra applications form the new base.
- Our Wi-Fi/MLO/userspace fixes and SQM/CAKE, adblock, SoftEther, HTTPS and
  custom status packages are retained. Full OpenSSL wpad/apk/HTTPS variants
  resolve mutually exclusive package choices. Only the W1700K image's selected
  modules are built; their all-kmods repository-build setting is not required
  for the combined installed feature set.
- Our mt76 changes 001-009 are reconciled into
  `900-w1700k-integrated-npu.patch`, preserving their debugfs/token views too.
  The Linux control client is compiled into mt76 through shared canonical
  `firmware/npu` sources, not maintained as an independently drifting copy.
- Provider mailbox ownership, memory preflight, V2 transport, IRQ/work lifetime
  and reset-controller corrections are in `999-w1700k-integrated-npu.patch`.
  The new 500ms poll remains. Setup retries are limited to allocation failure;
  ambiguous timeouts and remote/I/O errors are not blindly replayed. Every
  reserved region is validated and captured before the first setup command.
- Our older GRO-advertisement patch is superseded by equivalent behavior plus
  broader GRO synchronization already in their base.
- The bootstrap BIND gate is now part of `firmware/npu/control-v2.c`. It is
  byte-identical to the previously validated staged gate. The ten RV32 core
  units build together with `firmware/npu/Makefile`.
- Their channel-analysis and upgrade UI changes are included. The download
  helper now requires the appropriate LuCI session permission, POST for staging,
  the correct board/non-OC asset, actual SHA256 verification and compatibility
  validation before replacing the staging file. It performs no flashing.
  The UI explicitly warns that public upstream upgrades replace these custom
  kernel/NPU changes, even when settings are kept.

## Verification

- Source merge retains the newer mt76 pin and resolves the actual overlaps.
- 109 actual-C memory/load preflight cases pass against the merged provider.
- 6,174 allocation-retry cases and three broken-implementation controls pass.
- 44 Linux executor cases pass with the merged provider/client: 367 executor
  and 606 provider-model assertions. OF/regmap/storage/delivery/mutexes are modeled.
- Twenty actual prepared kernel/mt76 files match the merged/tested sources
  byte-for-byte; the final focused tests execute those prepared driver sources.
- Ten RV32 core objects and their deterministic static archive compile.
- The integrated bootstrap suite passes three valid profiles, six early-BIND
  cases, six cold failures, 28 transport rejections, 786 policy cases and eight
  mutants. All-hart cold-start composition passes with 50 retained detours,
  209 host and 96 server comparisons, failure and missing-hook controls.
- 18 synthetic updater cases pass without network access or flashing;
  authentication, wrong-board/tag, digest, compatibility and concurrency failures
  preserve the existing staged image. ShellCheck passes.
- Fresh host tools, cross-toolchain and complete `make world` pass. Final FIT
  component hashes, kernel payload, model/layout/compatibility, 218 installed
  packages, 78 module ABIs and selected driver/provider symbols verify.
- The actual DTB has the corrected 56 KiB TX buffer-check reservation and
  non-overlapping BA region. Non-OC OPPs cover 500-1200 MHz; this is configuration,
  not a measured CPU frequency. All packaged MT7996 firmware files match the
  pinned newer source. Ten RV32 objects verify as 32-bit RISC-V.
- A final clean-checkout replay reproduces all 60 locked changed source files.
  Source whitespace, Python syntax, ShellCheck and both LuCI JS syntax checks pass.
- Every upstream explicitly selected package is retained. Compared with our
  185 prior selections, only five TLS/certificate variants and the generic NPU
  firmware selection are replaced; their OpenSSL and board-specific MT7996
  replacements are verified inside the image. See `package-selection.json`.
- Independent Windows SHA256 readback verifies 151 source, receipt and image files.

Compact receipts are retained in
`research/checkpoints/2026-09-23-nonoc-merge/`; working inputs and complete build
logs remain under `.local/merge-nonoc-20260923/`. Authoritative source is exported
into `firmware/`. `validation.json` binds final sources to the receipts, including
the host-only metadata updates made after native tests; executable inputs match.

An initial bootstrap run stopped short of its expected endpoint under build
load. Its identical ELF passed isolated replay, and the complete rerun passed
with a recorded 60-second wall budget while retaining the 3-million instruction
bound and state assertions. A canceled run is not counted. Intermediate revision
metadata and APK-version failures were corrected and the final image rechecked.
Jev claim checks support the source/build scope and reject inferring physical
recovery or preservation of custom code by the public updater; they are not
substitutes for the deterministic checks above.

## Built Artifact

Local image:
`.build/merged-openwrt/bin/targets/airoha/an7581/openwrt-airoha-an7581-gemtek_w1700k-ubi-squashfs-sysupgrade.itb`

- Size: 26,932,042 bytes.
- SHA256: `132a35c746e008345032d1c862ea1ace1ef7a27d87a3fd363b8225045554e670`.
- Board: `gemtek,w1700k-ubi`; compatibility: `2.0`.
- Source lock SHA256: `1411822d0022b531f690eb8c28c1ca48e3d23985e1a9d8835bab7c6d6254176a`.

This is an experimental image with a subsequent basic physical boot check,
not full router/client/recovery acceptance. The original merge session did not
flash or publish; the separately requested GitHub commit and flash are recorded
in the ledger and physical boot checkpoint.

For a fresh build destination, run `tools/prepare_build.py`, then
`tools/build_firmware.py --name new-build --jobs 4`. Existing destinations and
receipt names are deliberately not overwritten. Offline verification is
`PYTHONPATH=.local/npu-reset/python-lib python3 tools/verify_merged_image.py --name new-image-check`.

## Still Incomplete

The Linux V2 client is part of the driver build, but automatic cold-session
initialization/caller wiring is not yet implemented. The RV32 core compiles,
but the real loader and postgate/native-hook integration are not yet complete;
the supplied MT7996 NPU firmware is not silently replaced with an emulator image.
Physical ownership/drains, complete reset/removal/rearm and stock parity remain
unverified. These are implementation gaps inside this unified experimental
project, not changes withheld on the grounds that they are experimental.

Daybreak21 R1 with WLAN NPU disabled remains the protected rollback baseline.
The merged image is now running after the separately authorized basic flash
test. Protected recovery, calibration, credentials and rollback images are
unchanged. There was no restricted INODE/DESC execution, subagent delegation,
radio configuration change or recovery stress test.
