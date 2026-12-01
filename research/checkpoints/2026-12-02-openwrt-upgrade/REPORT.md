# W1700K: upstream NPU comparison and December OpenWrt upgrade

## Which upstream?

[25.12.6's published targets](https://downloads.openwrt.org/releases/25.12.6/targets/)
do not include Airoha. The [official AN7581 snapshot](https://downloads.openwrt.org/snapshots/targets/airoha/an7581/)
does ship a Gemtek W1700K UBI sysupgrade image. On December 2 its profile and
checksum list agreed on FIT `e1bad209`, revision `r38665-43276866f7`, Linux
6.18.64. The [published source](https://github.com/openwrt/openwrt/tree/43276866f7fd98951943de8110351b317e382f82/target/linux/airoha)
and the [sampled main tip](https://github.com/openwrt/openwrt/compare/43276866f7fd98951943de8110351b317e382f82...83fbea0d3a05d2d5eed840e4a34a8e543e7a0e2e)
differed only in two Realtek-target files, not the AN7581 platform.

Our previous carrier was `r36536`, Linux 6.18.52, mt76 `01367e60`. The
active build now uses the [December 1 UBI2 board release](https://github.com/w1700k/builds/releases/tag/ubi2_2026.12.01_r38698-59bcffd57f):
**`r38698-merged-59bcffd57f`, Linux 6.18.64, mt76 `0936617d`**. This is
the project's board fork, not an official point release. It retains the board
applications, uses the official snapshot's five pinned feeds, and does not
enable overclocking. [Inputs, object hashes and scope](EVIDENCE.json).

## Driver differences

| Area | What the comparison established | Upgrade decision |
| --- | --- | --- |
| WLAN NPU | The official default FIT names and ships the MT7996 raw pair. Its actual `mt76.ko` defines NPU queue initialization, RX polling and TC setup; its `mt7996e.ko` defines hardware init/stop and RX queue setup. The [official target config](https://github.com/openwrt/openwrt/blob/43276866f7fd98951943de8110351b317e382f82/target/linux/airoha/an7581/config-6.18) selects the Ethernet/NPU drivers built-in. | These are shared capabilities, not missing ports. Keep our independently checked firmware, queue ownership and recovery logic. Our carrier builds the Ethernet and NPU drivers as modules. |
| TX DMA / queue accounting | Official code distinguishes head and page-fragment mappings and serializes BQL completions for shared TX queues. Neither implementation was in our September checked Ethernet source in this form. | Adopted both. Detached entries cannot use a stale netdev for BQL; a checked host-idle timeout still parks the engine without freeing its mappings. |
| PPE / QDMA | Current upstream propagates PPE SRAM flush errors, retries QDMA traffic-rate configuration and supplies the current LRO implementation. The older fork already had hardware aggregation; LRO is not a wholly new capability. | Removed the overlapping local flush change; keep the table owner and retirement checks. Use the upstream retry and rate/queue handling. [Platform patches](https://github.com/openwrt/openwrt/tree/43276866f7fd98951943de8110351b317e382f82/target/linux/airoha/patches-6.18). |
| MT7996 / PHY | The newer [mt76](https://github.com/openwrt/mt76/tree/0936617dc529ff9da0385221d3fa6de732231177) tracks BA state across radio links and schedules scans per PHY. Mainline also supplies RTL8261CE-family support in the Realtek driver. | Kept upstream link bookkeeping, join each initialized PHY's scan worker on teardown, and use `rtl8261c-firmware` instead of the old standalone PHY module. |
| Firmware and memory | The official vendor CODE and DATA match our two original input hashes exactly. They are not the assembled checked pair. Its DT requests five NPU regions; its TX-buffer-ID reservation is `0x6800`. | Rebuilt the 168-hook pair from the official FIT inputs. Keep our verified `0xe000` reservation, BA placement and sixth dedicated 16 MiB DMA pool; do not copy the stock DT whole. |
| Fork-only behavior | The board carrier adds a v0.8 pair, a 5/6 GHz bypass policy and a timer for lost TXFREE completions. These are not findings about official OpenWrt. | The v0.8 blobs fail our original-pair hashes. Elapsed time cannot prove checked DMA retirement, so the timer-based sweep is restricted to the non-held path. No simultaneous-band throughput measurement was made. |

The official snapshot has a published image with the vendor offload path.
We do not yet have a sealed December image, physical DMA-retirement proof,
or real-client throughput and recovery results. A symbol or packaged blob is
not a board test, and this comparison does not establish equivalence of every
routine in the vendor firmware.

## What stayed local

The new board profile inherits the upstream Gemtek common DTS. Our overlay
only adds the checked pool to the current board description. Three carrier
files (the AN7581 target config, SoC DTS and CPU power-domain patch) use the
release's [pre-boost parent](https://github.com/OpenWRT-fanboy/OpenW1700k/commit/237a0df50f423e780899e388f8372b5bc7c215b3).
The existing board verifier passed all 15 stock OPPs from 500 to 1,200 MHz
as well as the fixed carveouts and dedicated pool. It was not loosened.

All five project LuCI files were rebased on the new feed. We retained the
matched Wi-Fi runtime scripts where switching only one side would mix the
new shared MAC-address API with our existing MLO transaction and rollback
logic (21 files differ from the carrier). This does not pin the hostapd
binary to September. Migrating that userspace contract remains separate
from adopting the newer radio driver.

## Verification and next steps

- Fresh preparation and a clean re-application verified **100 OpenWrt files,
  five LuCI files, all feed commits and repeatable defconfig**. The defaults
  now select `.build/openwrt-ubi2-20261201`; the old lower tree is untouched.
- Applied the carrier and custom patches to the hash-pinned Linux, mt76 and
  mac80211-backports sources. Seven ARM64 relocatable objects built: NPU
  provider, Ethernet, mt76, connac, MT7996, CPUFreq and CPU power-domain.
  These object checks used retained target configuration/toolchain inputs;
  they are not a fresh world or final modpost/packaging receipt.
- 235 host tests passed. The ported stop/timeout functions also passed a
  modeled C test for shared users, final close, missing idle or writeback,
  detach and checked versus legacy token sweeping. All 32 MLO transaction
  cases (1,195 assertions) passed; the five LuCI scripts parsed. No router
  contact, module load or flash.
- Produce a fresh source authority and linked module producer for this lock,
  replay against those inputs, then build and seal a separate world with its
  selected FIT, DTB and world-built Ethernet module. December 1's
  `successor-frame-c` is for **6.18.52** and cannot qualify this upgrade.

To repeat the shipped-artifact inspection, use the official profile JSON
and its matching sysupgrade ITB (both pinned in the evidence above):

```sh
PYTHONPATH=tools:.local/npu-reset/python-lib python3 -B tools/inspect_w1700k_snapshot.py \
  profiles.json openwrt-airoha-an7581-gemtek_w1700k-ubi-squashfs-sysupgrade.itb
PYTHONPATH=tools:tests/npu:.local/npu-reset/python-lib python3 -B tests/npu/check_ubi2_upgrade_policy.py \
  --kernel /path/to/patched/linux-6.18.64 --mt76 /path/to/patched/mt76
```
