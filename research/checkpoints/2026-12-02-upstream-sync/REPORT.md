# December 2: OpenWrt source sync and project branch audit

The checked source is **r38709-merged-caf59bcc0c**, Linux **6.18.64**, mt76
`0936617d`. This is a source-branch revision, not a published or flashable
firmware release. [Exact inputs and validation hashes](EVIDENCE.json).

## Upstream diff

The old and new UBI2 tips diverge because the board fork rebases. A
`git range-diff` matched all 30 carrier patches one-for-one. The new
[UBI2 tip](https://github.com/OpenWRT-fanboy/OpenW1700k/commit/caf59bcc0cd39db78a237f8822b8396a2a119b17)
contains all 11 [official OpenWrt commits](https://github.com/openwrt/openwrt/compare/83fbea0d3a05d2d5eed840e4a34a8e543e7a0e2e...15863887fdd301a59e94bef4ce8f89b09be1d233)
since their old common base. The carrier-to-carrier tree diff changes 139
files with renames detected. It brings upstream AN7581 clocks, resets,
thermal and USB PHY changes and audio support, not a replacement NPU
packet driver. The two GCC 15 fixes are in the tree; this profile selects
GCC 14. The [last published UBI2 release](https://github.com/w1700k/builds/releases/tag/ubi2_2026.12.01_r38698-59bcffd57f)
is still the December 1 source. The revision number follows the published
common base r38668 plus 11 official and 30 board commits.

[LuCI](https://github.com/openwrt/luci/compare/50e4585f1064f27edb054f7469d6751e3b5fef1b...12a630342bcd0ee5bdc16607f8a53d5b7d4acd83)
advanced 15 commits; none touches the five locally patched LuCI files.
[Packages](https://github.com/openwrt/packages/compare/76d86ee2c6bb0198674b80acf12d9d28f4301fa5...2db9615cacf5e635f851ae3dc9e24e0d33150c9e)
advanced four commits. Routing, telephony, video and the board build recipe
were already current. These are feed branch heads, not a claim that the
published snapshot was built from the same feed set.

## Two clock fixes

- The non-boost target config now keeps upstream's renamed AN7581 PCIe
  and USB PHY selections. The target config, SoC DTS and CPU power-domain
  patch are byte-identical to the **new** carrier's pre-boost parent.
- Initial kernel preparation rejected the carrier's `910-02` patch: the
  new clock driver uses MMIO, not the old regmap call. The rebased patch
  clears the same two XSI selectors and the USB/PCIe selector without
  changing neighboring bits. Without this correction the regression fails.
- The old reset hunks of our `999` patch also failed. Upstream now locks
  and masks the MMIO update and implements inverted PCI reset status. Only
  the obsolete regmap hunks were removed; the Ethernet/NPU changes remain.
  MMIO exposes no regmap errno here. Successful software callbacks do not
  certify device reset or DMA retirement.

## Verification

- Clean reconstruction and an independent temporary-index export verified
  **101 OpenWrt and five LuCI** file pins. All five feed heads matched the
  lock and repeated OpenWrt defconfig matched the committed config exactly.
- OpenWrt's own `make -j1 target/linux/prepare` passed from a clean,
  hash-verified Linux tarball after both clock corrections. Targeted Kbuild
  with the retained GCC 14.4 cross-toolchain produced six AArch64 objects:
  clock, thermal, PCIe PHY, USB PHY, Ethernet and NPU. No modpost or world.
- The compiled W1700K DTB passed the existing board identity, five fixed
  reservations, 16 MiB coherent pool and all 15 stock OPP checks (500-1200
  MHz). This is the board DTB from source, not a DTB extracted from a FIT.
- The new host check ran four mux patterns and 512 reset/status cases;
  reverting the selector patch in a scratch copy failed the intended
  assertion. All 235 host unit tests and the actual prepared hostapd's
  32 MLO transaction cases (1,195 assertions, seven rejected mutations)
  passed. The five locally modified LuCI scripts parsed.

## Project branches

At the pre-sync project head `5f54468a`, both local and remote topic
branches had zero incoming commits and empty `main...topic` diffs:

| PR | Topic head | Merge already on main | Main-only commits at audit |
| --- | --- | --- | ---: |
| [#1](https://github.com/MCShotty/W1700KNPU/pull/1) | `19855dd9` | `eb31bae8` | 184 |
| [#2](https://github.com/MCShotty/W1700KNPU/pull/2) | `936894b7` | `87a8a2ea` | 178 |

GitHub listed no open PR. No topic branch was deleted, rewritten or
re-merged. An earlier pair of uncommitted queue verifier files was not
part of either PR and was left alone. A new linked producer, matching
replay, packaged world/FIT and hardware qualification remain outstanding.
