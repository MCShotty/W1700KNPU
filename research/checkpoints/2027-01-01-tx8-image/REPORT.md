# W1700K networking on OpenWrt r39987

[Checks](CHECKS.json) · [ARM64 measurements](PERFORMANCE.json) · [Guest results](GUESTS.json) · [Image comparison](IMAGE.json) · [Source pins](../../../firmware/tx8/r6-mainline.json) · [Board procedure](../2026-12-30-tx8-mainline/REPORT.md#board-checks)

## What the measurements establish

In the original 250 Hz Clang comparison, the adaptive transmit queue selector now costs **57.99 extra ARM64 instructions** per decision, down from **185.02**. The W1700K configuration uses 100 Hz. The actual OpenWrt GCC build measured **82.98 extra instructions** there. These instruction counts cannot predict client frame rate, latency or throughput.

Adaptive MLO also runs at PPE admission. The replay placed four overlapping game and call flows with four lookups across 754 packets. The first three kept their hardware destinations after the load reversed. The new flow selected the other band. A bound row has no per-packet ARM link selector. The emulation exercised the compiled code that creates the row and hands off packets. Only a board can establish how often silicon accepts those rows and delivers the packets.

The [experimental r6 selection](../../../firmware/tx8-r6.json) follows [OpenWrt main dc90bac4ce](https://github.com/openwrt/openwrt/commit/dc90bac4ce4525d56c87a16a49ea81c9a59a40aa), a development snapshot checked on January 1, 2027. The checkout is 26 commits past the r39961 comparison image. The ten commits since r39977 cover VSC73xx switch support, U-Boot tooling for another board and libunwind. The five feed pins are unchanged. The kernel remains 6.18.71. The shipping TX7 lock, r5 comparison, CPU clock settings and checked CDM4 v4 firmware pair remain unchanged.

Use a fresh export. The matched releases are mt76 `8ff5a5a1` r18, mac80211 r27, hostapd r8, wifi-scripts r15, firewall4 r3, ucode r3 and FlowSense r8. Both mt76 and mt7996e must carry `w1700k_latency=v5`. The other tags remain `w1700k_mlo=v3`, `w1700k_roles=v2` and `w1700k_ppe=qdma-v10`.

## CPU cost and link selection

The [mt7996 change](../../../firmware/tx8/920-w1700k-reuse-validated-phy.patch) reuses the radio validated under RCU for the queue and band checks. In the same burst, the function returns as soon as it checks backpressure. The longer path still tests load and signal. The selector keeps no new pointer between calls. The 100 Hz build retains the ARM counter for 4 ms burst resolution.

| ARM64 build, 6,425 decisions per mode | Fixed | Adaptive | Extra |
| --- | ---: | ---: | ---: |
| Original Clang, 250 Hz | 280.000 | 465.021 | 185.021 |
| r39987 Clang 21.1.8, 250 Hz | 212.000 | 269.988 | 57.988 |
| r39987 Clang 21.1.8, 100 Hz | 207.000 | 280.290 | 73.290 |
| r39914 OpenWrt GCC, 100 Hz | 190.836 | 278.244 | 87.408 |
| r39977 OpenWrt GCC, 100 Hz | 191.836 | 275.267 | 83.431 |
| **r39987 OpenWrt GCC 14.4.0, 100 Hz** | **189.836** | **272.820** | **82.984** |

The comparable Clang increment fell 68.7%. Compared with r39977, the new GCC build reduced the mean for both modes in all eight individual workloads and the mixed run. The unselected background TID costs 188 instructions in either mode. The per-profile means, p95 values and maxima are in [PERFORMANCE.json](PERFORMANCE.json).

On a mixed workload of 2,314 frames in 1,120 bursts, adaptive scheduling changed links 57 times. The p95 number of outstanding frames fell from 119 to 30 for the game, 118 to 26 for call audio and 168 to 24 for video. These are modeled queue depths. Priorities apply to TIDs and cannot distinguish two applications using the same TID. The default `tx8_latency_tids=0xf9` covers best effort, video and voice. Use `0xf0` to restrict it to video and voice or `0` as a fixed control.

All 576 changes to held resources were handled. The separate QEMU replay reproduced 200,754 link decisions under Clang, GCC 14.2 and OpenWrt GCC 14.4. The paired host and RV32 replay alternated low and high legal TX IDs. All 254 handoffs and 508 modeled GDMA copies passed, including IDs 8,192 and 24,575. Changing the simulated ID schedule left both Clang result files byte-identical.

## Hardware forwarding code

New configurations request hardware offload for routed flows and for the trusted LAN bridge. Upgrades preserve existing UCI choices. If the extra bridge hook fails, firewall4 retries with routed offload. Offloading can bypass SQM/CAKE. Software forwarding remains available for ineligible flows.

The [PPE replay](../../../tests/npu/tx8/triband/ppe_mlo.py) ran the Linux netfilter rule builder, TC callback, driver admission and row publication. It supplied the unbound hit, link state, registers and hardware replies. Every tested pair used the two acknowledged transmit roles. Both high bands share group 1 and retain distinct station and BSS identities. The 2.4 GHz radio uses group 0.

| Check | Outcome |
| --- | --- |
| Admission matrix | 672 accepted, 224 per band. 56 stale or ineligible cases rejected |
| Original rule construction and TC dispatch | 112 IPv4, IPv6, TCP, UDP, VLAN, PPPoE, NAT and bridge cases |
| Additional wired WAN to MLO ingress | 48 each for VLAN 201, PPPoE and both together. 72 per IP family, 36 with IPv4 translation |
| Mixed binds | Adaptive choices of 6, 6, 6 and 5 GHz. Three earlier rows and leases survived |
| GCC instructions for all four admissions | Radio 3,110 fixed and 4,026 adaptive. Ethernet 5,694 on both paths |
| Clang instructions for all four admissions | Radio 3,195 fixed and 4,145 adaptive. Ethernet 5,734 on both paths |
| Wi-Fi egress accounting | All 512 directional leases in use. Flow 513 still bound without a counter |

The GCC increment fell from 924 to 916 instructions over four admissions. The measurement starts at the unbound hit and ends at publication. TC template creation, background sampling, external services and later packets are excluded. The WAN cases verify the outer VLAN match and pop, the translated tuple, native Wi-Fi output, radio choice and counter credit. Silicon recognition of VLAN and PPPoE session identity remains unmeasured.

The CDM4 checks also covered 384 routed and bridged cases and 158 interleavings. The [v4 RX cost comparison](../2026-12-29-tx8-latency/REPORT.md) uses the same checked firmware. Wired G2 is independent. The opt-in model held 182 regular plus 252 direct bindings after bank qualification. Keep G2 and TC accounting credit disabled until the board confirms bank identity, byte attribution and retirement.

## Firmware and driver lifecycle

Both RV32 builds reproduced CODE `bd72e29a…` and DATA `833d83cf…`. All 26 image groups passed. The loader ran 60 cases and rejected eight altered inputs. The worker replay handed 6,326 packets to modeled endpoints. It completed 1,025 live reset sessions, denied 1,025 stale requests and compared 3,075 host journal states.

The longest of 3,415 mailbox requests took 87,432,446 RV32 instructions. That requires at least 174.865 million guest instructions per second to fit 500 ms before other costs. Only hardware can establish the effective rate and deadline margin.

The [compiled driver checks](../../../tests/npu/tx8/triband/driver_gates.py) ran against both Clang and byte-checked GCC objects. They exercised a mapping failure, two allocation failures and a stop at register-map setup. All 144 selector cases reached the expected boundary, with 72 legacy calls, 17 checked calls and 55 early refusals. In 128 checked reorder-start combinations, one fully eligible input passed. None invoked generic RX queue setup. Two controls took the other path and reached six and five queue callbacks.

The actual ARM64 polling loops ran with virtual registers and clock calls. With exactly 100 µs per delay, both loops checked once after the 500 ms deadline. A response present at 500.1 ms was accepted. Scheduling it for 500.2 ms returned `-ETIMEDOUT` at 500.1 ms. Both pending and sleeping ownership prevented overwrite. A late DONE permitted the next transaction. This is a Linux final-read behavior test. It changes neither the timeout nor the firmware. Real scheduling, mailbox response time and lock contention remain open.

Ghidra 12.2 checked 45 functions and 18 direct calls, including the expanded WAN fixture. The EHT lookup check covered 5,832 inputs. The repository suite passed 764 tests with no failures. The [receipt](CHECKS.json) identifies four skips that require exact historical provider, kernel and RRO binaries. The r6 driver replays above and the guest token test below exercise today's implementation independently.

## Image and network package checks

The full OpenWrt build produced a private development sysupgrade FIT for `gemtek,w1700k-ubi`. The [image comparison](IMAGE.json) records the exact 27,751,249-byte artifact. Its SHA-256 is `ce0c6c2dd125532cc3c98dbdbc064e40209cb88c35241300d1489710f0371f7d`. The local package installer verified its index against the temporary development public key. The same index failed verification with an empty trust directory. These checks do not establish bootloader trust. No firmware image, signing material or device backup is included here.

The clean export reproduced the configuration and checked 184 OpenWrt and six LuCI files. The source audit applied 858 Linux patches, ten mt76 patches, 463 wireless backports, 295 hostapd patches, two firewall4 patches and one ucode patch.

The [source audit](../../../tests/npu/tx8/verify_port.py) found **218 package names** and nine other Kconfig switches. Earlier counts of 227 included options for mac80211, tar and the resolver. The install list includes the kernel and leaves U-Boot outside the root filesystem. All 218 requested names matched the installed database, as did the exact version constraints for `base-files`, `libc` and `kernel`.

The first full build exposed an invalid `base-files` version. Upstream used the last hyphen-separated part of the image revision after `~`. That produced `1~r6`, where APK expects hexadecimal digits. The [recipe](../../../firmware/tx8/r6-package-releases.patch) now uses the upstream hash there and emits `-r6` as the package revision. This shallow checkout produced `1~dc90bac4ce-r6` for both the APK and its installation constraint. The numeric release still follows OpenWrt's commit count. The image revision remains `r39987-merged-dc90bac4ce-tx8-r6`. The source audit checks the package index and the image verifier checks the installed version.

The new export added one recipe and retained all 183 prior file pins. Rebuilding the checked pair changed the release patch’s digest in the input manifest. Both firmware builds, the activation transcript, traffic and tri-band replay still matched. The build reused a Linux toolchain and compatible build artifacts, regenerated the target kernel and rebuilt the radio modules. Before image verification, both the export and the build tree matched the pinned revisions, source hashes, modes and normalized configuration.

| Check | Result |
| --- | --- |
| Selected configuration | Kernel, board and root filesystem hash checks passed. The decompressed kernel matched the Kbuild Image |
| Root filesystem | 218 installed packages, 80 module ABI checks and 12 numeric ownership and mode checks |
| Driver packages | 22 APK versions, 14 stripped Kbuild comparisons, seven inter-module references and 15 default parameters |
| Network payload | 33 regular files compared directly with the checked APKs. The comparison included the radio firmware, NPU pair, firewall and FlowSense |
| RV32 | 174 hooks in the checked pair. The separate archive of 26 RV32 objects still needs a bootable implementation |
| Device tree | WAN, three LAN ports, switch CPU port 6, two QDMA pools and three radios verified. All 23 altered network configurations rejected |

The [APK checker](../../../tests/npu/tx8/check_offload_build.py) takes the inspected Kbuild object as its reference. It checks the linked hash before and after OpenWrt's exact stripping operation. A stale staging copy fails the check. The build clears that temporary tree during package installation, so the comparison also works when that copy is absent.

The first image failed the root ownership and mode check. A private checkout had propagated `0700` onto public directories during overlay copying. The [preparation step](../../../tools/prepare_build.py) now sets the parent directories of public, locked r6 overlay files to `0755` in the build output. It leaves the source checkout and private-only directories alone. The corrected build matched all 81 public directories and 184 locked files. We rebuilt the affected base and LuCI packages.

The original image verifier passed the rebuilt filesystem. All 1,975 paths remained present. The eight directory modes that differed between images now match the expected public permissions, while `/etc/ssl/private` stayed at `0700`. A separate test started with all 59 pinned overlay files in a restrictive checkout. It reproduced the intended modes without changing the source.

An independent device tree compile initially omitted the symbol flag. It passed the network checks but differed in bytes. Using `dtc -@` reproduced the exact bytes of both `image-an7581-w1700k-ubi.dtb` and the selected FIT device tree. The supplemental checker now requires that byte match as well as the topology checks.

The 10 Gb/s internal switch link in the device tree is a configuration value. Line rates remain unmeasured. The standalone DT compiler still reported four warnings outside the network nodes, two for the I²C clock, one for NAND address cells and one for the audio DAI. The image checks establish local integrity only. They do not confer bootloader trust, a frozen producer seal or hardware acceptance.

## Switch, firewall and userspace

- The MT7530 replay ran 390 ageing cases on each compiler. Three hundred valid cases wrote the register model and 90 invalid cases produced no write.
- The host and ARM64 userspace each passed the 121 upstream firewall4 tests. Both passed all 20 local checks on each of the four WAN profiles. The guest also ran the actual fallback transactions.
- The iw tests covered 857 channel cases, 636 AP center comparisons and seven invalid inputs. The regulatory and Wi-Fi configuration tests covered 80 regulatory cases, 63 security settings, 25 link enumeration cases, 24 radio membership checks, 90 SSID checks and 32 transactions with 1,212 assertions.
- The packaged wpad probes confirmed EHT, SAE, OWE and the local NSTR support. Five WMM profiles passed. FlowSense read the PPE table once for 516 synthetic bindings and all 512 leases. BusyBox awk and the installed GNU awk produced the same results in ARM64 emulation. Counters are independent of TC accounting credit. The diagnostic WLAN build imported no NPU symbols.

## Full-system guests

The [wired](../../../tests/npu/tx8/virt_net.py) and [wireless](../../../tests/npu/tx8/virt_wifi.py) guests use Cortex-A53 QEMU system emulation. Each boots the compiled Linux Image with its own test initramfs. The `--fit` option compares that kernel and the real source files behind the packaged modules, daemons and libraries with the selected FIT before the test. Across four WAN configurations, the guests used 62 distinct files from 49 APKs verified against the image. An earlier 20-boot run on the same kernel and network package versions used the local packages directly. The final run compared them with the image first.

All test interfaces and TAPs live inside the VM. No network interface connects it to the host. The synthetic init, test-only kernel probes and hwsim driver were built outside the image. The guests use the virtual board’s device tree. The FIT device tree is checked separately. The tests use Linux software flowtables. They require zero hardware-offloaded tuples in QEMU. The [earlier upstream guest](../2027-01-01-tx8-network/REPORT.md#full-system-reference) used an independent r39961 build and rejected the bridge table.

| WAN in the guest | Wired IP packets | IP packets per Wi-Fi boot | Station replies | Wired / Wi-Fi module counts |
| --- | ---: | ---: | ---: | ---: |
| Ethernet | 6,422 | 960 | 480 | 31 / 28 |
| VLAN 201 | 6,428 | 966 | 483 | 31 / 28 |
| PPPoE | 6,430 | 968 | 484 | 35 / 32 |
| PPPoE over VLAN 201 | 6,436 | 974 | 487 | 35 / 32 |

The 20 boots delivered 42,212 IP packets, including 1,024 after Wi-Fi reassociation. The table gives the pre-rejoin traffic, excluding deliberate drops, ICMP control replies, background traffic and raw frames. Each Wi-Fi entry is per boot. Each WAN profile ran one wired guest and four Wi-Fi guests. Wired LAN bridge, routed IPv4 and IPv6, source NAT, TCP and UDP traffic ran through both control and accelerated Linux paths. The PPPoE tests create local sessions in the kernel. They do not run discovery or authenticate to an ISP.

- Under the same packet schedule, ordinary forward-chain counts fell from 192 to 15 for routed traffic and from 128 to 10 for bridged traffic. Ten tuples acquired software offload. The separate generated firewall4 policy admitted eight. The two policy drops remained effective.
- With VLAN 201, six missing or incorrect tags on warm tuples were rejected. With PPPoE, the guest verified ICMP fragmentation-needed for IPv4 with NAT and packet-too-big for IPv6. Both conveyed 1,492 bytes before and after offload. The 1,492-byte retries succeeded.
- The wired test tracked 513 simultaneous UDP tuples split between two clients on the same port. Removing the first client's destinations retired all 256 of its software offloads. The other 257 remained offloaded. Sending the same traffic again restored all 513. This measures Linux flowtable behavior independently of the NPU's 512 counters.
- The [test-only allocator caller](../../../tests/npu/tx8/virt_tokens.c) used the packaged mt76 driver on private objects. It filled the host token range 8,192 through 24,575, checked exhaustion, removed and reused one ID, then drained in a permuted order. Across separate and shared high-band queues it observed 32,770 allocations and releases. Scheduling blocked at 16,320 active entries and requested a wake at 16,319. These were metadata entries with no DMA mapping.
- Each Wi-Fi boot negotiated OWE or WPA3 SAE-EXT-KEY with CCMP through the packaged hostapd and supplicant. The US fixture respected 6 GHz `NO_IR` and used 2,412 and 5,180 MHz. The indoor SA fixture also used 5,975 MHz. Each verified 96 numbered raw frames in both directions, sampled per-link traffic, exercised the routed-only fallback and delivered 64 more IP packets after reassociation. The simulator schedules links round-robin. These results do not establish simultaneous tri-band transmission by a single MT7996 client.

## Reproduction

Use the [offline setup](../2026-12-30-tx8-mainline/REPORT.md#reproduce-the-offline-checks) and the [guest prerequisites](../2026-12-31-tx8-virt/REPORT.md#reproduction) with this revision. Keep temporary directories on a native Linux filesystem and use a canonical path.

The examples assume a trusted local r6 build with the matching kernel (`K`), mt76 (`M`), wireless backports (`B`), OpenWrt toolchain (`TC`), checked CODE/DATA directory (`PAIR`), OpenWrt tree (`OPENWRT`), exported repository (`EXPORT`) and sysupgrade image (`FIT`). Choose a fresh receipt name for each run.

If the development signing directory is outside the checkout, set OpenWrt’s `APK_KEYS` to the matching public verification directory. Keep private keys out of the checkout and published files.

```sh
T=tests/npu/tx8
python3 -m unittest discover -s tests
python3 "$T/replay.py" --revision r6 \
    --carrier-git .build/audit-openwrt --mt76-git .build/audit-mt76
python3 "$T/triband/driver_gates.py" --kernel "$K" --mt76 "$M" --toolchain "$TC"
python3 "$T/triband/gcc_replay.py" --kernel "$K" --mt76 "$M" \
    --toolchain "$TC" --wireless "$B" --pair "$PAIR"
python3 "$T/dsa_ageing.py" --kernel "$K" --toolchain "$TC"
python3 "$EXPORT/tools/verify_merged_image.py" --name r39987-local
python3 "$T/check_offload_build.py" --kernel "$K" --mt76 "$M" \
    --wireless "$B" --openwrt "$OPENWRT" --fit "$FIT"
for guest in virt_net virt_wifi; do
    for flags in "" "--wan-vlan" "--wan-pppoe" "--wan-vlan --wan-pppoe"; do
        python3 "$T/$guest.py" --openwrt "$OPENWRT" --fit "$FIT" $flags
    done
done
```

For Clang use `driver_gates.py` without `--toolchain` and the separate Clang Kbuild commands in the offline setup. The Ghidra script needs the addresses and hashes of these Clang ELFs. Apply the [address changes](VerifyMainline.patch) to a working copy and keep the original checkpoint unchanged.

```sh
old=research/checkpoints/2026-12-30-tx8-mainline
new=research/checkpoints/2027-01-01-tx8-image
scripts=$(mktemp -d)
patch --batch --fuzz=0 --output="$scripts/VerifyMainline.java" \
    "$old/VerifyMainline.java" < "$new/VerifyMainline.patch"
python3 "$old/eht_rates.py" "$MT76_ELF"
```

## Hardware acceptance remains separate

No router was contacted or flashed. Keep the third transmit station ID disabled. Use the [board procedure](../2026-12-30-tx8-mainline/REPORT.md#board-checks) only with separate authorization and a qualified artifact. Capture actual admission and TXFREE, DMA retirement, electrical IRQ delivery, mailbox wall time and per-band client delivery.

Compare the same load with the fixed split and adaptive policy. Record receiver loss, jitter, latency percentiles, sustained goodput and CPU load. Match the [read-only link samples](../../../tools/tx8_mlo_stats.uc) with PPE rows and synchronized RF observations. Repeat after reassociation and check the unaffected client separately.
