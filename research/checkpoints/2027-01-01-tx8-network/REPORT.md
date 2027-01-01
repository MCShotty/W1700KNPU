# OpenWrt r39976 on the W1700K · TX8 r6 networking

[Source pins](../../../firmware/tx8/r6-mainline.json) · [Selected components](../../../firmware/tx8-r6.json) · [Checks](CHECKS.json) · [Instruction counts](PERFORMANCE.json) · [Board sequence](../2026-12-30-tx8-mainline/REPORT.md#board-checks)

## What changed

The host now uses the same radio it validated under RCU to check the selected transmit queue. It checks the queue on every decision, including packets in the same burst. At the original 250 Hz comparison point the adaptive selector now takes **57.99 additional ARM64 instructions per decision**, down from 185.02. Link choices and modeled queue depths are unchanged.

A new or naturally aged flow can use current conditions when it binds to the packet processing engine (PPE). Once a row is bound, subsequent packets bypass the ARM selector. Existing flows keep their destinations through changes in channel load. This preserves the hardware forwarding path in the implementation. A board is still required to establish actual hardware admission, RF delivery, goodput and latency.

This checkpoint covers the source export, paired driver and firmware emulation, the Clang builds and an independent upstream guest. The upstream guest exercises the unmodified OpenWrt kernel. The W1700K hardware and the candidate's packaged system require separate checks.

## Revisions and compatibility

The selection follows [OpenWrt main at 28faa2935c](https://github.com/openwrt/openwrt/commit/28faa2935cceac26a74835d579a14244a0fcee1b), the mainline tip checked at 00:17 UTC on January 1. This is a development snapshot. It is 15 commits beyond the published AN7581 build used for the comparison. The six commits since the [December 31 port](../2026-12-31-tx8-virt/REPORT.md) affect Microchip and Qualcomm targets and host Python checks. The five feed pins still matched their upstream heads when checked.

Use a fresh export. The r6 selection has Linux 6.18.71, mt76 8ff5a5a1 release 17, mac80211 r27, hostapd r8, wifi-scripts r15, firewall4 r3, ucode r2 and FlowSense r8. The verifier requires `w1700k_latency=v4` in mt76 and mt7996e. Neither a v3 module nor an identically named APK from another release suffices. The Ethernet tag remains `w1700k_ppe=qdma-v10`. The r5 control, shipping TX7 lock, clock settings, memory reservations and checked CDM4 v4 CODE/DATA pair remain unchanged.

The new export reproduced the 227-package selection and checked 183 OpenWrt files and six LuCI files. The source audit verified 853 Linux patches, ten mt76 patches, 463 backports, 295 hostapd patches, two firewall4 patches and one ucode patch. It checked the resulting files against the candidate's SHA-256 pins.

## Scheduling and PPE admission

The [driver change](../../../firmware/tx8/920-w1700k-reuse-validated-phy.patch) keeps the validated PHY local to a single decision. Only the existing advisory choice and timing remain cached per TID. It saves a pointer lookup and tests queue backpressure before taking the stay branch.

Each Clang 21.1.8 build ran 6,425 decisions in each mode with the same arrivals. The simulation counts executed ARM64 instructions, including linked helpers. A 250 Hz kernel is the comparison control. The actual r6 configuration uses 100 Hz and the ARM counter for 4 ms burst resolution.

| Build | Fixed mean | Adaptive mean | Extra per choice |
| --- | ---: | ---: | ---: |
| Original control, 250 Hz | 280.000 | 465.021 | 185.021 |
| r39970, 250 Hz | 212.000 | 273.093 | 61.093 |
| r39976, 250 Hz | 212.000 | 269.988 | 57.988 |
| r39970, 100 Hz | 212.000 | 289.989 | 77.989 |
| r39976, 100 Hz | 207.000 | 280.290 | 73.290 |

The like-for-like incremental cost fell **68.7%** from the original control. The 100 Hz build also saved 9.70 instructions per adaptive choice compared with r39970. Its mixed workload had 57 link changes across 1,120 decisions and 2,314 frames. The p95 modeled outstanding frame counts for the game, call audio and video were 30, 26 and 24 with adaptation, compared with 119, 118 and 168 with the fixed split. A queue depth in this model cannot predict a particular in-game ping or video frame rate.

Additional checks changed a live resource after a successful switch. They paired each fault with a working selection at the same gap. All **576** combinations returned to the preferred station when the chosen resource was invalidated. The matrix covered six ordered band pairs, two priorities, four gaps and 12 conditions, including a missing PHY, missing queue, reset, sleep, channel change, rekey and stale station mapping. Returning a fallback station identity does not allow transmission on a blocked ring.

The separate policy replay reproduced all 200,754 decisions under AArch64 QEMU using Clang, GCC 14.2 and the OpenWrt GCC 14.4 bootstrap compiler. The Clang Kbuild replay also made 254 paired handoffs to the checked RV32 worker with device services modeled.

| Linked PPE check | Outcome |
| --- | --- |
| Admission | 672 accepted with 224 per requested band, 56 stale or ineligible cases rejected |
| Rule construction through TC callbacks | 112 cases across IPv4, IPv6, TCP, UDP, NAT, VLAN, PPPoE and bridging |
| Four overlapping streams | 754 packets and four lookups per arm. The adaptive choices were 6, 6, 6 and 5 GHz |
| Clang ARM64 cost over four admissions | 950 additional radio instructions. Ethernet stayed at 5,734 instructions in each arm |
| Wi-Fi egress accounting | 384 routed and bridged binding cases, 158 interleavings, all 512 leases occupied. Binding 513 still forwarded |

The PPE measurement runs from the UNBIND hit through row publication. TC template creation, periodic samples, external services and subsequent packet processing are outside this count. The channel load reversal changed the fourth admission while the first three rows and their leases survived. No per-packet steering or forced eviction is used. Direct G2 is a separate wired experiment. The model reached 434 bindings with both banks qualified. G2 and TC credit remain off pending hardware checks.

## Full-system reference

The reference boots the SHA-checked upstream W1700K `r39961-50ca576f4e` kernel in QEMU 10.0.13 on a virtual Cortex-A53. It uses the corresponding OpenWrt userspace, a test initramfs, two mac80211_hwsim radios and guest-only TAPs. The host supplies no NIC, bridge or router. This is a comparison against published OpenWrt, distinct from the Gemtek factory firmware.

Each of the four boots negotiated OWE or WPA3 SAE-EXT-KEY with CCMP through hostapd and wpa_supplicant. For WPA3 the guest init created the temporary test secret in anonymous guest memory. Each boot checked both the negotiated link mask and traffic on each link. One deliberate local disconnect and reconnect restored the same security mode and active links.

| Virtual location | Requested frequencies in MHz | Active bands | Security modes |
| --- | --- | --- | --- |
| US | 2412, 5180, 5975 | 2.4 and 5 GHz | OWE and WPA3 |
| SA, indoor | 2412, 5180, 5975 | 2.4, 5 and 6 GHz | OWE and WPA3 |

Both fixtures used the same unmodified regulatory database. The US fixture refused to initiate on the `NO_IR` frequency. Use the real location and installation constraints on a physical AP. No hardware setting changed. The simulator uses round-robin scheduling. A three-link simulated association cannot establish simultaneous RF transmission by one MT7996 peer. Keep the third-WCID experiment off.

Each reference boot checked 96 numbered frames in each direction, 704 bridged or routed IP packets, two policy drops and 64 more IP packets after reconnecting. The test checked headers, checksums, NAT and payloads. A separate receive counter on the guest station counted all 352 pre-reconnect replies and 32 subsequent replies. A station-only rule consumes replies after delivery to the packet socket to prevent the shared guest kernel from forwarding them back into the router.

The upstream kernel refused the bridge flowtable even with the bridge modules loaded. The reference control expects this rejection. In the routed-only comparison, all 192 routed and 128 bridged packets traversed the regular forward chains with offload disabled. With the routed flowtable, those counts were 15 and 128. Six tuples gained Linux software offload. The actual firewall4 routed-only retry generated for r6 also preserved forwarding and NAT. The reference omits the unsupported bridge admission and the r6-only peer cleanup callback. The candidate tests require both.

## Collecting a link interval on a matched board

Run [the read-only sampler](../../../tools/tx8_mlo_stats.uc) on demand using the actual interface name from `iw dev`. For an interface named `ap-mld0`, `ucode tx8_mlo_stats.uc ap-mld0 1000` requests a one-second comparison. Omitting the final number returns the cumulative snapshot. Each result gives the link ID, frequency, peer count, supported packet and byte counters and durations in microseconds. The interval form includes the measured monotonic `elapsed_us`.

The sampler checks the interface, link and channel layout, peer membership, per-link address and available association timestamp. It subtracts each peer's counters before summing to avoid hiding one reset behind another peer's progress. Changed peers, regressing counters or incompatible samples invalidate the interval. An unavailable field stays `n/a`. Identities stay inside the process. A restart that leaves no visible identity, timestamp or counter discontinuity can escape detection.

Every reference boot also ran a 100 ms interval within the bidirectional traffic test and checked the inner counts against the outer samples. Link counters include background frames. For hardware acceptance, match a quiet new-flow interval with `tx8_wifi_delta.py --mlo-binds`, then measure established flows separately. Compare radio captures and receiver observations alongside the PPE and station counters. None of these counters alone proves delivery.

## Other checks

- Both checked firmware builds matched. All 26 image groups passed, the loader ran 60 cases and rejected eight altered inputs. The RV32 worker replay handed 6,326 packets to modeled endpoints.
- The reset replay completed 1,025 sessions, denied 1,025 stale requests and made 3,075 host journal comparisons. The worst of 3,415 mailbox requests took 87,432,446 emulated RV32 instructions. The 500 ms wall-clock deadline, interrupt delivery and DMA retirement require board measurements.
- The switch replay covered 390 ageing updates. The iw parser passed 857 channel cases, 636 comparisons with the AP generator and seven rejection controls. Hostapd WMM passed all five profiles. Firewall4 passed 121 upstream and 20 local cases. The diagnostic radio had no NPU imports.
- Ghidra 12.2 checked 45 functions, 18 direct calls and the 16-way EHT table on the new linked images. Unicorn checked 5,832 EHT inputs. The linked Clang host selector shrank from 2,528 to 2,464 bytes.
- The repository suite passed 752 tests, with four skips for unavailable historical provider, kernel and RRO fixtures. The receipt names each skipped test.

## Reproduce the checks

Follow the [source and guest setup](../2026-12-31-tx8-virt/REPORT.md#reproduction) and [linked driver instructions](../2026-12-30-tx8-mainline/REPORT.md#reproduce-the-offline-checks) with the new r6 export. Use a canonical temporary directory path. Some provenance tests deliberately reject aliases. For example, `export TMPDIR="$(realpath "$TMPDIR")"` is appropriate if a temporary directory is already set through a symlink.

The [wired test](../../../tests/npu/tx8/virt_net.py) and [Wi-Fi test](../../../tests/npu/tx8/virt_wifi.py) require a trusted local build with its matching kernel and packages. Only the test initramfs uses the temporary [peer cleanup caller](../../../tests/npu/tx8/virt_peer.c) and simulated radios. The caller checks the virtual machine identity before using the driver's cleanup API. It does not manufacture hardware replies.

To reproduce the updated Ghidra addresses, create a working copy of the older verifier in an empty script directory. Use that directory for both scripts in the earlier headless instructions. The patch is specific to the recorded Clang images.

```sh
old=research/checkpoints/2026-12-30-tx8-mainline
new=research/checkpoints/2027-01-01-tx8-network
scripts=$(mktemp -d)
patch --batch --fuzz=0 --output="$scripts/VerifyMainline.java" \
    "$old/VerifyMainline.java" < "$new/VerifyMainline.patch"
python3 "$old/eht_rates.py" "$MT76_ELF"
```
