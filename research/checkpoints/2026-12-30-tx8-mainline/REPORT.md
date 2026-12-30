# W1700K TX8 r6 on OpenWrt main

December 30, 2026 · [Source manifest](../../../firmware/tx8/r6-mainline.json) · [Candidate](../../../firmware/tx8-r6.json) · [Measurements](PERFORMANCE.json) · [Checks](CHECKS.json)

The AP can select a radio **at the point a new PPE flow binds**. In the linked replay the hardware row retained the selected WCID, BSS and output group until aging or removal. All 512 Wi-Fi egress observers remained available. A 513th flow bound without a counter. The radio selection ran once per new binding.

This is an offline result. Neither the synthetic descriptors nor a BIND bit establish physical forwarding, successful RF transmission or a transfer rate. No W1700K was connected or flashed. The shipping TX7 lock and r5 selection are unchanged. The existing CDM4 v4 CODE and DATA remain paired.

## Source and build boundary

The source is [OpenWrt main at 218fac3ebf](https://github.com/openwrt/openwrt/commit/218fac3ebf7d68c9277de724252215edafa3085f), revision `r39914`. That is 1,218 commits after `3e2654d3`. The AN7581 download server reported `r39898-365a1c4be6` during the sync. The selected source includes the next 16 commits. This is a mainline snapshot. Use `r39914-merged-218fac3ebf-tx8-r6` to identify the custom tree.

The export pins five feeds. A fresh checkout reproduced the 227-package configuration and checked 181 OpenWrt files and six LuCI files. The source audit applied 851 Linux patches, nine mt76 patches, 460 wireless backport patches, 295 hostapd patches, two firewall4 patches and the ucode decoder patch. Both the regular and diagnostic ARM64 radio objects linked. The diagnostic WLAN objects had no NPU imports. These object checks do not qualify a bootable image.

The exporter checks 72 named files before importing them from the earlier OpenW1700k base. It replaces the incompatible radio and decoder overlays. It retains the board's normal CPU frequencies, memory reservations and loader gates. The PCIe changes apply to reset sequencing and the wait after link-up. They add no delay to packet processing.

| Component | Selected version |
| --- | --- |
| Linux, mt76 | 6.18.71, 8ff5a5a1 r16 |
| mac80211, wpad | backports 7.2 r27, hostapd 96e58eab r8 |
| wifi-scripts, firewall4, ucode | 1.0 r14, 0aaebe8e r3, fda347dd r2 |
| FlowSense | 1.1.9 r8 |
| Ethernet, radio | `w1700k_ppe=qdma-v10`, `w1700k_mlo=v3`, `w1700k_latency=v3`, `w1700k_roles=v2` |
| Checked pair | CODE `bd72e29a…`, DATA `833d83cf…`, package `20261124_p7-r6` |

Start with a fresh export. The candidate selector checks the original TX7 inputs and every selected patch. The image verifier checks the matched networking releases and module tags, bridge and DSA modules, per-peer teardown, offload defaults and wpad support. Older images also called r6 can contain incompatible host code.

## Host instruction cost

The previous PR head was `36a3beba`. Its recorded object hashes and workload were checked before remeasurement. Each arm made 6,425 TXQ choices. The same eight single-stream profiles plus a mixed test ran in each build. Counts include guest instructions in the selector and linked helpers. The 100 Hz run includes the kernel's architected counter accessor. Clock register values, queues, RSSI and service opportunities were supplied by the fixture.

| Clang 21.1.8 ARM64 build | Fixed mean | Adaptive mean | Additional instructions | Mixed adaptive p95 |
| --- | ---: | ---: | ---: | ---: |
| Previous, 250 Hz preemptible | 280.000 | 465.021 | 185.021 | 603 |
| Mainline, 250 Hz preemptible | 212.000 | 273.093 | 61.093 | 581 |
| Mainline, 100 Hz target profile | 212.000 | 289.989 | 77.989 | 601 |

The like-for-like reduction in incremental cost is **67.0%**. The target configuration uses 100 Hz and no kernel preemption. Its incremental cost is 57.8% below the earlier 250 Hz result, with both the timer and kernel configuration changing. All standalone profiles and the mixed workload had lower mean adaptive instruction counts. The recorded link distributions, transitions and modeled queue results matched the control. These are instruction counts per host scheduling decision. The measurements cannot be converted directly to frame rate, CPU utilization or latency.

| Adaptive host workload | Previous | Target 100 Hz |
| --- | ---: | ---: |
| Game, 60 Hz best effort | 545.68 | 325.04 |
| Game, 90 Hz video priority | 545.90 | 323.40 |
| Game, 128 Hz | 541.98 | 320.76 |
| Game, 240 Hz | 474.39 | 294.59 |
| Call audio, 50 Hz | 546.55 | 326.47 |
| Call video, 30 Hz | 538.44 | 328.92 |
| Background | 280.00 | 212.00 |
| Sustained best effort, 1,000 Hz | 427.54 | 268.09 |

The mixed host run contained 1,120 decisions and 2,314 frames. At the selected queue the p95 outstanding frame counts fell from 119 to 30 for the game, 118 to 26 for audio and 168 to 24 for video. There were 57 adaptive changes. These figures describe modeled queue occupancy, separate from the fixed-destination PPE experiment below.

The fast path validates the selected leg and only consults its partner when a change could help. It keeps the last choice, hold time, tick and ordered station pair in one value per TID. The two high radios can share a transmit ring, so common depth is used for backpressure only. Negative and impossible depths cannot justify a move. The 100 Hz kernel keeps a 4 ms grouping interval using its selected ARM timer without raising the scheduler tick rate. The conversion is cached, and unsuitable clock rates use the monotonic fallback. Tests covered eight frequencies and both sides of the hold across wrap.

## Hardware admission

The [netfilter and Ethernet patch](../../../firmware/tx8/9999-w1700k-zzzzzz-mlo-bind.patch) carries DSCP or an explicit 802.1D priority through the forwarding lookup. [mac80211](../../../firmware/tx8/612-w1700k-ppe-priority.patch) applies the AP's current QoS map. [mt7996](../../../firmware/tx8/919-w1700k-mlo-ppe.patch) returns an eligible destination and an association identity. At the hardware UNBIND hit the driver resolves the destination again under RCU. A match lets it populate an unpublished row and commit it. An aged entry can choose again. A changed association cannot inherit a stale binding.

A flow can carry packets from multiple TIDs. The first DSCP is a placement hint. An acknowledged downlink TID map must permit one common destination for all TIDs. Sleep, rekey, teardown, invalid station identities, unsafe capability combinations and channel transitions constrain admission. Peer cleanup matches direct destinations by device and MAC. Paths with no usable L2 identity retain the device-level cleanup. There is no periodic eviction to chase a better channel.

- **672 admissions** covered every ordered pair among 2.4, 5 and 6 GHz, both ingress classes, routed and bridged traffic, four tuple types and seven priorities. Each radio was requested 224 times. There were 56 rejection controls.
- **112 linked Linux rule cases** exercised netfilter rule construction, TC callback registration and the driver. They covered TCP and UDP, both IP families, NAT, VLAN, PPPoE and bridged cases.
- **Four overlapping streams** used 754 handoffs in each arm. With empty host TXQs, the fixture supplied 84% and 11% channel occupancy, reversing them after one second. The fixed game, audio and video flows used 5 GHz and the later video flow used 6 GHz. Adaptive placement produced the reverse sequence. The three existing rows and their leases survived the pressure reversal. Both arms performed four bind lookups. The injected load does not respond to those decisions, so this replay tests placement and preservation only.
- **512 simultaneous leases** were unique. The overflow flow still reached BIND. Debugfs reported the correct band for all 513. When an unmetered slot was replaced with a different WCID the old label disappeared and its stale removal did not erase the replacement.
- **Survey recovery** covered bad tag, length and offset in the final TLV, truncated and split input, timeout, overflow and independent reset of all four busy-time components. Invalid samples leave channel totals intact and clear the steering estimate. An active radio can request a batched station signal refresh even when no packets pass through the host TXQ.

Two station IDs are still the limit of the confirmed firmware transmit pair. The lower radio uses group 0. The two high radios use group 1 with distinct station identities. Results across three radios do not establish simultaneous three-link RF transmission to one peer. The separate third-radio experiment stays off. The hardware path does not force STR, eMLSR, eMLMR or a TID agreement on a peer.

## Ethernet, Wi-Fi and monitoring

Fresh r6 UCI defaults enable routed hardware offload and the trusted LAN bridge option. The bridge requires the LAN network on `br-lan` with LAN forwarding accepted. Routed and bridged tables update independently as interfaces appear and disappear. A bridge rejection retries routed offload before the normal firewall fallback. Existing policies remain in force on a failed reload. All 121 upstream firewall4 tests and 20 W1700K checks passed with mocked nftables, ubus and filesystem services.

Changed SAE password files must go through full BSS configuration. The native files-only path can refresh PSK, VLAN and EPCS data but leaves previously parsed SAE entries intact. The selected route passed 30 ucode cases. Reinstating the old exclusion reproduced 16 failures. The sanitizer harness exercised eight original hostapd functions across 16 cases, including six stale-state controls. Actual client reassociation still needs verification.

FlowSense reads one PPE table for the dashboard and shares the results with status, offload and Wi-Fi panels. A fixture trace showed eight opens of `bind` and three of `entries` previously, and one of `entries` plus one of the smaller `accounting` summary now. These are file opens. They do not measure hardware bandwidth or CPU cycles. The kernel streams groups of eight indices, including sparse and partial groups. It resolves a radio label only for a matching live MLO egress. A shared WDMA group, a client MAC appearing on several links or a numeric link ID cannot identify the physical high radio by themselves.

The frontend distinguishes active slots from cumulative decisions. The tested link IDs 7, 2 and 12 were mapped through the operating frequencies reported by `iw`. Fixtures covered byte counts above 32 bits, a reset, a 3 GB receive delta and exact decimal display of large lease counters. Hardware byte counters, airtime estimates and link rates have different meanings. Neither a packet handed to CDM4 nor a requested destination is an over-the-air acknowledgment.

The image verifier also checks the DTB connections between the NPU, Ethernet engine, both PCIe host interfaces, three radio nodes, QDMA buffers, switch, PHYs and MAC address cells. The board defaults put `lan2 lan3 lan4` on LAN and `wan` on WAN. WAN and LAN2 use different USXGMII and PHY paths. LAN3 and LAN4 use switch ports 1 and 2. The fixed 10 Gbit/s link is internal to the switch and its CPU port. The test rejected 21 changed DTBs and accepted a consistent phandle renumbering.

## Verification

[CHECKS.json](CHECKS.json) records the exact scope, source revisions and results. [PERFORMANCE.json](PERFORMANCE.json) includes the control, comparable build and target profile with per-workload distributions.

The repository suite ran 746 tests. **742 passed and four were skipped**. The skipped tests require historical provider objects, a kernel ELF and an earlier RRO module that were unavailable. Their names appear in the test receipt. The wireless tests covered 25 enumeration, 24 membership, 90 SSID and 32 transaction cases. The latter exercised 1,212 assertions. Regulatory and security fixtures passed 80 and 63 cases respectively. The LuCI security form tests used Chromium at widths of 390 and 1,280 pixels with modeled configuration and RPC services.

The deterministic firmware rebuild passed 26 image groups. The checked loader passed 60 cases and rejected eight altered inputs. In the separate paired radio replay, 254 submitted handoffs exercised 508 modeled GDMA copies. The replay checked ordering, wrong-band feedback, timeouts and rollback under modeled device responses. The worker traffic replay delivered 3,115, 1,606 and 1,605 handoffs to the respective modeled 2.4, 5 and 6 GHz queues.

The activation replay completed 339 modeled setup exchanges, 1,025 recovery sessions and 3,075 journal comparisons. It rejected 1,025 stale requests and a reset after close. Across 3,415 counted requests the longest mailbox path used 87,432,446 entered RV32 instructions. Finishing that path within 500 ms requires at least 174.865 million such instructions per second before other overhead. There is no wall-clock guarantee from the instruction count.

The wired replay exercised 182 regular and 252 direct G2 bindings with modeled register replies. Separate Wi-Fi egress tests covered 384 routed and bridged cases. The 512-entry run continued forwarding at capacity and the interruption test recovered across all 158 cut points. Repeating the existing G2, egress and MLO tests after the debugfs changes preserved their outputs apart from object hashes. See [the earlier G2 evidence](../2026-12-28-tx8-g2-direct/REPORT.md) for the enablement conditions.

A separate Cortex-A53 QEMU run used the C selector extracted from the pinned radio tree. Clang 21.1.8, GCC 14.2.0 and the OpenWrt GCC 14.4.0 C compiler with musl 1.2.6 each matched the sanitized native reference on 200,754 decisions. The inputs included both arms of the main profiles, 114,176 decisions with different arrival and service patterns, and 73,728 decisions across six ordered pairs, three masks, wraparound and threshold boundaries. This test checks policy consistency at 250 Hz. It does not time the ARM64 kernel.

Ghidra 12.2 verified 45 functions and 18 direct calls across the linked Ethernet and wireless images and the checked RV32 code. Automatic analysis originally tried to read past a signed-offset EHT switch table in cfg80211. [eht_rates.py](eht_rates.py) independently ran all 16 resource-unit choices over 5,832 valid MCS, guard interval and stream combinations. [VerifyMainline.java](VerifyMainline.java) checks the image digest, index guard and branch instructions, reads the signed destinations and applies a bounded override before analysis. The final run resolved 16 cases without the original warning. This verifies control flow and bitrate arithmetic only.

## Reproduce the offline checks

Use a Linux workspace with the toolchains and local inputs described in the [existing test instructions](../2026-12-28-tx8-triband/REPORT.md). The carrier Git store must contain the commit in `firmware/tx8-r6.json`. The mt76 store needs both the selected and baseline commits. Use an unused export path.

```sh
python3 -m unittest discover -s tests
python3 tests/npu/tx8/replay.py --revision r6 \
  --carrier-git .build/audit-openwrt --mt76-git .build/audit-mt76
python3 tools/tx8_candidate.py --revision r6 --destination .build/tx8-r6
python3 .build/tx8-r6/tools/prepare_build.py
python3 tests/npu/tx8/verify_port.py --root .build/tx8-r6 --downloads "$DL"
python3 tests/npu/tx8/check_network_dtb.py --tree "$OPENWRT" --dtb "$DTB"
```

`OPENWRT` names the prepared OpenWrt checkout and `DTB` the compiled W1700K UBI board tree. The wiring controls modify temporary copies only. `DL` is a local OpenWrt download cache containing the matched Linux, backports, mt76, hostapd, ucode and firewall4 source archives. The source audit applies the complete series in temporary trees and verifies the output hashes. To exercise the linked paths, set `K` to the prepared ARM64 kernel tree, `M` to the matching mt76 tree, `B` to the matching wireless backports tree and `PAIR` to the r6 replay's `.local/npu-pair`. Use Kbuild objects with full DWARF structure information, including the ARM timer, Ethernet, flowtable, mac80211, cfg80211 and radio objects. The 100 Hz analysis build enabled DWARF4 and disabled reduced debug information for layout extraction. The tests model the external kernel and device services they use.

```sh
T=tests/npu/tx8/triband
python3 "$T/air_kernel.py" --kernel "$K" --mt76 "$M" --pair "$PAIR" --report air.json
python3 "$T/ppe_mlo.py" --kernel "$K" --mt76 "$M" --wireless "$B" --pair "$PAIR"
python3 "$T/g2_kernel.py" --kernel "$K"
python3 "$T/cdm4_kernel.py" --kernel "$K" --mt76 "$M" --pair "$PAIR"
python3 "$T/bridge.py" --source "$FW4"
python3 "$T/qemu_txq.py" --mt76 "$M" --compiler aarch64-linux-gnu-gcc --emulator qemu-aarch64
```

`FW4` is the unpacked and patched firewall4 source, including its upstream mocks. Run `bash run_tests.sh` there for the full upstream suite. For the headless checks, use the matching ELF files linked by the radio and PPE harnesses with debug sections stripped. Pass `VerifyMainline.java eht` as a pre-script on the radio image, then `VerifyMainline.java mt76` as the post-script. Use `ethernet` for the Ethernet image. The RV32 profile loads the checked CODE as little-endian 32-bit RISC-V at `0x84000000` with automatic analysis off. The Java checks are deliberately tied to the recorded hashes.

## Board checks

1. Keep a known-good recovery path. Verify `gemtek,w1700k-ubi`, the FIT, DTB, source and module versions, package set and hashes before any separately authorized device test. No step here authorizes flashing or a power change.
2. On an already running matched build, confirm radio readiness, hardware flow admission, both forwarding tables, the expected 2.4/5/6 GHz links and default settings. Check retained UCI settings. Test SQM/CAKE separately because hardware forwarding can bypass shaping.
3. Capture quiet before and after samples with `sh tx8_counter_snapshot.sh`. Start fresh single-purpose flows while holding other traffic steady. Off the router run `python3 tools/tx8_wifi_delta.py before.txt after.txt --mlo-binds`. The checker requires consistent successful binds. Its `requested_bands` counts the new decisions. Its optional `observed_active_slots` records labeled rows at the end, which can include older bindings and can decrease as flows age. Preserve raw logs locally and share only redacted output.
4. Repeat each radio pair with `tx8_latency_tids=0` then `0xf9`, both directions, with and without competing traffic. Measure packet loss, CPU, goodput, latency percentiles and airtime. Change load during a long flow and then create a new flow. Verify the established route stays put and the new destination is eligible. Obtain synchronized RF and client evidence for simultaneous operation.
5. Keep `tx8_cdm4_accounting=1`, `tx8_cdm4_limit=512` and `tx8_cdm4_spill=1` for observation. Use `--all-active 512` in a separate stable interval and verify packet and byte identity before considering TC credit. Check bridge and routed traffic, overflow, station teardown, rekey, stale slot reuse and aging. Leave direct G2, third-radio trials and WMM changes off for the initial comparison.
6. Measure the mailbox deadline in wall time and require actual IRQ delivery and physical DMA and TXFREE retirement on both HIFs. Offline STOP or CLOSE replies do not authorize recycling an outstanding mapping, restarting a queue or declaring a safe drain.
