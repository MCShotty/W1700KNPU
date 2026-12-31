# W1700K r6 on OpenWrt r39970

[Source selection](../../../firmware/tx8-r6.json) · [OpenWrt and feed pins](../../../firmware/tx8/r6-mainline.json) · [Test receipt](CHECKS.json) · [Instruction counts](PERFORMANCE.json) · [Board checklist](../2026-12-30-tx8-mainline/REPORT.md#board-checks)

## What works offline

The AP can pick a link when a new eligible hardware flow binds. The linked driver replay kept the existing rows in place when the busy channel changed. It placed the next video stream on the clearer radio. All 512 Wi-Fi egress counters remained usable. A 513th flow bound without a counter.

The radio simulator negotiated a three-link Wi-Fi 7 association and moved data over all three links in the virtual indoor fixture that permitted it. **A real W1700K still needs a separate hardware test.** The simulator schedules traffic in software. It cannot tell us whether the MT7996 can operate a third transmit WCID for the same peer, whether all three radios can transmit at the same instant or how much throughput the NPU can sustain. The third-WCID experiment remains off.

## Source changes

The r6 export selects [OpenWrt main at c7f7e5c86f](https://github.com/openwrt/openwrt/commit/c7f7e5c86f463c81d583aab0ad1bfd8d4cd9c9d6), Linux 6.18.71 and mt76 8ff5a5a1. It is 56 commits beyond the [December 30 port](../2026-12-30-tx8-mainline/REPORT.md). The published AN7581 image inspected at the time was `r39961-50ca576f4e`, nine commits behind the selected checkout. This is a pinned development snapshot. The shipping TX7 lock, r5 control, CPU frequencies and reserved memory are unchanged.

A fresh export reproduced the 227-package selection and checked 182 OpenWrt and six LuCI files. The archive audit applied 853 Linux patches and the mt76, backports, hostapd, firewall4 and ucode series with 9, 463, 295, 2 and 1 patches respectively. LuCI retains one primary radio for the network name and tracks all members for station and channel reporting. The updated feed's DSA port identification survives the merge.

**Wi-Fi channel setup.** wifi-scripts r15 retains HT40 and HE40 direction signs and rejects unknown mode prefixes. It gives `iw` the width and center as separate arguments when required. On 6 GHz channel 37 the fallback and AP generator both select the 6105 MHz center for EHT320. The default named mode in iw 6.17 would choose the overlapping 6265 MHz center. The test passed 857 primary-channel and mode combinations through the actual iw parser and rejected seven invalid inputs. For 636 wide-channel cases it also compared the center with the AP generator. These are geometry tests. The regulatory database and runtime radio capabilities still determine which channels may be used.

**Ethernet switch.** The new DSA code ignores the old timeout on the port being changed and clears cached state on bridge departure. The test compiles the selected DSA functions against their kernel headers, dispatches the timer notifier directly and links the Kbuild MT7530 driver. The MMIO register service and other bridge attributes are modeled. In 390 cases there were 300 timer writes and 90 rejected changes without writes. Reverting each fix in a temporary copy reproduced the stale 8-second and 10-second timers that prevented a return to 300 seconds. Another port with a valid shorter timeout still wins.

**Admission control and firewall.** Mainline hostapd stores WMM parameters per BSS. The comparison now compiles both the older and current layouts against their separate source hashes. The same five profiles produced identical AP settings and client access category bytes. The per-BSS check toggled the admission-control bit and checked the WMM and EDCA advertisements without changing a second BSS. The firewall passed 121 upstream cases and 20 local bridge cases.

## Host and PPE costs

Each Clang arm ran 6,425 host transmit-queue choices. The 250 Hz comparison uses the same compiler, timer and preemption profile as the original measurement. The 100 Hz profile includes the ARM architected counter accessor so that the driver can distinguish 4 ms bursts on a 10 ms scheduler tick.

| ARM64 build | Fixed mean | Adaptive mean | Extra per host choice |
| --- | ---: | ---: | ---: |
| Earlier Clang 21.1.8 at 250 Hz | 280.000 | 465.021 | 185.021 |
| Current Clang 21.1.8 at 250 Hz | 212.000 | 273.093 | 61.093 |
| Current Clang 21.1.8 at 100 Hz | 212.000 | 289.989 | 77.989 |

The comparable incremental cost fell **67.0%**. All eight standalone link distributions and the mixed queue results matched the earlier run. There were 254 paired radio handoffs with modeled device services. These counts measure ARM64 guest instructions. They do not predict frame rate or latency.

The separate PPE experiment counts from a hardware UNBIND notification through the newly published row. It excludes TC template construction, periodic measurements, external services and later forwarding. The Clang build spent 950 additional radio instructions across four admissions. Ethernet instructions were identical between arms. In each arm the game, audio and two video flows accounted for 754 packets and four lookups. The adaptive choices were 6, 6, 6 and 5 GHz. The first three bindings remained unchanged after the simulated channel load reversed. Aged entries can be evaluated again.

The linked software admitted 672 eligible MLO cases, including 224 per requested band, and rejected 56 stale or ineligible cases. Another 112 cases used Linux flow rule construction and driver registration, covering IPv4, IPv6, TCP, UDP, NAT, VLAN and PPPoE. The hardware rows, acknowledgments, channel activity and DMA endpoints are fixtures. A successful bind in this test records a requested destination.

The wired register model reached 182 regular plus 252 direct G2 bindings. Direct G2 remains opt-in with per-bank qualification. The 512 CDM4 counters are a different pool for eligible wired-to-Wi-Fi and Wi-Fi-to-Wi-Fi traffic. The linked replay also checked 384 routed and bridged bindings and 158 publication interleavings. Leave TC credit off until flow identity, bytes and retirement are checked on the board.

## Firmware and driver checks

Two builds produced the same checked CODE and DATA. All 26 firmware test groups passed. The loader exercised 60 cases and rejected eight altered inputs. The reset replay completed 1,025 sessions, rejected 1,025 stale requests and compared 3,075 host journal states. The workers handed off 6,326 packets to modeled endpoints across the three bands. This test does not measure DMA retirement.

The worst of 3,415 modeled requests used 87,432,446 RV32 instructions. Completing that work within 500 ms would take at least 174.865 million instructions per second before service or interrupt delays. The deadline remains unverified on hardware.

Ghidra 12.2 checked six RV32, 19 Ethernet and 20 Wi-Fi functions and 18 direct calls on the hash-matched images. The EHT rate check covered 5,832 inputs. The diagnostic Wi-Fi build imported no NPU symbols.

The repository suite passed 750 tests with four skips for historical provider, kernel and RRO inputs. The [test receipt](CHECKS.json) identifies the skipped tests.

## Virtual radio evidence

The [wireless guest](../../../tests/npu/tx8/virt_wifi.py) uses two mac80211_hwsim radios, a real hostapd and a real wpa_supplicant. The VM has no external NIC. It creates the two virtual interfaces explicitly because OpenWrt suppresses automatic VIF creation. It waits for AP readiness and a completed association, verifies the negotiated OWE or WPA3 SAE-EXT-KEY mode and CCMP cipher, checks the negotiated and active link masks and sends batches of eight frames in each direction before either endpoint reads them. Four lengths and four traffic priorities are interleaved. Receivers check the interface, peer, direction, full payload and sequence set. Missing links, duplicates, failed counters or a disconnect fail the run.

The independent reference used the published W1700K kernel and userspace, its matching simulator module and a separately compiled test init. Three initial OWE runs gave the same results, shown below. Additional runs verified both OWE and WPA3 in both locations with the client’s control socket. The two fixtures request the same 2412, 5180 and 5975 MHz frequencies from one unmodified regulatory database.

| Virtual regulatory fixture | Active links | Frames received each way | AP and client TX packet increments |
| --- | --- | ---: | --- |
| US | 2.4 and 5 GHz | 96 | 48 and 48 |
| SA, indoor | 2.4, 5 and 6 GHz | 96 | 32, 32 and 32 |

The US entry in the tested database marks 6 GHz `NO_IR`, so the AP could not initiate there. The test also rejected an intentionally incorrect three-link expectation for that fixture. These are isolated software test locations. Use the actual jurisdiction and installation constraints on a real device. No physical country setting, antenna or power setting was changed.

**Why counters can exceed 96.** Six additional WPA3 runs varied the sampling interval's start and recorded IPv6 counters on the client. With no background frames the three transmit counters totaled 72,720 bytes. A 72-byte neighbor solicitation added 106 bytes. A 76-byte multicast listener report added 110 bytes. Both appeared together once, adding 216 bytes. That leaves 34 bytes of framing per additional simulated packet in this experiment. This is not a correction factor for hardware. The test separately checks delivery of every numbered frame. It also requires the count on every link to exceed all extra packets combined, so background traffic alone cannot satisfy a link check.

mac80211_hwsim distributes data across eligible links in round-robin order. The packet split describes that simulator. The PPE selector, the MT7996 transmit roles and the physical radios require separate evidence.

## Read-only link sampling

On an already running, matched build with a connected MLO station, the [sampler](../../../tools/tx8_mlo_stats.uc) can be invoked with the interface shown by `iw dev`. For example, if the AP is named `ap-mld0`, run `ucode tx8_mlo_stats.uc ap-mld0`. It runs only on request.

The sampler reads each link's frequency from nl80211 before and after the station dump. It ignores the aggregate row, combines peers per link, rejects repeated station-link pairs or changed interface identity, and reports unavailable or overflowing counters as `n/a`. Output contains no network or station names or addresses. Durations are microseconds when supplied. Compare samples only over a stable peer set and channel assignment. Resets, reassociations and station churn invalidate a simple subtraction. TX bytes, radio airtime, PPE bytes and successfully delivered application payloads have different scopes. The MT7996 and the simulator can also populate different subsets of the fields.

## Reproduction

Start with the [matched toolchain and source instructions](../2026-12-30-tx8-mainline/REPORT.md#reproduce-the-offline-checks). Run from the repository root. The optional guest tests need a trusted Linux OpenWrt build with the selected, locally built network APKs, kernel Image, unstripped Kbuild objects, host tools and cross compiler. A download cache alone is insufficient. No command below requires attaching a router.

```sh
python3 -m unittest discover -s tests
python3 tests/npu/tx8/replay.py --revision r6 \
  --carrier-git .build/audit-openwrt --mt76-git .build/audit-mt76
python3 tools/tx8_candidate.py --revision r6 --destination .build/tx8-r6
python3 .build/tx8-r6/tools/prepare_build.py
python3 tests/npu/tx8/verify_port.py --root .build/tx8-r6 --downloads "$DL"
```

For the following commands, `OPENWRT` names that export's prepared checkout, `K` its Linux build directory, `B` the backports tree and `M` the mt76 tree. `TC` is the GCC cross toolchain root, `IW` the compiled iw source tree with its generated command list, `HAPD` the patched hostapd source, `TRI` the replay’s `triband.json` and `PAIR` its `.local/npu-pair` directory. Use `pkg-config` and host libnl headers for the iw test. QEMU 10.0.13 was used. The memory directory needs at least 256 MiB free.

```sh
T=tests/npu/tx8
python3 "$T/triband/iw_modes.py" --openwrt "$OPENWRT" --iw "$IW"
python3 "$T/triband/compare_wmm.py" --openwrt "$OPENWRT" --hostapd "$HAPD" --replay "$TRI"
python3 "$T/check_offload_build.py" --kernel "$K" --mt76 "$M" --wireless "$B" --openwrt "$OPENWRT"
python3 "$T/dsa_ageing.py" --kernel "$K" --toolchain "$TC"
python3 "$T/triband/gcc_replay.py" --kernel "$K" --toolchain "$TC" --mt76 "$M" --wireless "$B" --pair "$PAIR"
python3 "$T/virt_net.py" --openwrt "$OPENWRT" --ram-dir /dev/shm
python3 "$T/virt_wifi.py" --openwrt "$OPENWRT" --ram-dir /dev/shm
```

Both guests use small test initramfs images and read their reports from private RAM. The simulator module is built under temporary storage and is absent from the candidate configuration. Real board testing still requires verifying a separately built FIT, matching all modules and checking boot, client traffic and recovery.
