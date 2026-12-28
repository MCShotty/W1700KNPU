# TX8 r6 airtime, radio counters and PPE accounting

**December 28, 2026 · Offline candidate · mt76 release 10**

The MT7996 driver was asking for station airtime, then dropping the replies. The first switch in the all-station parser lacked a size for tag 3, so execution never reached the existing airtime case. The [radio patch](../../../firmware/tx8/913-w1700k-tx8-r6-counters.patch) fixes that and adds a per-band transmit airtime input to the optional WMM guard. The [Ethernet patch](../../../firmware/tx8/9999-w1700k-zzzz-qdma-accounting.patch) adds a separate, opt-in QDMA counter backend for a bounded set of wired PPE flows.

The evidence here covers the selected source, compiled ARM64 objects, emulated ARM64 and RV32 instructions, and driver tests with synthetic inputs. **No router was connected.** Radio report delivery, physical byte and packet attribution, throughput and latency remain unmeasured. The shipping TX7 lock and the r5 and r6 firmware payloads are unchanged.

## Which counters can help WMM?

| Source | What the selected code measures | Use in r6 |
| --- | --- | --- |
| MT7996 all-station airtime, tag 3 | Link WCID, TX and RX microseconds per access category | Independent non-best-effort TX trigger, including when no TXFREE arrives. Real coverage of offloaded clients and MLO links still needs testing. |
| TXFREE completions | Host-visible TX queue and PHY | Existing packet threshold. A PPE-only frame may never generate this observation. |
| Radio MIB | Per-PHY TX MPDU attempts and successes, RX MPDUs, RX A-MPDU bytes and FCS errors | Health and load cross-checks. They lack access-category and per-flow identity. |
| MCU admission statistics, tag 2 | TX and RX byte reports by raw firmware slot | Optional telemetry. Firmware ordering, reporting intervals and MLO coverage require client tests. |
| MCU MSDU counts, tag 6 | TX and RX MSDU totals by WCID | Optional telemetry. An MSDU can span multiple MPDUs and several MSDUs may be aggregated. |
| QDMA accounting | Hardware group selected on a wired PPE binding | Eligible flow packets and bytes in debugfs and TC statistics. No Wi-Fi access category. |

The radio path validates the RX descriptor, TLV length, record size and whole record count before publication. WCID lookup runs under RCU and uses the link PHY, so two links of one station can report to separate radios. The selected mt76 mapping reverses the four LMAC airtime slots. MAC voice, video, best effort and background feed TIDs 6, 4, 0 and 1. RX airtime and best-effort TX never trigger throttling. Checked NPU reports stay separate from software packet/byte totals. The original WED accounting route remains available on the other path.

One running PHY requests device-wide airtime every five watchdog ticks, nominally 500 ms. Optional byte and MSDU requests follow the same owner. The existing per-radio MIB reads at TSCR3, TSCR4, RSCR31, RSCR28 and RSCR1 also feed 64-bit totals. This adds no register reads. The former TX packet error calculation overflowed its 32-bit product after 42,949,672 successes. The display now uses wide arithmetic and reports an unavailable rate for zero attempts or impossible samples. The read-only `band_bytes` view provides FlowSense's RX A-MPDU input. These bytes cover aggregated radio traffic, with different framing from application payloads.

## Controls and interpretation

Use a fresh [matched r6 export](../../../firmware/tx8-r6.json). These are **module load parameters**. No parameter below is changed on a running router by this checkpoint.

| Module and parameter | Default | Behavior |
| --- | --- | --- |
| `mt7996e tx8_wmm_guard=Y` | Off | On eligible AP links, limit best-effort TXOP to zero during a busy sample, then restore the configured burst. Zero TXOP still permits best-effort transmission. |
| `mt7996e tx8_airtime_us=100000` | 100,000 µs | With the guard enabled, trigger on at least 100 ms of fresh non-BE TX per ten ticks, nominally one second. Set to 0 for the host-only control. |
| `mt7996e tx8_mcu_counters=Y` | Off | Request additional byte and MSDU reports for checked NPU operation. Ordinary airtime collection works independently. |
| `airoha-eth tx8_ppe_counters=Y` | Off | Arm the experimental QDMA accounting path on the matched W1700K AN7581 target if the bank is free. |

The host trigger remains **more than 200** BK, VI or VO completions per ten ticks. The triggers are independent. A frame visible through both paths gives no extra weight. The airtime threshold is an experimental choice for this port. Gemtek's recovered threshold applies to a packet count. Keep the guard off for the first baseline. Existing BSS, channel, width, reset and interface checks remain in force. Samples from a window older than one second and aggregate samples over one second cannot trigger the guard. The timestamp and pending sum are consumed atomically. The implementation assumes interval reports as in the original mt76 airtime registration code. Verify that assumption on the board before tuning.

## Why generic PPE statistics are disabled

OpenWrt [disabled NPU statistics on AN7581 with MT7996](https://github.com/openwrt/openwrt/commit/d09041eb8a8e791c399ce5c3ec0b517b9655ef23) after enabling them broke offload. The selected `target/linux/airoha/an7581/config-6.18` still clears `CONFIG_NET_AIROHA_FLOW_STATS`. The [generic Linux implementation](https://github.com/torvalds/linux/commit/b81e0f2b58be37628b2e12f8dffdd63c84573e75) reserves 4,096 of 8,192 SRAM entries per PPE, publishes a host DMA address and expects an NPU-side counter address in return. It also changes packet steering for measured bindings and skips WLAN ingress and CDM4 egress. A failed setup can abort offload initialization.

In the selected wireless pair, the original SET/WAIT selector-4 callback at DATA offset `0x13c` points to `0x84005df2`. The two RV32 instructions return zero and leave the reply address empty. Separately, the [checked TX8 dispatcher](../../../firmware/npu/ppe-command.h) accepts only initialization and deinitialization. Both replays rejected the actual 28-byte selector-4 layout, including its host address, before discovery and while parked. The Ethernet-only firmware has different code and memory use. Substituting its SRAM address into a Wi-Fi session would leave the required statistics worker missing. The generic option stays off.

### Independent accounting from factory firmware

Factory image `WXK001-05.00.30.82` and module hashes are pinned by the [factory loader](../../../tests/npu/tx8/triband/factory.py). Offsets here are relative to each ARM64 module's text section.

- The HIR 0xe path in `hw_nat.ko` selects the indirect counter read at `PpeGetWanAcntIdCounter+0xe0`. In `fe_core.ko`, the relocation at `fe_operation[0x5a]` resolves to `fe_api_get_flow_cnt`. The port avoids the older direct FE counter window, which overlaps other AN7581 controls.
- The instructions at `hw_nat.ko+0x3fda0..0x3fdb8` combine six group-0 bits with five group-1 bits in IB2 bits 23 through 13. Linux's QDMA masks agree. The port changes only bits 18 through 13 and requires the driver's original accounting field.
- Both QDMA modules use configuration offset `0x800`, group-0 bit 0. Their byte and packet getters write the group ID to `0x804`, add bit 16 for packets, poll bit 30, then read `0x808` or `0x80c`. The port never issues the bit-31 clear command. It checks high/low/high for rollover and serializes access under the PPE lock.

The driver excludes IDs 0, 31 and 63 for host/default and no-count values. This leaves **61 concurrent, directional binding slots across both banks**. Slots are assigned on eligible wired unicast IPv4/IPv6 binds. Bridge, WLAN and unsupported entries continue forwarding without a claimed counter. A full pool skips measurement. The feature establishes a baseline without clearing hardware. A timeout disables that bank. A backwards counter, uncertain removal or rebind retires the affected group. Reuse requires successful invalidation and readback. Counter attribution and the time needed for in-flight packets to leave a retired binding still require wire tests.

`/sys/kernel/debug/ppe/accounting` shows bank availability, active and retired counts, pool misses, errors and resets. The `bind` and `entries` files label measured rows `source=qdma`. Unsupported rows show `packets=n/a bytes=n/a source=unavailable`. A measured idle flow may legitimately show zero. TC receives deltas separately from debugfs reads. Do not count a debugfs dump as an extra traffic interval.

## Reproduction and evidence

Use the [pinned toolchain and Git inputs](../2026-12-28-tx8-triband/REPORT.md) and the [current candidate builder](../../../tools/tx8_candidate.py). Export to an unused directory.

```sh
python3 tests/npu/tx8/replay.py --revision r5
python3 tests/npu/tx8/replay.py --revision r6
python3 tools/tx8_candidate.py --revision r6 --destination .build/tx8-r6-counters
PYTHONPATH=.local/npu-reset/python-lib python3 -m unittest discover -s tests -v
```

The export requires mt76 release 10 and both driver patches. The image verifier checks `w1700k_counters=v1` in mt7996e and `w1700k_ppe=qdma-v1` in airoha-eth. The unchanged r6 firmware hashes alone cannot distinguish the host revisions.

- [Counter results](COUNTERS.json) include 504 successful factory getter reads, eight forced timeouts, 256 IB2 packing cases and the wireless firmware callback. The [QDMA replay](../../../tests/npu/tx8/triband/qdma.py) uses real ARM64 and RV32 instructions, modeled register replies and a sanitizer build of the driver helpers. It checks 64-bit rollover, baseline reuse, pool exhaustion, invalidation, bank isolation and TC reads.
- The [radio harness](../../../tests/npu/tx8/triband/wmm.py) compiles the actual parser, polling, MIB and WMM functions. It checks 101 malformed events, four station failures, all three PHYs, expiry, 32-bit clock wrap and a 5 GHz airtime-only trigger followed by restoration. Synthetic MIB values reached six billion attempts per radio. All three produced a 10% packet error rate with no additional register reads from the RX view.
- [Build and replay checks](CHECKS.json) record both revisions, the staged payloads and the ARM64 kernel object hashes. A fresh application of the exported patch series to Linux 6.18.64 matched the compiled Ethernet and provider sources. The radio used mac80211 backports 7.2, Clang/LLD 21.1.8 and both NPU options. A full OpenWrt FIT and installed modules remain unverified.

Both revisions rebuilt twice and passed 25 image groups, 60 loader cases and eight corrupted-image controls each. Each replay reached eight ready workers and one start, handled 3,415 timed mailbox requests, and recovered through 1,025 RRO sessions with 3,075 journal comparisons. The worst measured guest instruction count was 87,432,446. Physical mailbox timing is still unverified. R6 handed off 3,127 / 1,606 / 1,605 packets for 2.4 / 5 / 6 GHz with modeled radio credits, matching the previous 6,338 total. That replay and the separate WMM harness give no throughput estimate. The [hostapd and ucode comparison](../2026-12-28-tx8-admission/OPENWRT.json) reproduced the prior access-category bytes.

The targeted replays used commit `15339ce`. After adding the standalone snapshot utility and its two tests, discovery at `ea533b2` passed 717 tests with four skips and zero failures. The skipped tests require historical provider or kernel objects absent from this checkout. The TX7 rebuild matched the shipping payloads byte-for-byte.

## Hardware decision

Follow the [controlled test protocol](../2026-12-28-tx8-triband/HARDWARE.md) after a matched image is built and verified. On a running target, the [snapshot script](../../../tools/tx8_counter_snapshot.sh) reads debugfs once and omits client addresses. Save one sample before, during and after each short trial. Run `sh tx8_counter_snapshot.sh` on the target for each sample. Keep the same flow alive and check its identity locally. Slot numbers can be reused. Reading the entire PPE table rapidly can perturb a benchmark.

1. With the guard off, record `tx8_mibN`, `tx8_airN`, `tx8_acN`, `tx8_bandN` and `tx8_mcu` from the radio's `npu_state`. Compare idle and loaded intervals. Check that reported airtime falls back to zero when traffic stops, and that the correct link changes under 2.4, 5, 6 GHz and MLO traffic. A zero value with no received rows gives no evidence of an idle radio.
2. Enable extra MCU reports separately. Check that the byte and MSDU rows increment, that idle reports do not replay cumulative totals and that different classes map to the expected slots. Compare offload on and off while holding client placement, channel, security and offered load constant.
3. Exercise wired routed UDP with a known packet count in each direction. Warm up each binding, use an external capture to establish framing, and check packet deltas and bytes for several payload lengths. Test a second simultaneous flow, a reused slot and a pool overflow. Verify that WLAN and bridge rows remain unavailable. Stop using the backend if traffic crosses groups, balances drift, or offload regresses.
4. Compare guard off, host-only and combined input for best-effort bulk traffic plus voice/video. Measure application goodput, loss, p95/p99 latency, CPU use, retry rate and recovery. The packet and microsecond thresholds need calibration before any default changes.
