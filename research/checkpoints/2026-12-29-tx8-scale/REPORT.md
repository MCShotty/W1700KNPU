# W1700K TX8 r6 · 512 Wi-Fi counters and MLO station roles

**December 29, 2026. Offline results.** The new r6 candidate raised the Wi-Fi egress accounting pool from 128 to 512 while keeping a four-way lookup and both 64-bit counters. It also fixes a reproducible station-role error on link return. No hardware was contacted. The shipping TX7 lock and r5 selection are unchanged.

[Evidence](CHECKS.json) · [Cost comparison](compare.py) · [Ghidra verification](VerifyScale.java) · [Shipping repeat](TX7_REPEAT.json) · [Previous 128-slot design](../2026-12-29-tx8-air-cdm4/REPORT.md)

## What changed for Wi-Fi accounting?

The [merged firmware](https://github.com/MCShotty/W1700KNPU/pull/5) used 32 sets of four 40-byte records. The [new layout](../../../firmware/tx8/airoha_tx8_cdm4.h) has 128 sets of four. The set is `(h ^ (h >> 7)) & 127`. The upper eight bits of the 15-bit flow index, together with the set, recover every bit of `h`. A valid marker distinguishes a populated tag from zero. The lookup checks the BSS, the complete WCID and radio group, unchanged metadata and the nonzero 32-bit lease. It never follows an address supplied by a packet.

| Local SRAM offsets, end excluded | Use |
| --- | --- |
| `0x4780–0x47a8` | Version 2 capability, initially closed gate and diagnostics |
| `0x4800–0x4e00` | 96 packet/byte pairs |
| `0x4e00–0x5000` | 128 set sequence words |
| `0x5000–0x6000` | 512 eight-byte owner/key records |
| `0x6500–0x7000` | 176 packet/byte pairs |
| `0x7100–0x8000` | 240 packet/byte pairs |

The layout stays in the [conservative 32 KiB test window](../2026-09-06-npu-layout/REPORT.md). It leaves the native BSS, checked startup state, loader descriptor and poll scratch alone. The checked DATA image initializes the header, keys and sequence words. Linux explicitly zeroes and reads back every counter before publishing its owner, including the counters beyond the end of DATA. The host-side metadata uses `kvzalloc` with device-managed cleanup. The [kernel patch](../../../firmware/tx8/9999-w1700k-zzzzz-cdm4-accounting.patch) widens the reporting ID so slots 256–511 cannot alias slots 0–255.

The [RV32 worker](../../../firmware/npu/cdm4/entry.S) is the only counter writer while a slot is owned. It publishes an odd set sequence and fences before rechecking ownership after a successful handoff. A second fence precedes the even sequence. Linux revokes an owner and reads it back before checking that sequence. If a writer is in flight, that way stays unavailable until the sequence changes. A free neighbor can take the new flow immediately. At 110 simulated interruption points, all replacements counted their own packets only. 53 reused the original way and 57 used a neighbor. If all four ways are occupied or unavailable, forwarding proceeds without credit.

**512 is a shared maximum.** A fifth flow in one set can miss even with free slots elsewhere. With uniformly distributed distinct hashes, the expected measured count out of 512 offered flows is about 413, up from 128. This is an occupancy calculation, not a prediction about a particular client's traffic. FlowSense and the [snapshot tools](../../../tools/tx8_counter_snapshot.sh) handle the larger pool. The [interval checker](../../../tools/tx8_wifi_delta.py) accepts either layout and rejects changes of layout or budget within a run.

## Cost at the same and increased coverage

Each number below is the average number of guest instructions in the observer per handoff. Each run used sequential flow hashes, identical frames on the same RX rings, one warmup per flow and one measured handoff per flow. Linux setup and polling costs are outside this measurement.

| Offered flows | Merged, 128 limit | New, 128 limit | New, 512 limit |
| ---: | ---: | ---: | ---: |
| 64 | 112.00 | 108.25 | 108.25 |
| 128 | 114.00 | 109.09 | 109.09 |
| 256 | 81.00 | 77.55 | 110.59 |
| 384 | 70.00 | 67.03 | 111.76 |
| 512 | 64.50 | 61.77 | 112.84 |

With 128 active flows, cost dropped by 4.3%. At 512 offered flows the old observer skipped 384 updates. Counting all 512 costs more work than skipping them. Across all occupied ways, steady hits used 107–117 instructions versus 111–117 previously. A representative miss fell from 48 to 46 and a disabled observer still used four. The implementation adds no external per-packet counter table. The radio handoff, memory latency, contention, polling overhead, power and wire throughput remain unmeasured on silicon.

## Why the third station ID stalled

[MediaTek’s report](https://github.com/openwrt/mt76/commit/4efe882252d474520ab97903a6b168e70efe8bab) identifies the triggering combination. A TX descriptor uses an MLD ID outside the programmed primary/secondary pair while that link is in power save. The radio can loop printing `ERROR!! NO PAUSE...` and time out MCU commands. The normal Gemtek and r6 radio payload regions carry encryption flags. The exact firmware instruction and internal queue state remain unknown.

The new [factory replay](../../../tests/npu/tx8/triband/mld_factory.py) follows two actual calls in `mtk_hwifi.ko` at text offsets `0x8b50` and `0x8f10` to the local helper at `0x80d0`. It scans three peer pointers at `+0x88`, `+0x90` and `+0x98`. When one of the two named peers departs it promotes a different available peer into the vacated role at `+0x20` or `+0x28`. With no spare it uses the survivor for both roles. Removing an unnamed peer leaves the pair intact. Across 36 synthetic departures there were 12 cases each of promotion, collapse and no change. Both stock TXD and TXP builders followed the resulting roles for all 288 TID cases.

Two copies of the station-table decoder fields in `mt_wifi.ko` at `.rodata+0x121f8` and `+0x12810` encode two related-station indices, their bands, and two-bit primary and secondary band selectors. A separate word describes eight dispatch fields and a three-bit STR mask. These are evidence about different functions of the link and role fields. The field names alone do not specify the internal MCU scheduling algorithm or establish that an arbitrary third TX WCID is valid.

### The driver bug and fix

Linux promotes the secondary when the association link goes away. On its return the old code chose a local partner by link number and skipped the firmware update whenever membership matched the association bitmap. In three of six link orderings the selected partner was outside the confirmed pair. The existing guard consequently sent both TID groups on the same remaining station. In the other three orderings the skipped command named the original primary twice. A skipped command cannot correct a mismatch.

For example, take link IDs 7, 2 and 12 on bands 0, 1 and 2 with WCIDs 100, 101 and 102. Start with the acknowledged pair 102/101. Remove 102 and promote 101 locally. When 102 returns the numeric search used to pick 100, while firmware still knew 102/101. Both TID groups then used 101. The fixed driver restores 102 and 101 in firmware order.

[Patch 917](../../../firmware/tx8/917-w1700k-mld-station-roles.patch) preserves the original setup WCID and separately tracks the association secondary, acknowledged roles and last acknowledged membership. An unchanged bitmap alone cannot authorize a skip. On a failed update, the surviving safe primary remains usable and a retry has to send the setup. A real link addition can promote a former third station after acknowledgment. A removal alone never forces a reduced setup, following [the upstream stall finding](https://github.com/openwrt/mt76/commit/d8d24d7cbf5dc30d52077ddbeccbeac5fdb569e8). Power-save events invalidate a prior third-radio confirmation. A late trial response after sleep cannot reopen that path.

The guarded third-radio experiment remains opt-in. Trial TXS validates a requested physical band. It cannot grant a third station role. A static PPE route to an ambiguous MLD address or an unapproved WCID stays blocked. The driver fix, the stock host-side promotion behavior and the encrypted radio’s internal busy loop are separate levels of evidence.

## Offline verification

- The r5 and r6 replays each rebuilt the checked pair twice, passed 26 image checks and 60 loader cases, rejected eight loader mutations, started eight workers, recovered 1,025 RRO sessions and compared 3,075 live journals. The mailbox peak was 87,432,446 guest instructions. The 500 ms deadline still needs hardware measurement.
- The mixed r6 trial handed off 6,326 descriptors. The separate compiled ARM64/RV32 run passed 224 handoffs, 12 eight-packet bursts with requests for all three radios and 14 power-save events. Six permutations each covered primary return, secondary return, lost reply, two-to-three activation and replacement followed by restoration.
- The combined Ethernet, mt76 and RV32 tests passed 384 direction, binding, IP format, table region, band and accounting-mode cases. At capacity the 513th attempt kept forwarding. The independent wired QDMA run still held 434 bindings. The 512-slot and 434-binding checks ran separately.
- The package export verified 143 selected files and six compiled object tags. The BusyBox and Node test processed 512 FlowSense leases and preserved exact decimal totals. Ghidra 12.2 completed 51 targeted functions. The repository suite had 730 passes and four skips requiring historical kernel or provider objects. Both TX7 rebuilds reproduced the original payloads.
- The firmware, driver and standard replays used commit `23419cf`. The extended six-case replacement test ran at `344ebe2` against the same compiled drivers and payloads. [CHECKS.json](CHECKS.json) records the inputs, results and limits.

## Reproduction and board checks

Use a fresh export with **mt76 release 13**, `w1700k_roles=v1` in mt7996e, mac80211 release 22, hostapd release 12, FlowSense release 7 and `w1700k_ppe=qdma-v6`. The [selection file](../../../firmware/tx8-r6.json) pins CODE `62f9eca7…` and DATA `392c7db6…`. Earlier r6 builds share the version label and must stay paired with their own modules.

Use the [replay prerequisites](../2026-12-28-tx8-triband/REPORT.md#repeat-the-run). Set `CURRENT` to the new r6 replay's `.local/npu-pair` and `PREVIOUS` to the equivalent directory from merged commit `2561a6f`. The optional compiled tests require the prepared ARM64 kernel and mt76 directories with DWARF. The guest supplies synthetic peers, MCU responses, DMA credits, unbound PPE rows and CDM4 metadata.

```sh
python3 tests/npu/tx8/replay.py --revision r5
python3 tests/npu/tx8/replay.py --revision r6
python3 -m unittest discover -s tests
python3 research/checkpoints/2026-12-29-tx8-scale/compare.py "$PREVIOUS" "$CURRENT"
T=tests/npu/tx8/triband
python3 "$T/air_kernel.py" --mt76 "$MT76" --pair "$CURRENT" --report .local/air.json
python3 "$T/cdm4_kernel.py" --kernel "$KERNEL" --mt76 "$MT76" --pair "$CURRENT" --baseline "$PREVIOUS"
python3 "$T/g2_kernel.py" --kernel "$KERNEL"
```

The [Ghidra script](VerifyScale.java) uses the same read-only profiles as the [previous run](../2026-12-29-tx8-air-cdm4/REPORT.md#reproduce), updated for the new function extents and checked hash. The W-series reconstruction profiles are separate. Combining their RX and forward replacements with this hook requires a new link map and hook plan.

For a separately authorized board test, use this build list with the [radio and counter procedure](../2026-12-29-tx8-air-cdm4/BOARD.md#can-one-client-transmit-on-all-three-links). Start with `tx8_third_tids=0` and `tx8_cdm4_accounting=1`. On separate boots compare `airoha-eth` parameter `tx8_cdm4_limit=128` against the default `512`, using identical offered flows and packet sizes. The valid range is 1–512. Out-of-range budgets leave observation disabled. Mode 0 disables the observer. Mode 2 remains for use after calibration. Compare goodput, packet rate, CPU, tail latency, queue depth, missed counts, drops and per-client progress. `limited` counts budget refusals, `full` counts set exhaustion, and `retry` includes busy or unstable samples.

Verify the MSG1 index, upper SRAM ownership, visibility between hart 2 and Linux, and counted bytes before relying on totals. Count only eligible bound routed or bridged NPU handoffs. A host fallback or a same-AP software relay can bypass the counters. Repeat with a real STR client, testing loss, return and replacement of each link, sleep while a trial is pending, and all three channels under synchronized capture. No FIT, flash, physical throughput, RF overlap or DMA retirement is claimed.
