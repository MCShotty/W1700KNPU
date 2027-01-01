# TX8 r6 · RX cost and interactive Wi-Fi 7 traffic

**December 29, 2026 · Offline candidate** · [Checks](CHECKS.json) · [Instruction data](PERFORMANCE.json) · [Comparison program](compare.py) · [Ghidra verification](VerifyLatency.java) · [Shipping TX7 rebuild](TX7_REPEAT.json)

The concentrated workload that previously cost 24.3% more now costs **9.5% less than the original baseline**. The original counted 128 flows. The new build counts all 512. In a separate simulation of simultaneous gaming, audio and video, the AP chose links with fewer outstanding frames at the 95th percentile for all three traffic classes.

These results measure guest instructions and modeled queues. Hardware packet rate, memory stalls, client latency, jitter and RF delivery remain unknown. The [r6 selection](../../../firmware/tx8-r6.json) is experimental. The shipping TX7 lock and the r5 control remain unchanged.

## What happened to the 24.3% increase

The same forward and reverse passes offered 1,024 packets across 512 distinct PPE indices to each checked image. Counts include the entire ordinary RV32 RX service, even for unmeasured flows. Each image produced the same ordered radio descriptor writes. The labels v2, v3 and v4 refer to CDM4 accounting layouts.

| Workload | v2 counted | v2 instructions | v3 instructions | v4 instructions | Reduction vs v3 | Reduction vs v2 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Sequential | 512 | 446.51 | 438.57 | 358.24 | 18.3% | 19.8% |
| Two v2 sets | 8 | 380.68 | 438.57 | 358.24 | 18.3% | 5.9% |
| Two v3 sets | 512 | 446.51 | 464.16 | 358.24 | 22.8% | 19.8% |
| Random, seed 7581 | 415 | 433.43 | 447.23 | 366.75 | 18.0% | 15.4% |
| Concentrated | 128 | 395.98 | 492.32 | 358.24 | 27.2% | 9.5% |

Both v3 and v4 counted all 512 in every row. The concentrated case restricts both the v3 home set and the low seven index bits to 16 values. v3 needed the external directory for 384 flows, with 1,504 word reads. v4 held all 512 in their first local sets and needed zero external reads. The random case went from 30 indexed flows to 15, and from 96 directory word reads to 46.

### Workloads that put pressure on v4

| 512-flow input | v3 mean | v4 mean | v3 maximum | v4 maximum | v4 indexed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Two v4 sets | 438.57 | 388.05 | 444 | 428 | 6 |
| Sixteen v4 sets and sixteen low-bit values | 438.57 | 383.61 | 444 | 393 | 0 |
| Sixteen sets under both v3 and v4 | 461.32 | 383.61 | 470 | 393 | 0 |
| Skewed across eight v4 sets and 32 low-bit values | 438.57 | 389.89 | 444 | 443 | 12 |
| Random within the first 4,096 IDs | 446.87 | 366.82 | 506 | 443 | 16 |
| Force all 512 through the directory | 476.63 | 396.28 | 479 | 399 | 512 |

The mean, 95th percentile and maximum fell in **24 comparisons** against v3. These comprise ten full tables, ten tests offering 1,024 unrelated packets to each full table, one fully indexed table and three turnover snapshots. The unrelated packets forwarded without changing any lease. The smallest peak improvement was one instruction. A single flow can still take a longer path after placement changes.

With exactly one vacancy per bind, the first 512 replacements left 478 indexed counters. The next 512 left 463. All 512 remained usable after each pass. Whole-service means went from 485.47 to 405.02 and from 488.34 to 409.59 respectively. The independent placement model matched the real ARM64 allocator's counts, directory reads and RV32 observer costs for these snapshots.

Across 1,024 seeded random tables the mean indexed population fell from 27.61 to 18.50. The maximum for v4 was 31. The price of a third local set is a narrower spill filter. A false positive can cost an external read. The skewed overflow test went from zero to 56 directory word reads. An indexed hit can also take more observer instructions alone. The compiled placement tests peaked at 177 observer instructions versus 171 in the [v3 tests](../2026-12-29-tx8-placement/REPORT.md). Only a board can establish the net effect of these accesses.

The burst test used both ring groups, batches of 1, 8, 32 and 128 packets, and sizes of 64, 128, 218, 1,200 and 1,500 bytes. With accounting off, a clean miss, a first-set hit, a secondary hit or an indexed hit, all 40 batch and group comparisons improved by 16.6–27.1%. A separate forced sweep exercised all 32,768 possible indices in 64 full tables. Each first lookup read two external words. Each immediate repeat read zero. Interleaving other flows can evict a cached entry.

## RX implementation

The [observer](../../../firmware/npu/cdm4/entry.S) at `0x84055000` still intercepts only the ordinary handoff at `0x84009eb6`. The [private submitter](../../../firmware/npu/cdm4/submit.S) at `0x84055600` specializes the [W23 publication contract](../../../firmware/npu/band-forward/forward.c) for this caller. Ready publication fell from 137.33 to 70 instructions per handoff in the full-table tests. The original writer remains callable at `0x8400f1ea`.

The [image builder and verifier](../../../tools/npu_image.py) pin the original calling function, resume address, link registers and all three submit transfers. The descriptor stays in `s10` and the output group at `sp+43`. The service reloads `s5`, `s8` and `s9` before reuse. The fast path keeps the slot, length, owner and original metadata in registers. A logger call on a busy slot saves its live registers. Current-slot delays, fresh DMA bases on lookahead polls, the live cursor, wrap and the fifth failed rewrite retain the original semantics. No timer substitutes for a completion.

The [host allocator](../../../firmware/tx8/9999-w1700k-zzzzz-cdm4-accounting.patch) and the [v4 header](../../../firmware/tx8/airoha_tx8_cdm4.h) preserve the [v3 memory extents](../2026-12-29-tx8-placement/REPORT.md#memory-and-ownership). Each flow uses one counter throughout its lease. For a 15-bit index `h` the following groups each have four ways.

| Key selector | Group number | Host policy |
| --- | --- | --- |
| 0 | `(h ^ (h >> 4) ^ (h >> 7)) & 127` | Try first |
| 1–11 | `(h ^ (h >> 8) ^ (13 * selector)) & 127` | Pick a lightly occupied secondary group |
| 12–14 | `(h ^ (9 * (selector - 11))) & 127` | Try a final local group |
| 15 | Full index in the checked directory | Use any available slot from the 512-bit bitmap |

Each hint byte serves one low-seven-bit residue. Bits 0–3 and 6–7 select the two fallback sets independently. Each choice stays fixed until its last user leaves. Bits 4–5 mark possible directory entries by quotient parity. Low nibble 15 marks an exclusively indexed residue. Hart 2 checks at most three local sets and one fixed directory cell. It never scans the bitmap or moves an active counter.

A local set, its selector and the stored quotient identify one index. The key also includes WCID, ring group and BSS. On a matched, successful publication the observer opens a sequence interval, fences and validates the gate, lease, original message words, output group, length and complete key before updating both 64-bit totals. A revoked slot with an in-flight writer remains unavailable. A 513th eligible binding can forward without a counter. Eligible wired-to-Wi-Fi and Wi-Fi-to-Wi-Fi traffic share the same 512 slots.

Primary hits used 87–96 observer instructions, down from 100–109. A clean miss still used 46 and a closed gate four. The linked ARM64 Ethernet object averaged 1,842 instructions to bind a sequential flow versus 1,839, and 1,594 versus 1,574 on the random table. Sampling and removal were within three instructions per flow of v3. Those are host control operations. The RV32 figures exclude them.

## Interactive MLO

The [mt76 patch](../../../firmware/tx8/918-w1700k-mlo-latency.patch) chooses an approved transmit station at an AP scheduling opportunity, before dequeuing a burst. It clears stale PHY bits when a frame returns to the queue. Both links must be awake, active, connected, acknowledged and usable with matching key indices. The driver checks peer capacity, NSTR restrictions, single-radio signaling, channel switches, off-channel state, reset and suspended or dormant links. Setup changes invalidate the saved preferences.

- `tx8_latency_tids=0xf9` enables best effort (TIDs 0 and 3), video (4 and 5) and voice (6 and 7). Unmarked games may share a TID with bulk downloads. `0xf0` selects just video and voice. `0` keeps the configured split, normally `tx8_tid_secondary=0xaa`.
- Pressure uses outstanding host submissions minus TXFREE completions. A distinct queue also contributes its depth. The 5 and 6 GHz links can share a ring, so shared depth cannot distinguish them. The target must be clearer by 8 frames for voice or video and 32 for best effort, with 24 more required to move to 2.4 GHz. A stopped independent queue can be bypassed immediately.
- Moves require a recent destination signal from the existing MCU poll, at least −75 dBm and no more than 12 dB weaker than a known current signal. Samples expire after three seconds. Between quiet queues, a preferred signal below −78 dBm for 500 ms can trigger a move to a link at least 12 dB stronger and at least −67 dBm. The target must have at most eight outstanding frames and no more than the current link. Duplicate polls in one tick add no time. A gap over a second restarts the fade timer.
- At the tested 250 Hz, a normal change requires a gap of more than one tick. A 250 ms hold limits repeated changes. State expires after one second of inactivity. A continuous burst can keep its selected link. The compact 21-bit timestamp wraps about every 140 minutes at 250 Hz. After a long silence near a wrap, a peer can briefly retain a preference. The link checks still apply. A stale or weak alternate can return to a healthy, equally clear preferred link.
- The policy only sees host AP transmit queues. It cannot steer client uplink traffic, separate applications sharing a TID or retarget fixed PPE bindings. It makes no new TID-to-link agreement or enhanced multi-link mode claim. Explicit third-radio trials retain their own gates and default to `tx8_third_tids=0`. The [two acknowledged station roles](../2026-12-29-tx8-scale/REPORT.md) remain the transmit limit.

### Workload results

The [mixed model](../../../tests/npu/tx8/triband/interactive.py) supplies identical background arrivals and service grants to both modes. Each chosen burst adds work to its link before the next observation. An eight-second trial combined a 60 Hz game, 50 Hz audio and 30 Hz video in 1,120 bursts carrying 2,314 frames. The adaptive run changed links 57 times across the three TIDs.

| Outstanding frames on the selected band | Fixed mean | Adaptive mean | Fixed p95 | Adaptive p95 |
| --- | ---: | ---: | ---: | ---: |
| Best-effort game | 25.42 | 6.31 | 119 | 30 |
| Call audio | 25.80 | 4.77 | 118 | 26 |
| Call video | 46.80 | 4.12 | 168 | 24 |

The compiled C extracts and linked ARM64 selector returned the same profile and mixed results. A further 32 C trials varied game cadence from 60 to 240 Hz, arrival jitter and competing service. Each TID's p95 fell in each trial. Background TID 1 and a continuous best-effort control retained the fixed split in the isolated profiles. These counts cannot be converted into milliseconds or frames per second.

Adaptive selection has a host cost. Across 6,425 decisions per mode, the linked ARM64 selector averaged 465 instructions versus 280 with adaptive selection disabled in the same build. The cost is per scheduling decision. The [paired radio test](../../../tests/npu/tx8/triband/air_kernel.py) decoded eight modeled MCU replies and executed 30 additional full bursts. The quiet audio test requested 5, 5, 5, 6, 6 and 5 GHz through a fade, hold and recovery. The model completed 254 handoffs in all. The original coverage includes 12 bursts with requests outstanding on three radios.

## Validation and reproduction

The code and test revision is `fb57771de17a84e2e6f052b6e6f1d5a5d214942d`. A clean export verified 144 files, reproduced the selected CODE and DATA, checked 17 radio source hashes, compared the freshly patched Linux sources with the Kbuild inputs and verified six ARM64 objects. Ghidra 12.2 decompiled 36 targeted functions across the checked RV32 binary and two linked ARM64 guests. The script also checks the inlined directory revocation and signal sampling instructions against DWARF locations. No FIT or production promotion is included.

The [publication comparison](../../../tests/npu/tx8/triband/cdm4_handoff.py) matched 158 cases and 25,620 ordered trace events. The [compiled accounting tests](../../../tests/npu/tx8/triband/cdm4_kernel.py) covered 384 bindings, 1,206 interruption points across six paths, stale leases, carry, wrap, overflow and a snapshot in which 256 flows per direction advanced by 512 packets and 163,584 bytes in total. The separate wired accounting regression held 434 bindings.

The repository suite ran 740 tests. 736 passed and four require missing December 4 provider, kernel and radio build artifacts. The r6 replay accepted all 6,326 offered descriptors in the tri-band scenarios with modeled backpressure and completions. The two checked revisions each reproduced their pair twice, passed all 26 image groups and 60 loader cases, rejected eight mutations, started eight workers and recovered all 1,025 modeled RRO sessions. The longest mailbox case still executed 87,432,446 guest instructions. This count cannot establish whether a physical device meets the 500 ms deadline.

Use the [replay dependencies and pinned inputs](../2026-12-28-tx8-triband/REPORT.md#repeat-the-run). Set `V2`, `V3` and `V4` to each replay's `.local/npu-pair` directory from `da31800`, `847e95a2` and `fb57771d` respectively. `KERNEL` and `MT76` are the corresponding prepared ARM64 trees with DWARF for the current candidate. The host cost control uses the previous tree and its own matching objects.

```sh
python3 tests/npu/tx8/replay.py --revision r5
python3 tests/npu/tx8/replay.py --revision r6
python3 -m unittest discover -s tests
T=tests/npu/tx8/triband
C=research/checkpoints/2026-12-29-tx8-latency
python3 "$C/compare.py" "$V3" "$V4" --v2 "$V2"
python3 "$T/cdm4_kernel.py" --kernel "$KERNEL" --mt76 "$MT76" --pair "$V4" --baseline "$V3"
python3 "$T/air_kernel.py" --mt76 "$MT76" --pair "$V4" --report .local/air.json
python3 "$T/g2_kernel.py" --kernel "$KERNEL"
python3 "$C/../2026-12-29-tx8-placement/host_cost.py" --tree "$PWD" --kernel "$KERNEL" --mt76 "$MT76" --pair "$V4"
```

## Board checks

Use a fresh r6 export with CODE `bd72e29a…`, DATA `833d83cf…`, `w1700k_ppe=qdma-v8`, mt76 release 14 and `w1700k_latency=v1` in both mt76 and mt7996e. Keep TC credit and the third-radio trial off during the initial comparison. Check the reserved directory, uncached alias visibility, SRAM ownership and the [isolated MSG1 and byte procedure](../2026-12-29-tx8-air-cdm4/BOARD.md) first.

1. Compare v3 and v4 with identical packet sizes, band mix, offered rate and stable and churning tables. Include separate boots for accounting off, local-only (`tx8_cdm4_spill=0`) and full observation (`tx8_cdm4_accounting=1`, `tx8_cdm4_spill=1`, `tx8_cdm4_limit=512`). Measure packets per second, goodput, CPU, loss, queue depth and p99 latency.
2. Warm up 512 eligible flows. Take a redacted snapshot while quiet, send traffic on every binding and repeat after settling. Run `python3 tools/tx8_wifi_delta.py before.txt after.txt --all-active 512`. Check turnover in separate stable intervals. A radio handoff counts even if later RF delivery fails.
3. Compare `tx8_latency_tids=0`, `0xf0` and `0xf9` with the same MLO client, channel settings and competing transfers. Include a weak 6 GHz link, a shared high-band ring, power save, rejoin and channel changes. Record `tx8_latency` moves, vetoes and restorations alongside per-band TXFREE, client game RTT, voice jitter, video stalls, loss and bulk goodput. Separate host traffic from PPE traffic. Synchronized RF captures are required to establish simultaneous physical transmission.
