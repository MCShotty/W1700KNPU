# TX8 r6 · Using all 512 Wi-Fi egress counters

**December 29, 2026. Offline candidate.** In paired ARM64 and RV32 emulation, all 512 eligible wired-to-Wi-Fi and Wi-Fi-to-Wi-Fi flows received independent counters in every full-table workload. The previous observer counted 415 of 512 in the seeded random case and eight in a deliberately colliding one. The new observer kept all 512 across 1,024 one-at-a-time replacements. A 513th eligible binding still forwarded without a counter.

**The performance cost depends on placement.** The balanced workload needed 1.8% fewer instructions in the complete RX service. Random traffic needed 3.2% more and the most concentrated case needed 24.3% more. The emulator cannot measure the board's memory stalls, packet rate or Wi-Fi throughput. See [board checks](#board-checks) before relying on these totals.

[Validation results](CHECKS.json) · [Instruction counts](PERFORMANCE.json) · [Comparison](compare.py) · [ARM64 measurement](host_cost.py) · [Ghidra script](VerifyPlacement.java) · [TX7 repeat](TX7_REPEAT.json) · [Earlier layout and MLO work](../2026-12-29-tx8-scale/REPORT.md)

## What collided

The PPE supplies a table index, modeled in MSG1 bits 0–14. CDM4 v2 mapped that index to a group of four counters. A fifth flow in one group was invisible to accounting even if other groups were empty. The failure was in the observer's placement rule. This change leaves PPE hashing, binding capacity, steering, QoS and the two approved MLO transmit IDs alone. A new binding at the same PPE index supersedes the old lease. Two independent simultaneous bindings require distinct indices.

The [Linux patch](../../../firmware/tx8/9999-w1700k-zzzzz-cdm4-accounting.patch) assigns counters under the PPE lock. The [worker](../../../firmware/npu/cdm4/entry.S) runs only on the ordinary hart 2 handoff. With the default 512 budget and spill enabled, every healthy, unowned counter outside a pending write is eligible. The two directions and both routed and bridged flows share this pool.

1. The first group is `(h ^ (h >> 8)) & 127`. Its four entries stay local. The changed fold distributes all 512 IDs that fell into just two old groups in the regression test.
2. On a collision Linux compares the load of up to 14 alternative groups and records one selector for the flows sharing the same low seven bits. Selection stays fixed while a secondary user remains. For selector `s`, the group is `(h ^ (9 * s)) & 127`. Together with the quotient `h >> 7` and selector in the key, either local group uniquely identifies the flow. The worker probes only the selected second group.
3. If both groups are unavailable, Linux picks a vacant slot from a 512-bit bitmap. A direct directory indexed by the full FOE number supplies its tag and 32-bit owner. The counter stays in SRAM. A 16-entry cache avoids repeating the external reads on a warm spill. A cold hit reads two 32-bit words from one fixed cell. A stale hint can trigger a check. It cannot authorize a credit.

The packet path never walks the bitmap, scans the pool, relocates an active counter or changes an offload decision. The Linux reverse map takes 64 KiB. The separate 256 KiB directory fits inside the existing 2 MiB checked firmware load window. No new host DMA allocation is shared with a running hart.

## Memory and ownership

All ranges below exclude their upper endpoint. The [ABI header](../../../firmware/tx8/airoha_tx8_cdm4.h), [linker](../../../firmware/npu/cdm4/entry.ld), [composition checks](../../../tests/npu/test_bootstrap_v2_composition.py) and [image verifier](../../../tools/npu_image.py) describe the same layout.

| Address | Contents |
| --- | --- |
| `0x3e904754–0x3e904758` | One-use driver claim following the native BSS |
| `0x3e904758–0x3e904780` | Version 3 capability, gate and diagnostics |
| `0x3e904780–0x3e904800` | 128 selector and spill-filter bytes |
| `0x3e904800–0x3e904e00` | First 96 packet/byte pairs |
| `0x3e904e00–0x3e905000` | 128 physical group sequence words |
| `0x3e905000–0x3e906000` | 512 owner/key records |
| `0x3e906000–0x3e906480` | Preserved boot state and checked loader descriptor |
| `0x3e906480–0x3e906500` | Spill cache initialized and read back by Linux before opening the gate |
| `0x3e906500–0x3e907000` | Middle 176 packet/byte pairs |
| `0x3e907000–0x3e907100` | Preserved poll scratch |
| `0x3e907100–0x3e908000` | Final 240 packet/byte pairs |
| `0x84110000–0x84150000` | Checked zero-filled directory, modeled uncached alias `0x44110000` |

The driver verifies the firmware reservation, loader base, exact code size, version, closed gate and fresh ownership state before enabling the observer. A single boot claim prevents an Ethernet module reload from reissuing a cookie while an earlier handoff is inside the native call. A fresh checked boot is required to claim it again. Old v1 and v2 images remain readable under their exact historic digests. The v3 driver refuses those capabilities.

Linux initializes and reads back the 64-bit packet and byte totals, key and any directory entry before publishing the owner. Hart 2 checks the tag, bounds, owner and radio identity. On success of the original forwarder it opens an odd sequence interval, fences, checks the gate, cookie, raw message words, returned group, length and key again, updates both totals and closes the interval. The cache contains a tag and lease, never a software pointer. Revocation invalidates cached copies through the old owner. A slot with an unfinished writer stays unavailable until the sequence changes. A corrupt or stale sample cannot produce a TC delta.

The new entry reuses the original service's descriptor and group-output addresses and holds length in the caller's dead `s8` across the native call. The image builder checks the argument setup, continuation and unconditional overwrite at `0x84009ebc`. This is a private call-site contract. A different caller or firmware requires new verification.

## Measurements

Each row offered the same 512 IDs and two packets per ID to both checked images, in forward and reverse order. The RX service columns include the native forwarding work. Mixed coverage includes misses. The observer columns isolate the added code. Units are RV32 guest instructions per offered handoff.

| Offered traffic | v2 counted | v3 counted | v3 indexed | Observer v2 / v3 | Whole RX service v2 / v3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Sequential | 512 | 512 | 0 | 112.84 / 104.91 | 446.51 / 438.57 |
| Two v2 groups | 8 | 512 | 0 | 47.01 / 104.91 | 380.68 / 438.57 |
| Two v3 groups | 512 | 512 | 0 | 112.84 / 130.50 | 446.51 / 464.16 |
| Random, seed 7581 | 415 | 512 | 30 | 99.77 / 113.56 | 433.43 / 447.23 |
| Sixteen home groups and sixteen low-bit values | 128 | 512 | 384 | 62.31 / 158.66 | 395.98 / 492.32 |

The native descriptor write traces matched for each comparison. In the random case, the observer on the 415 previously counted IDs averaged 110.93 instructions versus 112.33. The new total includes 97 additional measured flows. A balanced primary hit costs 100–109 instructions, a clean miss 46 and a closed gate four. The most expensive hit in the mixed sweeps took 171. Carry handling, stale-cache repair and failed exchanges have separate paths.

A separate **placement model** sampled 1,024 sets of 512 distinct IDs. The old mean was 412.81. All new tables held 512. An average of 27.61 leases used the directory and the maximum was 47. Real traffic may have a different distribution. A forced directory sweep covered all 32,768 valid IDs in 64 successive tables. Each first handoff read two words and each immediate repeat read zero. The paired concentrated workload also had zero external directory reads on 12,288 warm packets. Interleaved flows can evict cache entries.

### Replacement at full occupancy

A full pool with one vacancy gives the allocator exactly one choice. After replacing all 512 flows once, 482 used the directory. After another 512 replacements, 470 did. The worker can skip both local sets for a residue where every live flow is indexed. Linux enables this order at 256 such leases and returns to the normal order at 128. A change of order leaves the ownership gate open. The driver publishes the new hint before making a local counter visible.

The first implementation of the shortcut speculatively accessed the index on some local hits. The final implementation requires the exclusive marker. In the first full replacement pass the average dropped from 156.24 to 151.80 observer instructions with the same 964 external word reads. The second dropped from 157.43 to 154.68 with the same 940 reads. Moving live leases to optimize placement would introduce a second counter and an ownership transfer during a packet. This design keeps each lease stable.

### Linux costs and correctness

The ARM64 measurement counted only the linked Ethernet object. With 512 sequential flows, bind, one sample and removal averaged 1,839, 497 and 773 guest instructions respectively, compared with 1,802, 499 and 733 previously. Both builds made 10,240 register reads and 3,584 writes across those operations. Setup, mt76 callbacks, imported services and memory latency are excluded. The directory and additional measured flows increase host work on a random table. See [the raw counts](CHECKS.json).

The compiled tests covered 384 binding cases, both directions and both bridge and routed paths. The 512-flow snapshot test observed 256 of each direction, 512 new packets and 163,584 bytes. Five instruction-by-instruction release schedules covered primary, alternate, cold directory, warm cache and stale cache paths. The only free counter was also tested while its previous writer was in flight. A busy slot, exhausted budget, failed readback or 513th binding never redirected a packet. Separate tests exercised 434 wired QDMA bindings, 224 MLO handoffs and 12 three-radio request bursts.

## Reproduction

Use the [pinned inputs](../2026-12-28-tx8-triband/REPORT.md#repeat-the-run). Set `PREVIOUS` and `CURRENT` to the respective r6 replay directories ending in `.local/npu-pair` for `da31800` and `5736513`. The ARM64 tests need prepared kernel and mt76 objects with DWARF. The replay uses synthetic FE metadata, arrivals, radio peers, responses, buffer completions and MMIO. Only the synthetic completion test calls the native ID return routine for each modeled completion. It supplies no physical retirement evidence.

```sh
python3 tests/npu/tx8/replay.py --revision r5
python3 tests/npu/tx8/replay.py --revision r6
python3 -m unittest discover -s tests
T=tests/npu/tx8/triband
C=research/checkpoints/2026-12-29-tx8-placement
python3 "$T/cdm4_kernel.py" --kernel "$KERNEL" --mt76 "$MT76" --pair "$CURRENT" --baseline "$PREVIOUS"
python3 "$T/air_kernel.py" --mt76 "$MT76" --pair "$CURRENT" --report .local/air.json
python3 "$T/g2_kernel.py" --kernel "$KERNEL"
python3 "$C/compare.py" "$PREVIOUS" "$CURRENT"
python3 "$C/host_cost.py" --tree "$PWD" --kernel "$KERNEL" --mt76 "$MT76" --pair "$CURRENT"
```

Repeat `host_cost.py` with the earlier checkout's tree and its matching objects for the comparison. The [Ghidra verification](VerifyPlacement.java) uses read-only profiles for the pinned raw image and linked Ethernet guest. The compiler inlined `tx8_dl_unpublish` into `tx8_dl_drop`. DWARF places it at `[0x4142c4,0x414370)` in this linked guest. The script verifies the two ordered clears and both readbacks there.

## Board checks

Use a fresh r6 export with [matching pins](../../../firmware/tx8-r6.json), `w1700k_ppe=qdma-v7`, mt76 release 13, mac80211 release 22, hostapd release 12, firewall4 release 2 and FlowSense release 7. Confirm the reserved binary window, visibility through the uncached alias and control/counter SRAM ownership first. Keep `tx8_third_tids=0` and the default observation mode `tx8_cdm4_accounting=1`. Leave TC credit off until measured IDs, bytes, binding lifetime and revocation match the [isolated procedure](../2026-12-29-tx8-air-cdm4/BOARD.md).

For each separately authorized run, keep packet sizes, direction mix, offered rate, clients, band, RF conditions and QoS settings fixed. Compare observer off, local-only (`tx8_cdm4_spill=0`), and full coverage (default `tx8_cdm4_spill=1`). The enrollment budget is 1–512 via `tx8_cdm4_limit`. Use separate checked boots. Measure goodput, packets per second, CPU load, p99 latency, loss and queue depth. Test stable traffic, interleaved heavy flows, bursts and saturation with continuing replacement.

Warm up the same 512 eligible unicast bindings, pause traffic and take a redacted snapshot. Run traffic on every binding, pause again and repeat. Run the checker on the two saved outputs from the same boot.

```sh
sh tools/tx8_counter_snapshot.sh > before.txt
# Exercise all flows, then let the queues settle.
sh tools/tx8_counter_snapshot.sh > after.txt
python3 tools/tx8_wifi_delta.py before.txt after.txt --all-active 512
```

The checker requires progress on every distinct lease, valid placement, matching totals and stable diagnostics. It cannot infer boot identity or RF delivery. For a changing table, compare separate stable intervals before and after turnover. Inspect `alternate`, `spill`, `exclusive` and `index_first` for placement. `limited` records policy refusals, `full` global exhaustion and `retry` unstable or busy slots. A hardware handoff can fail later on the radio. Same-AP traffic that bypasses PPE can also bypass these counters.

No board was contacted or flashed. No FIT, real-client throughput, simultaneous RF transmission, physical DMA retirement or 500 ms hardware timing claim is included. The shipping TX7 lock and r5 selection remain unchanged.
