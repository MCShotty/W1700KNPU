# TX8 r6 — Gemtek Wi-Fi admission control and transmit bursts

**December 28, 2026 · Factory WXK001-05.00.30.82 · Offline only**

Gemtek enables Wi-Fi Multimedia (WMM) on all three bands. All four access categories have **Admission Control Mandatory (ACM) clear** on all 12 configured BSSs. A client can use these categories without first requesting a WMM traffic reservation. This says nothing about authentication, association limits or whether the NPU has accepted a packet.

The selected OpenWrt hostapd code produced **the same 16 WMM access-category bytes** as the stock driver. We left the advertised settings alone. R6 now skips redundant TXFREE queue cleanup and offers a separate, default-off experiment for best-effort bursts.

[Ghidra results](GHIDRA.json) · [Factory and driver replay](WMM.json) · [OpenWrt comparison](OPENWRT.json) · [Build and regression results](CHECKS.json)

## Resolving both Ghidra errors

The earlier whole-function pass exhausted Ghidra's symbolic address-space allocator inside the 60,852-byte `RTMPSetProfileParameters`. The [focused analyzer](../../../tools/ghidra/VerifyGemtekAcm.java) imports the original ELF read-only, disassembles each call's argument setup and runs Ghidra's symbolic propagation with a fresh context for each region. It checks the destination symbol, visits every instruction and verifies the recovered constants. The [runner](../../../tools/verify_gemtek_acm.py) rejects incomplete output, script failures, address-space exhaustion or a missing site even when the headless tool exits successfully.

| Previous site | Recovered call | Independent ARM64 result |
| --- | --- | --- |
| 0x00283f40 | `RTMPGetKeyParameter("BSSACM", …)`, 32-byte buffer, trimming enabled | One read per configured BSS. Four values written at EDCA offset 0x1c. |
| 0x00283f8c | `mtwf_dbg_prt`, category 12, level 4, source line 1899 | One call per BSS with the relevant debug flags enabled. Identical queue parameters with logging disabled. |

All 11 selected call sites passed in Ghidra 12.2 with zero analysis errors. This is a reproducible workaround for the affected regions. A default analysis of the entire large function can still exhaust Ghidra's allocator.

## What the factory advertises

The [Unicorn replay](../../../tests/npu/tx8/triband/admission.py) executes the stock ARM64 WMM and AP/BSS configuration blocks, key lookup, tokenization, EDCA writes, WMM element builder and the unified EDCA command constructor. It uses modeled device storage, allocator, string primitives, numeric conversion and debug sink. The factory module and all three profiles are hash-bound to the archived image.

| Values in BE, BK, VI, VO order | Local AP | Advertised to clients |
| --- | --- | --- |
| AIFSN | 3, 7, 1, 1 | 3, 7, 2, 2 |
| Minimum contention window exponent | 4, 4, 3, 2 | 4, 4, 3, 2 |
| Maximum contention window exponent | 6, 10, 4, 3 | 10, 10, 4, 3 |
| TXOP in 32 µs units | 0, 0, 94, 47 | 0, 0, 94, 47 |
| ACM | 0, 0, 0, 0 | 0, 0, 0, 0 |

The encoded access-category fields are `03a40000 27a40000 42435e00 62322f00`. Each group represents best effort, background, video and voice respectively. The frame header, update count and power-save flags are outside this comparison. Eight isolated changes set one AP or BSS admission bit at a time. Each BSS change set only bit 4 of the expected category's first byte. Each AP change affected AP storage and left the client-facing fields unchanged. The inspected AP EDCA command carries AIFS, contention windows and TXOP. The replay stops before the real MCU sender.

## Why burst handling is separate

The profiles also specify `TxBurst=1`. Gemtek's `mt_detect_wmm_traffic` counts priorities 1, 2, 4, 5, 6 and 7 on the tested branch. Both recovered callers of `mt_dynamic_wmm_be_tx_op` pass 200. With the other override conditions clear, counts through 200 remove the priority-5, level-zero request. A count of 201 installs it. Repeating the same condition causes no duplicate request. The experiment also exercises two other state inputs and verifies counter reset. It intercepts `HW_SET_TX_BURST` with modeled HIF type 2 and chip capabilities. The actual radio's arbitration among competing priorities remains unknown.

The [OpenWrt comparison](../../../tests/npu/tx8/triband/compare_wmm.py) runs the selected ucode HT-mode generator with modeled radio capabilities, then compiles the patched hostapd default definitions, burst parser, WMM encoder and TXOP conversion. EHT20 on 2.4 GHz and EHT320 on 6 GHz kept the base AP values. For 5 GHz EHT160 the generator sets a 2.0 ms best-effort burst. The nl80211 conversion rounds this to 63 units, or 2,016 µs. Explicit 0 and 1.5 ms overrides survived generation. The tests also check the four ACM bits, WMM-disabled behavior and a restrictive regulatory rule. Live channel restrictions can further reduce TXOP.

## Driver changes and test controls

- On the checked r6 dual-HIF topology, the [mt76 patch](../../../firmware/tx8/912-w1700k-tx8-r6-wmm.patch) collapses six cleanup calls to two per TXFREE notification only when the BE and power-save queue pointers alias on every radio and the two upper bands share the same queue. The original walk remains for other layouts. Token parsing, completion accounting and DMA lifetime rules are unchanged.
- **`tx8_wmm_guard` defaults to off.** For a separately authorized r6 hardware comparison, the mt7996e load option is `tx8_wmm_guard=Y`. Ten watchdog ticks form a sample, nominally about one second. More than 200 completed non-BE host transmissions on that radio select a zero AP best-effort TXOP. At 200 or fewer the guard restores the most recent successfully configured value. A zero TXOP removes a burst allowance and still permits transmission. The driver never increases the requested value, changes the other three categories or edits beacon ACM bits.
- The host sees only its own TXFREE records. Hardware-only PPE traffic is absent from that sample. Gemtek also has other mode triggers whose inputs have no verified mt76 equivalent. This is a limited adaptation for measurement. It cannot establish a speed or latency improvement on a router.
- The guard uses the existing periodic worker. It snapshots current AP records during iteration and sends MCU updates after leaving the atomic iterator. It checks channel, width, BSS and radio state. It defers during channel switches and avoids stale settings after a channel change. Failed sends remain pending for the next eligible sample. Per-radio `tx8_wmmN` lines in `npu_state` report the last non-BE sample, requested limit, retry flag, successful updates and errors.
- [Driver controls](../../../tests/npu/tx8/triband/wmm.c) use the compiled patched functions with simulated kernel and MCU services. They cover queue remapping, disabled mode, threshold crossings, restoration after a configuration change, duplicate suppression, channel switching, radio reset, inactive links, stale BSS identity, allocation failure, send failure, recovery and the alias fallback.

Use a fresh export with **mt76 release 9** and the matching `w1700k_wmm=guard-v1` radio marker. The NPU CODE and DATA hashes are unchanged. The r6 manifest includes both radio patches. TX7 remains the default and r5 remains selectable.

## Final checks

Both clean replays of `f6c1c2a` started eight workers and passed 25 image groups, 60 loader cases, eight mutant rejections and 1,025 RRO resets apiece. The maximum of 3,415 mailbox requests remained 87,432,446 guest instructions. The r6 comparison reproduced all 6,338 prior simulated radio handoffs and rejected all 207 invalid forwarding cases. Its WMM driver harness recorded ten successful guard updates and both deliberately injected failures.

General discovery passed 715 tests. Four historical object-dependent cases were skipped. The ARM64 mt7996e object linked and contained the expected release marker and parameter. The isolated export verified 124 OpenWrt file hashes, 15 patched mt76 sources and both staged firmware payloads. A separate TX7 rebuild matched both original payloads.

## Reproduce

Use the two pinned local Git object stores and Linux prerequisites from the [r6 instructions](../2026-12-28-tx8-triband/REPORT.md#repeat-the-run) with Python assertions enabled. Run from a committed checkout. The extra hostapd comparison requires the selected source inputs described below.

```sh
python3 tests/npu/tx8/replay.py --revision r5
python3 tests/npu/tx8/replay.py --revision r6
PYTHONPATH=.local/npu-reset/python-lib python3 -m unittest discover -s tests -v
python3 tools/tx8_candidate.py --revision r6 --destination .build/tx8-r6-wmm
```

For the focused analysis use Ghidra 12.2, JDK 25 and a writable temporary parent with no hidden path components. No existing Ghidra project is required.

```sh
python3 tools/verify_gemtek_acm.py --ghidra-home "$GHIDRA_HOME" --scratch /tmp
```

For the hostapd comparison, point `OPENWRT` to the prepared r6 OpenWrt tree. Use hostapd `831364bf02710ad09c2f27d3efa92abeeb5634c0` with that tree's hostapd source overlay and 227 ordered patches, plus ucode `dfc64d41fd720163ac21d9feb9cb224d1a80fd75`. The script checks the exact input digests. Set `JOB` to the r6 replay directory printed above.

```sh
python3 tests/npu/tx8/triband/compare_wmm.py --openwrt "$OPENWRT" \
  --hostapd "$PATCHED_HOSTAPD" --ucode "$UCODE" --replay "$JOB/triband.json"
```

## Hardware acceptance

No full FIT was built or flashed. Follow the [per-band hardware protocol](../2026-12-28-tx8-triband/HARDWARE.md) with the current radio package. Compare the guard off and on with the same 5 GHz bulk download, then add voice and video traffic. Repeat with the other bands active and with MLO. Verify the actual priority mapping, capture beacon WMM parameters, log the per-radio counters and correlate them with hardware PPE hits. Record median throughput, loss, jitter and p95 loaded latency for each band over five runs. A reduction in cleanup calls or a guard state change alone cannot prove stock performance parity.
