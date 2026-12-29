# W1700K TX8 r6 · Three MLO radios and Wi-Fi egress counters

**December 29, 2026 · Offline candidate.** The driver can queue traffic for one client on all three radios while keeping the two transmit station IDs the firmware recognizes. Third-radio steering is **off by default**. The new Wi-Fi egress counters run in observation mode by default on the matched r6 pair. No board was connected or flashed. Concurrent radio requests in emulation leave actual overlap on air, throughput, and hardware flow attribution open.

[Results](CHECKS.json) · [Board test](BOARD.md) · [Matched build](../../../firmware/tx8-r6.json) · [Shipping repeat](TX7_REPEAT.json) · [Ghidra check](VerifyAir.java)

## Why a third station ID can hang the MCU

An MLO station can have three associated links. The radio setup message separately names a primary and a secondary station ID, also called WCIDs. The driver has to keep the two lists straight.

1. [MediaTek’s diagnosis](https://github.com/openwrt/mt76/commit/4efe882252d474520ab97903a6b168e70efe8bab) ties the `ERROR!! NO PAUSE...` busy loop and subsequent command timeout to an MLD ID outside that pair when the third link is in power save. The radio reports the transmitted ID in both transmit status (TXS) and token returns (TXFREE).
2. The pinned mt76 already remapped ordinary third-link IDs. It could still choose a replacement secondary after removal, or before the new link and key reached firmware. Odd traffic identifiers (TIDs) could therefore escape the remap. [The upstream fix](https://github.com/openwrt/mt76/commit/ad7f25333da9277555f6e8dea92edf3b24e680d9) explains this ordering failure. [The setup WCID change](https://github.com/openwrt/mt76/commit/1e9bb71de507b3cc86c9c6b38dda4ef8c122f33f) keeps sequence and packet-number state with the original station.
3. In Gemtek WXK001-05.00.30.82, `mt_wifi.ko` at text offset `0xaaf60` builds a station record containing three link entries and two transmit IDs. The `mtk_hwifi.ko` MAC TXD and HIF TXP builders at `0x6120` and `0x68a4` normally select the two peer pointers at `+0x20` and `+0x28` by TID parity. With the fixed-link input bit set, the builders can take the third peer directly. [The factory replay](../../../tests/npu/tx8/triband/mld_factory.py) exercised all six ordered pairs, 48 automatic cases and 48 fixed cases. The fixed cases show what can be encoded. They do not establish that stock enables this combination for a sleeping peer.

The public trailers mark all 12 normal WM/WA regions embedded in Gemtek’s `mt7990.ko` and all 18 WM/WA/DSP regions of the configured r6 MT7996 image set as encrypted. The replay records their hashes, dates and flags. The exact internal spin instruction and sleep-state machine remain unobserved. The exposed Airoha RV32 NPU is a separate processor.

## How the third-radio trial works

[Patch 915](../../../firmware/tx8/915-w1700k-mt76-link-lifetime.patch) adapts the upstream link lifetime, queue, power-save and statistics changes to the pinned tree. [Patch 916](../../../firmware/tx8/916-w1700k-tx8-air-link.patch) records the station pair from the acknowledged MCU setup. On an uncertain update only a previously named primary common to both configurations can remain available. On a failed initial setup the permitted pair is empty. A missing replacement leaves the surviving safe path available.

| Field or decision | r6 behavior |
| --- | --- |
| Normal scheduling | `tx8_tid_secondary=0xaa` prefers the secondary on odd TIDs, subject to identity, activity and power-save checks. |
| Trial selection | A nonzero `mt7996e` parameter `tx8_third_tids` selects eligible unicast AP data. Example `0x24` selects TIDs 2 and 5. It is a local preference without negotiated TID-to-link mapping. |
| Eligibility | Three distinct awake, connected, active radios, a secured client, the shared pairwise key on all links and two partner records reporting capacity for at least three simultaneous links. Reject NSTR, eMLSR/eMLMR capability, suspended links, channel switches, off-channel, reset, control, EAPOL and multicast frames. |
| Transmit identity | The MAC descriptor and HIF packet, packet-ID lookup and queue accounting retain the permitted WCID. HIF BSS follows that WCID. The requested PHY, queue, band, OMAC, WMM, fixed-link flag and host TXD describe the requested radio. The higher bands still share one hardware queue. |
| Trial feedback | Allow one trial at a time per MLD. Each ordered station-band and target-band combination needs its own tracked MPDU TXS. Require the same WCID, PID, TID, setup generation and requested band, a host status with a positive transmit count and no reported ACK, BA, PS, TXOP or BIP error. |
| Fallback | While pending, subsequent packets take the normal path. A missing report stays pending until a fresh setup. A contradictory report blocks the experiment for that peer. Link setup invalidates previous confirmations. A raced eligibility failure can reject the frame before publication. A failed trial PID allocation unwinds the token and mapping. |
| Static PPE routes | A unique active, firmware-named destination can bind. An ambiguous MLD address, a sleeping link or a third WCID cannot become a static route. The host scheduler can still request the third radio for eligible data. |

Two regressions emerged during compiled replay. A second WCID remap reassigned odd-TID status to the primary after scheduling. The new path uses the same identity through completion. An invalid `0xffffffff` NPU consumer index also caused cleanup to release five outstanding descriptors. Both rings now check read success and the submitted window under lock, including a legitimate wrap to zero. A consumer index says nothing about RF completion or permission to reclaim live DMA on reset.

## Wired-to-Wi-Fi and Wi-Fi-to-Wi-Fi accounting

Wi-Fi egress through CDM4 has no established wired QDMA counter bank. Generic selector-4 statistics stay disabled because enabling them changes forwarding behavior on this target. The new [RV32 observer](../../../firmware/npu/cdm4/) and [Ethernet driver](../../../firmware/tx8/9999-w1700k-zzzzz-cdm4-accounting.patch) leave the bound entry’s steering and accounting fields intact.

- Linux records the ingress class from the bind callback. The Ethernet receive path supplies wired ingress. `mt76_npu_check_ppe` supplies Wi-Fi ingress. Both routed flows and IP subflows of bridge rules are supported. A direct QDMA diagnostic claim takes precedence so a flow has one accounting source.
- Hart 2 normally enters `0x8400ec48` and services both receive rings through `0x84009da4`. Only the call at `0x84009eb6` is wrapped. A successful return from `0x8400f1ea` can add one packet and its handoff length. Failed calls, host-copy traffic and the recovery walk earn no credit. This measures successful NPU handoffs. Wi-Fi retries and over-the-air delivery are separate measurements.
- The modeled flow key is `MSG1[15:0]`. It matches the Ethernet RX and mt76 NPU masks and the [public EN7581 host descriptor](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/target/linux/airoha/files/include/global_inc/modules/npu/npu_host_adpt.h#L53). **A board must confirm CDM4 supplies this key for both directions.** Missing metadata cannot silently select flow zero. The worker also checks the unchanged metadata, WCID, output group, BSS, length and ownership before crediting a packet.
- The [shared layout](../../../firmware/tx8/airoha_tx8_cdm4.h) occupies `[0x3e904800, 0x3e905c28)`. The checked pair starts with a closed gate and no owners. Linux requires the matching header, clean table and successful readback. A sequence word protects 64-bit samples. A per-lease stamp and the current bound entry protect against stale reads and removal of a replacement. A stale packet already in the physical fabric when a hash is reused cannot be ruled out offline.
- There are **128 slots shared across both directions**, in 32 sets of four. A fifth collision within a set can run out of counters earlier. The affected flow continues forwarding. Missing samples are unavailable. A failed owner readback closes accounting. Backwards totals retire the affected slot.
- `airoha-eth` parameter `tx8_cdm4_accounting` selects 0 for off, 1 for observation or 2 for observation plus traffic-control (TC) deltas. Mode 1 is the default. Keep mode 2 for board-calibrated use. TC consumes each delta once and aggregates bridge children. Debugfs reads leave that baseline untouched. FlowSense shows active lease totals, which can fall as flows expire. Same-AP software relays, host fallback and unbound packets bypass these counters.

## Verification

| Check | Result |
| --- | --- |
| r5 and r6, each built twice | 26 image groups, 60 checked-loader cases and eight rejected mutants per revision. 339 setup exchanges and eight workers started. All 1,025 live RRO resets and 3,075 live journal comparisons passed per revision. |
| Mailbox model | 3,415 measured requests per revision, peak 87,432,446 instructions. The 500 ms deadline needs at least 174.865 MIPS before overhead. No wall-clock guarantee on silicon. |
| Persistent r6 tri-band replay | 6,326 requested and handed off across mixed scenes. 3,115 / 1,606 / 1,605 by band. 12,652 modeled GDMA copies. Both host queues reached 1,019 entries. |
| Peer and queue decisions | 12,288 preference cases, 8,192 TID/power cases, 65,536 eMLSR bitmaps, 816 status cases, 229 route refusal controls and 10,496,000 cursor positions across queue states. |
| ARM64 mt76 plus RV32 | 192 main packets, 24 trial/fallback packets and seven negative-case packets reached the simulated handoff. 12 eight-packet bursts had three radio requests outstanding together. 223 synthetic TXFREEs, 446 GDMA copies. One additional PID failure stopped before publication. Both TXFREE and TXS orderings passed. |
| ARM64 Ethernet, mt76 and RV32 | 384 combinations across ingress direction, L3/bridge, four IP entry types, three destinations, four table regions and two modes. 128 balanced claims and one overflow. Two-child expiry, rebinding, 64-bit carry, torn reads, access faults and failed handoffs exercised. The separate wired accounting test retained 434 modeled bindings. |
| Startup and interface | A copy of the released hart-2 context counted three injected arrivals and 2,704 bytes on the initialized rings. A two-row debugfs fixture plus BusyBox and the comparison tool recovered 32 / 38,400 and 48 / 43,200 packet/byte deltas with no cross-credit. |
| Cost | Four extra RV32 instructions when off. A representative unclaimed lookup used 48. A steady first-way match used 111. The 55 comparison cases preserved the baseline’s observable ring writes and radio descriptors. These instruction counts cannot predict line rate. |
| Repository and package checks | 728 tests passed, four skipped for missing historical objects. 142 staged file pins passed. Reapplying 229 hostapd and 171 wireless patches reproduced the compiled inputs. Six ARM64 object tags, the native hostapd feature, 12 station encoder cases and 171 ucode cases passed. Both TX7 rebuilds reproduced the shipping bytes. |

The [evidence](CHECKS.json) distinguishes the original driver builders, compiled driver extracts, Kbuild objects with modeled services, RV32 workers and synthetic register/descriptor inputs. The wireless MCU did not execute. No full OpenWrt FIT was produced or tested.

## Reproduce

Use [the pinned object stores and toolchain](../2026-12-28-tx8-triband/REPORT.md#repeat-the-run) with Node available for the FlowSense rendering check. Run from a clean repository root. Each replay prints its private results directory.

```sh
python3 tests/npu/tx8/replay.py --revision r5
python3 tests/npu/tx8/replay.py --revision r6
python3 -m unittest discover -s tests
python3 tools/tx8_candidate.py --revision r6 --destination .build/tx8-air
```

For the extra ARM64 tests, use the matched kernel and mt76 Kbuild directories with DWARF, Clang/LLD, pyelftools and Unicorn. Set `PAIR` to `.local/npu-pair` inside the r6 replay directory. `BASELINE` is a checked pair without the observer, such as that replay’s `.local/r5-control`. This run used the previous r6 pair for the old-firmware refusal test.

```sh
T=tests/npu/tx8/triband
python3 "$T/air_kernel.py" --mt76 "$MT76" --pair "$PAIR" --report .local/air.json
python3 "$T/cdm4_kernel.py" --kernel "$KERNEL" --mt76 "$MT76" --pair "$PAIR" --baseline "$BASELINE"
python3 "$T/g2_kernel.py" --kernel "$KERNEL"
sh "$T/mlo_wire.sh" "$HOSTAPD_SOURCE" "$BACKPORTS_SOURCE"
```

[VerifyAir.java](VerifyAir.java) runs as a read-only Ghidra 12.2 post-script. Use `factory` and `hif` for the two stock driver ELF files, `mt76` and `ethernet` for the two ARM64 replay ELFs, and `rv32` for raw CODE. For the ARM64 cases, link with the same `air_kernel.link` and `g2_kernel.link(..., ethernet=True)` helpers as the tests. The analysis copies omit DWARF and retain identical executable sections. For RV32 use `-loader BinaryLoader -loader-baseAddr 84000000 -processor RISCV:LE:32:default -noanalysis`. The script checks the image hash and uses the stock function extents and the two new ELF symbol sizes to separate tail calls. Decompiler warnings about overlapping global labels were checked against disassembly and execution. Successful decompilation alone cannot demonstrate radio behavior.
