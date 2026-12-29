# TX8 r6 Wi-Fi PPE accounting and counter capacity

**December 28, 2026 · Experimental QDMA v2 · Offline evidence**

The previous 61-slot ceiling came from assigning the first QDMA accounting family out of one global pool. The [new Ethernet driver](../../../firmware/tx8/9999-w1700k-zzzz-qdma-accounting.patch) can assign **91 directional bindings per bank**. With an even split between LAN and WAN the allocator reaches **182**. These limits apply to packet and byte measurement. A flow without a counter can still use hardware forwarding.

The board has yet to confirm how packets increment these groups. Routed Wi-Fi ingress has a wired destination and a corresponding QDMA bank. Direct Wi-Fi egress uses CDM4, whose path may bypass both banks. That direction has a separate debugfs experiment. Its readings stay out of Linux traffic-control statistics and adaptive WMM.

## What Gemtek does

The [factory replay](../../../tests/npu/tx8/triband/wifi_accounting.py) uses the pinned WXK001-05.00.30.82 image and the [factory module loader](../../../tests/npu/tx8/triband/factory.py). The wireless profile selects `NPU_EN=3`. The input kernel and modules are original ARM64 code executed in Unicorn. HIR 0xe, packet buffers, classification decisions, lookup table contents and register responses are modeled. The replay never loads the modules into Linux.

1. **Select the active features.** The compressed kernel starts at file offset `0x5674`. The replay checks both compressed and decompressed digests, runs `init_compileoption_val` at kernel offset `0x3f320` and resolves the feature words via relative symbol exports. `TCSUPPORT_NPU_MVAL` is `0x0d`. `TCSUPPORT_DP_MVAL` has low word `0x4665a361` and high word zero. The high word's bit 3 gates the seven-bit family. Both stock `find_first_unused_acnt_index` routines return the unavailable value 127 for that family, even with empty bitmaps.
2. **Program the Wi-Fi destination.** In `hw_nat.ko`, the selected branch of `PpeSetForcePortInfoOffload` at `0x421f4` dispatches the `0x7274` case to `PpeSetInfoBlk2` with PSE port 7. The relocations in `PpeTxHandler` identify the sequence of port setup, external interface setup, `ppeUpdateAcntInfo`, validation and bind. Tests execute the destination branch and the accounting call separately. Packet classification and association are preconditions.
3. **Apply accounting tags.** On this profile `ppeUpdateAcntInfo` takes the path at `0x3fe6c`. It extracts bits 6–11 and 12–16 from the packet metadata word at `skb+0x25c`. It packs those into IB2 bits 13–18 and 19–23. IB2 sits at entry offset `0x10` for IPv4 and `0x2c` for IPv6. A nonzero third mark left the extra accounting field at zero. All 91 usable single-family assignments plus six controls preserved the modeled station and BSS fields across four packet formats and three band fixtures.
4. **Read shared counters.** The `fe_core.ko` operation table points entry `0x5a` at `fe_api_get_flow_cnt`. The tested traffic-flow and WAN-interface lookup branches select an ID through direction-specific tables. Hook `0x12` belongs to LAN, `0x11` to WAN. Operation `0x7b` resolves to the QDMA counter reader in both modules. Several flows can carry the same mark. These paths provide group totals and give no evidence of an automatically allocated counter for every Wi-Fi five-tuple.
5. **Distinguish host injection.** The separate `qdma_bm_transmit_packet_wifi_fast_hook` sequences in both modules emit message word `0x7f4007ff`. Its low 11 bits disable both accounting IDs. Host-injected frames therefore cannot be treated as a positive control for a bound Wi-Fi flow.

## Capacity and attribution

| Family | Stock allocator range | Additional reservations | Available on each bank |
| --- | --- | --- | ---: |
| G0 | 0–62 | Host ID 0 and Linux default 31 | 61 |
| G1 | 0–30 | Default ID 0 | 30 |
| G2 | Feature disabled | Entire family excluded | 0 |

Each binding activates one family and sets the other to its all-ones disabled ID. Assigning both fields would increment two shared counters. Multiplying their ranges would produce labels without independent packet or byte totals. G0 and G1 use enable bits 0 and 1 at QDMA offset `0x800`. The read command uses bit 17 to select G1 and bit 16 to request packets. Both banks have their own selector and ownership records.

| Traffic direction | Slots used | What appears in debugfs |
| --- | --- | --- |
| Eligible wired unicast to wired | One on the destination bank | `path=wired source=qdma` |
| Wi-Fi into routed wired output | One on the destination bank | `path=wifi-in` with `source=qdma` after both packet and byte deltas advance |
| Wired into direct Wi-Fi output | One matching slot on **each** bank | `path=wifi-out source=qdma-probe` only while one bank alone shows packet and byte growth |
| Wi-Fi to Wi-Fi, multicast, bridge, insufficient slots or unsupported entry | None | `source=unavailable` |

For L LAN-only bindings, W WAN-only bindings and P paired downlink probes, the healthy-bank constraints are `L + P <= 91` and `W + P <= 91`. A two-direction wired connection typically takes two single-bank slots. A measured Wi-Fi uplink plus a paired downlink takes two slots on the uplink bank and one on the other. With all uplinks going to WAN, at most **45 such pairs** fit. Unavailable or retired slots reduce capacity further. The probe budget is a ceiling, with no slots set aside in advance.

The driver samples a baseline before publishing a tag and never clears a live counter. It checks the hash, transport, entry identity, steering and the bank before crediting traffic. Rolling hardware timestamps are excluded. Reads use a high/low/high sequence. An unacknowledged selector disables that bank. Counter regression, an uncertain removal or activity on both sides of a probe retires the affected slots. Changing a device's LAN/WAN role invalidates old plans. A migration with live or retired tags suppresses further accounting until a fresh initialization. The probe path never updates TC. A silent probe stays unavailable, with no invented zero or fallback estimate.

## Controls and board test

Use a fresh [r6 export](../../../firmware/tx8-r6.json) with the `w1700k_ppe=qdma-v2` marker. The image verifier rejects the previous `qdma-v1` driver. Keep mt76 release 10 and the same r6 RV32 payloads. The generic `CONFIG_NET_AIROHA_FLOW_STATS` path remains disabled for the [wireless firmware compatibility reason](../2026-12-28-tx8-counters/REPORT.md). WMM still uses the radio's per-class airtime and host completions. QDMA totals carry no access category.

All settings are load-time options for `airoha-eth` and default to off or zero. The options are cumulative.

| Setting | Purpose |
| --- | --- |
| `tx8_ppe_counters=Y` | Enable the independent QDMA pools on the W1700K |
| `tx8_wifi_counters=Y` | Also include routed Wi-Fi ingress |
| `tx8_cdm4_probes=1` | Also allow one direct Wi-Fi probe. Values above 91 are capped. |

After building and verifying a matched image, follow the [hardware protocol](../2026-12-28-tx8-triband/HARDWARE.md). The [read-only snapshot tool](../../../tools/tx8_counter_snapshot.sh) samples `ppe/accounting`, `ppe/bind` and radio `npu_state` without printing client addresses. The collector lists successful downlink probes separately. A slot number alone cannot identify a flow across rebinds.

1. Establish a baseline with accounting disabled. Enable wired measurement and use isolated, warmed-up routed UDP flows in each direction. Compare deltas to an external capture, including packet lengths and wire overhead. Keep earlier bindings alive while crossing 61 on one bank to exercise G1. Check the opposite bank for cross-crediting.
2. Add one Wi-Fi uplink on each radio in turn. Check the direction, ID and output bank against the wired capture. Repeat with simultaneous clients and MLO. Exercise teardown and reuse. Vary packet sizes and idle periods.
3. Allow one downlink probe. Use a single known destination, alternate load and silence, and compare to an external sender and receiver. Reject the attribution if it follows unrelated traffic, stays silent, moves on both banks or changes after a station or role transition. Expand the budget only after measuring this behavior on hardware.
4. Check service under pool pressure. Compare throughput, p95/p99 latency, CPU use and drops against the disabled baseline. Reading both banks costs additional MMIO operations. Avoid tight polling.

## Reproduce and interpret the checks

Use the [r6 toolchain and two pinned Git inputs](../2026-12-28-tx8-triband/REPORT.md) for the main replays. Use an unused export directory. The last command is a supplemental check against Linux 6.18.64 with the exported Airoha patches applied. Set `KERNEL` to that source directory. The checker verifies all four pinned Ethernet source hashes before compiling extracts.

```sh
python3 tests/npu/tx8/replay.py --revision r5
python3 tests/npu/tx8/replay.py --revision r6
python3 tools/tx8_candidate.py --revision r6 --destination .build/tx8-r6-qdma-v2
PYTHONPATH=.local/npu-reset/python-lib python3 -m unittest discover -s tests -v
python3 research/checkpoints/2026-12-28-tx8-wifi-accounting/verify_mixed.py --kernel "$KERNEL"
```

[Counter results](COUNTERS.json) and [build and replay checks](CHECKS.json) capture the evidence. The [mixed test](mixed.c) uses the [snapshot and TC extracts](verify_mixed.py) with simulated MMIO. It fills 90 routed Wi-Fi ingress bindings on each bank and one paired probe. The probe observes nine packets and 9,000 bytes on one side. Reading each ingress total twice still yields exactly 180 packets and 153,000 bytes in TC, excluding the probe. The snapshot shows 181 active bindings, 91 slots in each bank, two failed single-bank allocations and one budget rejection.

| Offline check | Result |
| --- | --- |
| Factory HIR 0xe destination and accounting sequences | 1,164 passing tag cases, including all 91 proposed assignments |
| Frame-engine dispatch | 76 directional lookups with synthetic table contents |
| Factory QDMA getters | 752 reads and 16 forced timeout paths across two banks |
| Selected driver with modeled registers | 182 single-bank bindings, including 94 Wi-Fi ingress, and 91 paired probes in a separate test |
| Safety checks | Stale tuple, changed radio destination, clock updates, rollover, reset, failed second baseline, dual movement, role migration and reuse |
| Candidate build | 126 exported files verified, selected Ethernet and radio sources matched, ARM64 driver objects linked and QDMA v1 rejected |
| r5 and r6, each | Two matching builds, 25 image groups, 60 loader cases, eight rejected mutants, eight ready workers, 3,415 mailbox calls, 1,025 recovery sessions and 3,075 journal comparisons |
| r6 tri-band replay | 3,127 / 1,606 / 1,605 handoffs on 2.4 / 5 / 6 GHz, 6,338 total, with 207 invalid lookups rejected |
| Discovery | 718 passed, four historical-object skips, zero failures |

The final replays used commit `a4f6081`. The simulated radio-credit and GDMA workload matched the prior run. Its handoff count is independent of the driver counter harness. The peak 87,432,446 RV32 instructions per mailbox request give an instruction budget check. Physical timing remains unmeasured. The TX7 comparison produced the shipping bytes and the hostapd comparison reproduced the existing access-category output. Four discovery tests depend on missing historical kernel or provider objects.

These results measure software capacity and behavior. There was no full FIT build, installation, real-client trial or line-rate test.
