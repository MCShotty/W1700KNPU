# TX8 r6 · Seven-bit G2 accounting

**QDMA v4 · December 28, 2026 · Experimental, default off**

The [OpenWrt Ethernet driver](../../../firmware/tx8/9999-w1700k-zzzz-qdma-accounting.patch) now allocates and reads direct G2 IDs. An operator can request the check independently on LAN and WAN. Each bank must demonstrate agreement with its ordinary counters before G2 can supply standalone traffic-control (TC) statistics. The original Gemtek binaries, production TX7 selection, r6 RV32 pair, mt76 release 10 and WMM inputs are unchanged.

**The ARM64 replay reached 434 simultaneous directional bindings with modeled registers.** This is a software capacity test. No physical counter, throughput or latency result was collected. A flow lacking accounting can still be hardware-forwarded.

| Configuration | Per available bank | Two balanced banks |
| --- | ---: | ---: |
| Ordinary G0/G1 | 91 | 182 |
| Additional direct G2 after checks and release of check IDs | 126 | 252 |
| Combined direct-mode ceiling | 217 | 434 |
| Alternative paired diagnostics | 62 diagnostic pairs | 124 diagnostic pairs |

The paired and direct G2 rows cannot be added together. While all five comparison flows remain live, eight G2 slots are reserved per bank, leaving 118 standalone G2 slots. Only confirmed releases return those slots to circulation. G2 is restricted to eligible unmetered wired unicast traffic. Routed Wi-Fi ingress still uses G0/G1. Direct Wi-Fi egress probes remain separate. A two-way connection may use more than one binding.

## Fixes

The [factory regression](../2026-12-28-tx8-g2/REPORT.md) reproduces the failures in the original code. The fixes live in the independent Linux host implementation.

| Failure | Replacement and check |
| --- | --- |
| The factory search rereads the lower bitmap after 64 allocations. | Each bank holds two 64-bit occupancy words. Both search and release select the word by `id >> 6` and the bit by `id & 63`. The driver reserves ID 0 for untagged/default traffic and 127 as the no-count sentinel. IDs 1–126 include both 63 and 64. |
| Changing a feature bit leaves the frame engine in mode 5, which emits 127. | The candidate selects a direct mode explicitly and programs the G2 field when installing a binding. It never changes Gemtek's global feature word or swaps in a different rate-control implementation. |
| In Gemtek's alternate mode, IDs 1 and 65 both produce tag 65. | The exact ID is written to bits 15–9 of the entry word at offset `0x40`, read back and used as the family-2 selector. Bit 7 of the software key identifies G2. Bit 6 belongs to the ID. Both directions use the same mapping. |

The public Airoha SDK offers a useful comparison. Its [alternate FE lookup](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/package/airoha/drivers/fe/src/fe_account_meter_api.c#L452-L499) returns the selected table ID. The [G2 assignment](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/package/airoha/drivers/fe/src/fe_account_meter_api.c#L995-L1046) and [normal read dispatch](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/package/airoha/drivers/fe/src/fe_account_meter_api.c#L1398-L1416) both use that lookup. The SDK revision differs from the selected Gemtek firmware. Only silicon testing can confirm the counter mapping on this board.

## How a bank qualifies

1. The existing controls for the W1700K, the available counter engine, CPU RX, dropped-packet policy and bank ownership still apply. A bank needs G2 and at least one usable ordinary family. The driver skips pre-existing counter owners and never issues table clears.
2. On new eligible wired flows, keep the ordinary G0/G1 binding and add a comparison tag from **1, 66, 63, 64, 126**. Reserve the potential bit-6 aliases 65, 2 and 62 as quiet controls. Neither 0 nor 127 is sampled. The checks use the default shaper and an empty meter word. They exclude tunnels, DPI, existing metering, bridge and radio traffic.
3. Bracket each G2 reading with two ordinary reads. If traffic moves during the interval, defer comparison. Require two distinct, nonempty matching cumulative packet and byte deltas at every tag. Repeated reads of one snapshot cannot pass. The extra readings never add to the ordinary TC total.
4. Only a bank that passes all five checks can use the remaining G2 pool. Standalone G2 entries disable G0/G1 on that binding. Debugfs snapshots do not consume the TC delta. G2 statistics never drive WMM.
5. A counter mismatch, unexpected companion movement, lost tag or reset stops direct accounting for the affected bank. A configuration change or selector timeout can also disable ordinary measurement there because the command port is shared. Reconfiguration invalidates previous checks. Uncertain releases quarantine the relevant IDs. A binding number protects a reused tuple, hash and counter from a delayed old callback.

This check detects the reproduced failures. Five sampled tags cannot rule out every hardware-specific exception. Physical validation is still required before changing the defaults.

## Hardware validation

Follow the [board and recovery prerequisites](../2026-12-28-tx8-triband/HARDWARE.md) before a separately authorized trial. Use a fresh [matched r6 export](../../../firmware/tx8-r6.json) with `w1700k_ppe=qdma-v4`. The options below are **load-time parameters on airoha-eth**. The test session never accessed a router.

| Option | Default | Meaning |
| --- | --- | --- |
| `tx8_ppe_counters` | `N` | Master opt-in for this QDMA backend |
| `tx8_g2_direct` | `0` | Request checks on LAN with 1, WAN with 2 or both with 3 |
| `tx8_g2_first` | `N` | After qualification, try G2 before ordinary slots. Useful for isolated low-load tests. Also controls probe priority in paired mode. |
| `tx8_g2_probes` | `0` | Legacy diagnostic pairs. Leave at zero in direct mode. A conflicting request disables G2. |

Start with ordinary accounting only. Confirm that G0/G1 agree with external captures and exclude drops. Then test one bank at a time, for example `tx8_ppe_counters=Y tx8_g2_direct=1 tx8_g2_first=Y` for the LAN-output trial. Keep unrelated experimental probes off. No module reload or power cycle is performed by the collector.

- Establish five fresh routed wired flows with the target egress. Warm each until it binds. Send two distinct traffic bursts per binding, with a quiet interval and a [counter snapshot](../../../tools/tx8_counter_snapshot.sh) after each burst. The regular rows show `g2_check` while they are references. Check `g2_bank`, `state`, `reason`, `tests`, `reserved` and `capacity`. The masks follow the five tags in the order above, least significant bit first.
- Require `state=ready` and `tests=5 required=5`. A busy or quiet flow can take longer. Let the references expire cleanly before testing the full range. Create **new** flows after qualification. Existing regular bindings keep their original assignment. Without `tx8_g2_first`, G2 is used after ordinary slots fill.
- Verify `source=qdma-g2` and `observed=direct` on each measured row. Compare different packet lengths, idle and busy periods, IDs 1 and 65 simultaneously, 63/64, ID 126, removal/reuse and pool exhaustion. The summary's `g2_direct` is a subset of `qdma_measured`. A diagnostic `source=qdma-g2-probe` is excluded from that total.
- Repeat on WAN and then both banks. Verify that rate-limited flows keep their policy, drops stay excluded and unrelated traffic stays isolated. Measure CPU, goodput and latency relative to the disabled baseline. Stop the experiment on misattribution or forwarding regressions. A failed bank has no force-ready override.

## Reproduction and evidence

The first command runs the [standalone host test](../../../tests/npu/tx8/triband/counter_driver.py) using GCC, ASan and UBSan. It compiles the pinned driver helpers with simulated registers. The full replays also need the [r6 toolchain and source inputs](../2026-12-28-tx8-triband/REPORT.md).

```sh
python3 tests/npu/tx8/triband/counter_driver.py
python3 tests/npu/tx8/replay.py --revision r5
python3 tests/npu/tx8/replay.py --revision r6
PYTHONPATH=.local/npu-reset/python-lib python3 -m unittest discover -s tests -v
python3 tools/tx8_candidate.py --revision r6 --destination .build/tx8-r6-g2-direct
```

The [ARM64 object test](../../../tests/npu/tx8/triband/g2_kernel.py) additionally needs the prepared Linux 6.18.64 kernel tree, compiled with debug information and Clang/LLD 21.1.8, plus pyelftools and Unicorn. Use `KERNEL` for that directory. Build the Airoha Ethernet, NPU and netfilter flow-table objects with generic Airoha statistics disabled. The scripts check source pins before testing. The kernel replay uses DWARF structure offsets, links the PPE object in a temporary directory and models only the external services it reaches. The [collector test](verify_snapshot.py) compiles the selected snapshot, status and formatting functions. It covers direct mode and the earlier paired fixture with its storage type and software key adapted for v4.

```sh
python3 tests/npu/tx8/triband/g2_kernel.py --kernel "$KERNEL"
python3 research/checkpoints/2026-12-28-tx8-g2-direct/verify_snapshot.py --kernel "$KERNEL"
```

- [ARM64.json](ARM64.json) records insertion, sampling and removal in the actual ARM64 PPE object, including both SRAM banks and DRAM slots. The fixture supplies classified entries and flow-table rules. Hardware registers, SRAM responses, scheduling and external kernel services are modeled. The test injects lost acknowledgments, a stale removal after ID reuse, stripped tags and aliased registers.
- [COUNTERS.json](COUNTERS.json) separates the unchanged factory controls, the 306-tag paired diagnostic run and the 434-binding direct-mode run. [The direct cases](../../../tests/npu/tx8/triband/g2_direct_cases.h) exercise all 252 added IDs simultaneously, then free and reallocate each one with distinct baselines. The normal paths are checked for exactly-once TC deltas.
- [SNAPSHOTS.json](SNAPSHOTS.json) shows a modeled LAN bank accepting direct IDs 1, 65 and 126 while the WAN bank detects an alias. The only WAN credit is the reference flow's ordinary counter. The example emits five selected rows from a larger pool.
- [CHECKS.json](CHECKS.json) records the two builds per firmware revision, startup, loader, traffic, tri-band and recovery tests, the staged payloads, linked ARM64 object hashes, discovery and the older mixed Wi-Fi control. No complete FIT was built or tested on a physical device.

## Final results

The tested driver and test sources are at `7f1247c`. R5 and r6 each produced two identical builds, passed 25 image groups and 60 loader cases, rejected eight damaged loaders and reached eight ready workers with one start. Each completed 3,415 timed mailbox exchanges, 1,025 RRO recovery sessions and 3,075 journal comparisons. The peak of 87,432,446 guest instructions is an instruction count. Physical timing remains open.

R6 matched the prior 6,338 simulated handoffs across three bands and rejected 207 invalid lookups. This workload and the G2 tests use separate harnesses. The fresh export verified 126 files. The image verifier rejected v1, v2 and v3 Ethernet overlay substitutions. The TX7 rebuild matched the shipping payloads and the hostapd comparison reproduced the previous access-category output. Test discovery passed 721 tests with no failures and four skips for unavailable historical kernel or provider objects.
