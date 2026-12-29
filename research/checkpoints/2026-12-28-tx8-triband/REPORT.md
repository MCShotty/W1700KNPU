# TX8 r6 — how Gemtek routes three bands over two queues

**December 28, 2026 · W1700K UBI · Opt-in, offline candidate**

Gemtek's option-5 transmit selector sends 2.4 GHz to group 0 and **5 and 6 GHz together to group 1**. The earlier V6.30 interpretation assigned 5 GHz to group 0. The factory code and table bytes contradict that interpretation. The high bands share a hardware path even in stock. Their simultaneous physical throughput remains an open question.

R6 corrects the host queue depths and register ownership, allows checked 5/6 GHz forwarding and tests per-link identity. The experimental [r5 build](../2026-12-28-tx8-live-rro/REPORT.md) remains available. TX7 is still the default.

[Factory and tri-band replay](TRIBAND.json) · [Startup, mailbox and RRO](ACTIVATION.json) · [TX and TXFREE](TRAFFIC.json) · [Build receipts](CHECKS.json) · [Ghidra evidence](GHIDRA.md) · [Hardware comparison](HARDWARE.md)

## What the factory code does

The [factory replay](../../../tests/npu/tx8/triband/factory.py) reassembles the three checked parts of WXK001-05.00.30.82. It verifies the complete image and eight module hashes, checks the active radio profiles and reads the boot setting `mt7990 option_type=5 rro_enable=Y intr_option_set=0`. The two ELF profile relocations lead to the primary and secondary WFDMA queue tables. The AN7581 option record is entry 5.

| Physical band | Queue mask | Host group | Downstream TX register | Radio descriptors |
| --- | ---: | ---: | ---: | ---: |
| 2.4 GHz, band 0 | 0x01 | 0 | 0xd4420, ring 18 | 512 |
| 5 GHz, band 1 | 0x06 | 1 | 0xd8450, ring 21 | 1,024 shared |
| 6 GHz, band 2 | 0x06 | 1 | 0xd8450, ring 21 | Same ring 21 |

1. Unicorn executed the AArch64 option writer loops with queue storage modeled from the actual ELF records. The primary TXD entries receive masks 1 and 0. The secondary entries receive 6 and 0. The entry named `band1 TXD` at 0xd4430 has a zero mask and fails the NPU allow check.
2. The bus callback scans the transports, tests `mask & (1 << band)` and checks the access category. The primary mask excludes 5 GHz. Mask 6 accepts both upper bands. All 51 lookups across bands 0–2 and traffic IDs 0–16 matched. Disconnecting the modeled secondary transport caused both upper bands to fail lookup.
3. The stock PCI helper translates mask 6 into selector 2. The TX caller converts selector 2 into group 1. In 18 TX metadata cases it packed the 11-bit station ID and the group bit separately, retained BSS and passed tag 0x7274 to the NAT hook boundary. These cases stop before execution of the external hook.
4. Both host-adapter queues use 208-byte entries and a 1,024-entry wrap. The [factory admission tests](../../../tests/test_tx8_factory.py) exercised 144 cases across both queues, including busy slots and the five-free-slot threshold. The downstream WFDMA queues use 16-byte descriptors and have their own independent depths.

This confirms the transmit selection logic under the recovered profile. It gives no evidence for an independent third transmit engine. The third radio's receive-page setup remains distinct. Wi-Fi firmware scheduling, live accelerator bindings and physical DMA service rates require hardware observation.

## What changed in r6

- The [mt76 patch](../../../firmware/tx8/911-w1700k-tx8-r6-triband.patch) selects the new layout on a W1700K UBI with MT7996, HIF2 and a checked provider. The host groups now publish to their corresponding radio register windows. The second host ring grows by 512 entries, or 106,496 descriptor bytes. The two upper bands continue sharing one queue and one queue lock. Ring 19 retains a prefetch index with no separate NPU TX ownership.
- The [RV32 startup gate](../../../firmware/npu/cold-ring-gate.c) validates the two 1,024-entry host spans and the dual-HIF address. Wrong depth, single-HIF geometry and an RX ring overlapping the newly added region blocked admission in the negative replays. The default build and r5 retain their original checks.
- R6 enables the shared PPE path for validated destinations. It checks the station, BSS, WCID ownership, active link, group, ring and device state. An ambiguous MLD destination, stale link or closed device returns to host forwarding. Link changes and removal block new lookups and clean old flow entries. Load-time `tx8_shared_ppe=N` restores the carrier's simultaneous-band bypass with `npu_bypass_5g_with_6g=Y` while retaining the r6 geometry.
- The `npu_state` debugfs file identifies the mode, per-band path lookups, queue occupancy, TX submissions, backpressure, failures, TXFREE returns and fallback counts. The two upper-band rows refer to the same queue. Hardware PPE hits need independent flow counters.
- [R6 pins](../../../firmware/tx8-r6.json) bind the patched mt76 inputs, package recipes, firmware and provider. The verifier checks the r6 tag in all three radio modules. Keep the entire matched set together.

## Emulation results

The [radio test](../../../tests/npu/tx8/triband/check.py) rebuilds the pinned carrier and mt76 inputs, compiles the actual forwarding functions with modeled kernel services, and compares the resulting path metadata. R5 bypassed 5 GHz in the independent simultaneous 5+6 GHz and tri-band cases. R6 returned matching group, WCID and BSS values for all 17 positive lookups across seven independent band combinations and two MLO cases. It refused 207 invalid lookups and separately exercised the carrier fallback control and flow cleanup.

**MLO qualification is conditional.** The harness can supply individual link addresses. The normal AP mac80211 lookup may supply only the MLD address or reject a destination before calling mt76. R6 declines an MLD address when multiple links are eligible. The tests do not demonstrate per-link hardware flow installation or simultaneous over-the-air MLO traffic.

The [persistent worker test](../../../tests/npu/tx8/triband/streams.py) runs the host publication and cleanup functions with injected TXP data, then executes the actual RV32 hart 3 and hart 2 routines in one guest per revision. It exercises 64–8,191-byte inputs, wrap, batches through 128, occupied slots, a stalled work stage, 7:1 demand in both directions on the shared queue and a burst of 1,024 offers to each group with service paused. Host cleanup is allowed only through the consumer cursor published by the RV32 guest.

| Observation | r5 | r6 |
| --- | ---: | ---: |
| Usable paused-burst slots, group 0 | 1,019 | 1,019 |
| Usable paused-burst slots, shared group 1 | 507 | 1,019 |
| Refused publications in the 2,048-offer burst | 522 | 10 |
| Total descriptors checked at the radio boundary, all schedules | 5,826 | 6,338 |
| Modeled 76-byte GDMA copies | 11,652 | 12,676 |

The difference of 512 handoffs comes entirely from extra burst capacity. Every admitted descriptor reached its expected radio slot with the expected metadata and a unique token. R6 checked 3,127, 1,606 and 1,605 handoffs on bands 0, 1 and 2. In the paced asymmetric runs the less frequently offered upper band progressed every eight service ticks as scheduled. The scheduler, GDMA responses and radio credits are modeled. The replay measures ordering and capacity. It cannot predict Mbps, RF fairness or the sustained benefit of bypass removal.

The independent TXFREE schedules do not retire the synthetic workload's DMA mappings. The checked-loader and startup suites remain separate from the injected data-plane exercises. Both revisions passed 25 image groups, 60 checked-loader cases, eight rejected mutants, 339 setup exchanges, all eight worker acknowledgments, 1,025 live RRO resets and 3,075 matching live journals. The 3,415 measured requests in each run peaked at 87,432,446 guest instructions. The physical 500 ms deadline and full OpenWrt FIT remain unverified.

## Repeat the run

Use the [r5 Linux toolchain prerequisites](../2026-12-28-tx8-live-rro/REPORT.md#reproduction-and-scope) plus GNU patch. The r6 replay reads local Git objects for carrier `e5a5b349ede66094990e7518f35c34cc86e1cad0` and mt76 `0936617dc529ff9da0385221d3fa6de732231177`. Supply existing checkout paths with `--carrier-git` and `--mt76-git` or populate the default paths once in a fresh checkout.

```sh
git init --bare .build/audit-openwrt
git -C .build/audit-openwrt fetch --depth=1 https://github.com/OpenWRT-fanboy/OpenW1700k.git e5a5b349ede66094990e7518f35c34cc86e1cad0
git init --bare .build/audit-mt76
git -C .build/audit-mt76 fetch --depth=1 https://github.com/openwrt/mt76.git 0936617dc529ff9da0385221d3fa6de732231177
```

Run from a committed checkout. Use a fresh export destination.

```sh
python3 tests/npu/tx8/replay.py --revision r5
python3 tests/npu/tx8/replay.py --revision r6
PYTHONPATH=.local/npu-reset/python-lib python3 -m unittest discover -s tests -v
python3 tools/tx8_candidate.py --revision r6 --destination .build/tx8-r6
```

The r6 job also builds a pinned r5 pair for the same workload. Its results are `activation.json`, `traffic.json` and `triband.json` in the printed job directory. Test outputs stay private until a reviewed checkpoint is recorded. The export selects mt76 release 8 and package `20261124_p4-r6`. There was no flash, radio operation or router access during this run.

## Build checks and remaining limits

[Build receipts](CHECKS.json) identify the tested source commit, the independent [r5 startup](R5-ACTIVATION.json) and [r5 traffic](R5-TRAFFIC.json) results, and the firmware hashes. The isolated OpenWrt export reproduced all 123 changed-file hashes and 14 patched radio source hashes. Both staged r6 payloads matched. A separate default TX7 rebuild matched its original CODE and DATA hashes.

The ARM64 object build used Linux 6.18.64 and Clang/LLD 21.1.8 with Airoha Ethernet, NPU and netfilter flow tables built as modules and Airoha flow statistics disabled. It used the selected Airoha driver and header series, plus the OpenWrt bitfield, netdevice and MediaTek WED headers. Radio compilation used mac80211 backports 7.2 with the carrier build and subsystem patches and both MT76 and MT7996 NPU options. The three linked radio objects all carry the r6 marker. The compiled station path imports flow-table cleanup. This was a targeted kernel object check. Packaging a complete OpenWrt image, verifying the final modules in its root filesystem and testing on a board remain outstanding.

General discovery passed 715 tests and skipped four cases that depend on historical kernel, provider or radio objects. No historical checkpoint was rewritten to accept the new result.
