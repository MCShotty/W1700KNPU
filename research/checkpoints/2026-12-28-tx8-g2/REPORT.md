# W1700K G2 accounting and QDMA v3

**December 28, 2026 · TX8 r6 · Offline candidate**

**G2 is ready for a controlled wired experiment only.** The selected Gemtek profile does initialize the counter hardware. Its software allocation and tagging paths leave the third family unavailable for ordinary per-flow use. We found no vendor statement about why this build selected that profile. The executable evidence explains why flipping a single feature flag is insufficient.

The [QDMA v3 overlay](../../../firmware/tx8/9999-w1700k-zzzz-qdma-accounting.patch) corrects the counter enable sequence and adds an opt-in, paired G2 probe. No change was made to the factory firmware, shipping TX7 selection, r6 RV32 payloads, mt76 release 10 or the adaptive WMM inputs. A full FIT, radio traffic, counter movement and line-rate performance remain unverified.

| Measurement class | Per bank | Both banks at balanced load | Used by Linux traffic control |
| --- | ---: | ---: | --- |
| Regular G0 and G1 | 91 | 182 | Eligible single-bank bindings |
| Additional G2 diagnostics | Up to 62 | Up to 124 | Never |
| Combined tags in the allocator test | 153 | 306 | Regular readings only |

The combined number measures **simultaneous directional tags in a model**. A two-way connection needs separate bindings. Direct Wi-Fi probes consume a regular slot on each bank. G2 cannot increase Wi-Fi coverage in this revision. Exhaustion leaves the flow eligible for forwarding. No measured packet-rate or bandwidth increase follows from the table size.

## Why the switch fails

The [G2 replay](../../../tests/npu/tx8/triband/g2.py) uses the same digest-pinned WXK001-05.00.30.82 factory image as the [Wi-Fi trace](../2026-12-28-tx8-wifi-accounting/REPORT.md). It executes the original ARM64 instructions inside Unicorn. HIR 0xe, packet buffers, populated resource tables, service calls and hardware register responses are modeled. No firmware or module was loaded onto a board.

1. **Hardware initialization and allocation have separate controls.** Both `qdma_dev_init` implementations call `qdma_dev_sdn_cntr_init`. In the factory LAN module the initializer starts at `0x30920`, and in WAN at `0x189b4`. Both request initialization of all three families, including a G2 clear-all request with sentinel index 127. Emulation intercepts those requests. The new Linux driver never clears the tables.
2. **The stock profile omits the extended resource path.** The kernel initializes the second word of `TCSUPPORT_DP_MVAL` to zero. Both QDMA allocators check bit 3 of that word. They return 127 for G2 even with an empty bitmap. This bit also affects meter allocation and WAN accounting. The controlled replay sets just that bit in guest memory.
3. **The forced allocator runs out at 64.** Requests 1–64 receive IDs 0–63. Request 65 returns the exhausted sentinel even with the upper 63 IDs free. The LAN scan reads offset `0x3078` at both `0x22714` and `0x22754`. WAN loads that same low word at `0x12bc4` and reuses it after subtracting 64 from the shift. The setters and clearers use the second bitmap at `0x3080` for upper indices. Both modules individually marked and released all 63 upper bits in the test. Releasing low ID 17 makes the scanner return 17 again.
4. **The flag alone yields no-count tags.** In `fe_core.ko`, the mode stores at `.text.unlikely+0x1dd4..0x1df8` initialize G2 to mode 5 in both directions. The linked test routes `hw_nat.ko` calls through the original frame-engine handlers for operations `0x63`, `0x53`, `0x54` and three calls to `0x52`. With the feature bit set, mode 5 still emits G2 value 127. The path can also replace G0/G1 and meter fields, so transplanting the flag would change other behavior.
5. **The forced table mode aliases IDs.** With interface mode 2 selected in the guest, the frame engine ORs the table ID with 64 and the PPE stores the result in bits 15–9 of the word at entry offset `0x40`. Its read dispatch requests the original index. For example, table IDs 1 and 65 both emit tag 65. ID 63 becomes 127. Across 127 modeled table inputs there were 64 distinct tags and 63 alias pairs. The test ran 512 linked entry updates covering IPv4 and IPv6. It cannot determine whether silicon counts the raw index, encoded tag, both or neither.

### What the public sources clarify

The related [Airoha SDK frame-engine Makefile](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/package/airoha/drivers/fe/src/Makefile#L7-L12) selects different object files for its extended account/meter implementation. The [legacy resource manager](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/package/airoha/drivers/fe/src/fe_resource_manage.c#L3096-L3158) shows the high-bit transform. The [PPE code](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/package/airoha/drivers/hw_nat/src/ra_nat_entry.c#L4492-L4536) couples group assignment and metering. The [EN7581 layout](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/package/airoha/drivers/hw_nat/src/foe_fdb_7581_64Byte.h#L599-L609) separates the seven-bit field, two meter fields and tunnel MTU.

This source revision differs from the W1700K binaries. Its [feature header](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/target/linux/airoha/files/include/linux/libcompileoption.h#L408-L410) places the related option at bit 2 and its [allocator](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/package/airoha/drivers/qdma/src/qdma/common/qdma_api.c#L7638-L7648) checks the second bitmap correctly. The Gemtek instruction trace determines the results above. The comparison supports a build-profile explanation. It does not establish when Gemtek learned about any defect.

## Correction to the earlier QDMA register interpretation

The previous driver treated the low bits at QDMA offset `0x800` as family enables. Both stock `qdmamgr` utilities describe them as `inc_drop_enable`. The executed factory initialization, the [EN7581 counter macros](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/package/airoha/drivers/qdma/src/qdma/common/qdma_dev_7581.h#L897-L907) and [initialization sequence](https://github.com/Yuzhii0718/openwrt21.02-airoha/blob/9bac24e6bed3ef1621ad257eb26cb48daf8352d6/package/airoha/drivers/qdma/src/qdma/common/qdma_dev.c#L4729-L4755) resolve the distinction. The older emulation modeled the earlier interpretation, so its positive counts did not establish hardware activation.

| Register | Meaning | TX8 r6 v3 behavior |
| --- | --- | --- |
| `0x800` bit 31 | Master counter enable | Set only on an available engine and verify readback. Release only when the observed configuration still matches. |
| `0x800` bit 3 | CPU receive counting | Stock sets this in a separate operation. TX8 leaves it unchanged and skips a bank with this policy already active. |
| `0x800` bits 0–2 | Include dropped packets by family | Preserve and skip affected families. Stop sampling a bank if its configuration changes. |
| `0x804` bit 31 | Destructive clear command | Never send. Read bytes and packets through the selector using family bits 18–17 and packet bit 16. |

No new host DMA address is exposed. The generic wireless statistics setup remains disabled. A bank already running at startup is left alone. An unreadable or changed bank can reduce the available capacity to zero. The software starts from a counter baseline and checks rollover, backwards movement and selector timeouts.

## Experimental controls and validation

The [candidate manifest](../../../firmware/tx8-r6.json) and image verifier now require the matching overlay and `w1700k_ppe=qdma-v3`. The settings below are load-time parameters of `airoha-eth`. They all default to off or zero.

- `tx8_ppe_counters=Y` opts into regular QDMA accounting.
- `tx8_g2_probes=1` allows one G2 pair per available bank. The budget is capped at 62 per bank. With normal ordering, the driver tries G2 only after regular IDs run out.
- `tx8_g2_first=Y` gives those budgeted probes priority so a single isolated flow can be tested without filling the bank. A probe replaces the ordinary measurement for that binding. The priority flag alone allocates no probes.

G2 covers unicast wired IPv4 and IPv6 bindings with an unused meter word, the default shaper and no tunnel, DPI or alternate steering. The driver excludes Wi-Fi ingress, CDM4, bridges and multicast from G2. It uses the same 80-byte flow entry shape as Linux. It sets the other two families to no-count, alters only the G2 bits of the meter word and never toggles the factory feature word. IDs 1–62 are paired with 65–126. The port reserves 0/64 for default traffic and 63/127 for the sentinel conflict.

The [snapshot script](../../../tools/tx8_counter_snapshot.sh) labels these rows `source=qdma-g2-probe`. The displayed ID is the programmed high tag. For tag 65, `observed=low` means index 1 moved and `observed=high` means index 65 moved. Both packets and bytes must advance relative to the original baseline. A silent pair remains pending. Movement on both sides, reset or uncertain removal quarantines the pair. Probe readouts are reported separately from regular bindings and CDM4 probes. They never enter TC or adaptive WMM.

Before any promotion, follow the [board prerequisites](../2026-12-28-tx8-triband/HARDWARE.md). On a verified build, compare accounting off, regular accounting and one prioritized G2 probe. Start a fresh routed wired flow on each bank in turn. Compare packet and byte deltas to an external capture over several frame sizes and idle periods. Test simultaneous unrelated flows, drops, binding reuse, a policy change and a rate-limited control. Confirm the same index convention on each bank and check CPU load, drops, goodput and latency. Stop if both candidates move, neither moves under known traffic, a counter follows the wrong flow, or forwarding or metering changes. A passing selector read alone supplies no packet-attribution evidence.

## Reproduce

Use the [r6 prerequisites](../2026-12-28-tx8-triband/REPORT.md) and a fresh export directory. The r6 replay reads the stock kernel and QDMA utilities from the public factory split already in the repository. No network download or router is required for the replay with the pinned object stores available.

```sh
python3 tests/npu/tx8/replay.py --revision r5
python3 tests/npu/tx8/replay.py --revision r6
python3 tools/tx8_candidate.py --revision r6 --destination .build/tx8-r6-g2
PYTHONPATH=.local/npu-reset/python-lib python3 -m unittest discover -s tests -v
```

For the [separate collector check](verify_snapshot.py) set `KERNEL` to Linux 6.18.64 with the exported Airoha series applied. It verifies four source pins, then compiles the driver helpers and actual debugfs formatting with the [modeled inputs](probe.c). The first command also reproduces the earlier mixed Wi-Fi control.

```sh
python3 research/checkpoints/2026-12-28-tx8-wifi-accounting/verify_mixed.py --kernel "$KERNEL"
python3 research/checkpoints/2026-12-28-tx8-g2/verify_snapshot.py --kernel "$KERNEL"
```

[Counter results](COUNTERS.json) and [build and replay evidence](CHECKS.json) include 1,016 G2 word reads and eight forced timeout paths in the factory code. The [driver tests](../../../tests/npu/tx8/triband/g2_cases.h) exercise all 16 low-nibble configuration combinations, simultaneous saturation, stale entries, resets, partial reads, alias conflicts, reuse and bank migration. The collector check presents one low, one high, one ambiguous and one silent G2 reading alongside a regular flow. TC receives only the four packets and 400 bytes from the regular flow, even after repeated reads.

The final replays used commit `40ad401`. Each revision rebuilt twice and passed 25 image groups, 60 loader cases and eight corrupted-image controls. Each reached eight ready workers and one start, then completed 1,025 RRO recovery sessions, 3,075 journal comparisons and 3,415 measured mailbox exchanges. The peak of 87,432,446 guest instructions leaves physical timing open. The r6 replay reproduced the earlier 6,338 modeled radio handoffs and 207 invalid lookup refusals. This traffic test is independent of the counter model.

The fresh r6 export verified 126 files. Reapplying the Linux 6.18.64 patches reproduced the compiled source files. ARM64 Ethernet, NPU and mt76 objects linked. Both v1 and v2 overlay substitutions failed verification as expected. The TX7 payloads matched the existing hashes and the hostapd comparison was unchanged. Discovery passed 719 tests with zero failures and four historical-object skips. No router was accessed.
