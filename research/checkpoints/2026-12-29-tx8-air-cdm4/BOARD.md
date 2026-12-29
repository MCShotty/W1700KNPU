# Board acceptance for the r6 Wi-Fi changes

**Status on December 29, 2026 — pending.** Follow the [existing hardware protocol](../2026-12-28-tx8-triband/HARDWARE.md) for board identity, artifact verification, rollback, comparable loads and stop conditions. The current [report](REPORT.md) contains offline results only.

## Start with a matched build

Use a fresh TX8 r6 export. Older r6 builds can have the same version string and different firmware. The [selection file](../../../firmware/tx8-r6.json) pins both payloads. The shipping default remains TX7.

| Component | Expected in this candidate |
| --- | --- |
| mt76 and mt7996e | mt76 release 12 with `w1700k_mlo=v2` |
| mac80211 and cfg80211 | mac80211 release 22 with `w1700k_mlo=v2` |
| wpad | hostapd release 12 with `w1700k-nstr-v2` |
| Firewall and FlowSense | firewall4 release 2 and FlowSense release 6 |
| Ethernet module | `w1700k_ppe=qdma-v5` |
| Checked RV32 | CODE `bdb21881…`, DATA `c085f36a…`, 174 hooks |

Run the initial baseline with third-radio steering off and CDM4 observation on. Confirm the installed provider, PPE, NPU rings, station state, selected firewall settings and actual offload hits. Saved firewall configurations can override fresh defaults. Keep generic NPU statistics, direct G2, paired CDM4 probes and adaptive WMM off during initial calibration. The module parameters below are load-time settings. Avoid live module removal or queue resets during these tests.

## Can one client transmit on all three links?

Use one client that explicitly supports at least three simultaneous links on this AP. Record the BSSID, channel and MLD link ID for each band locally. Compare clean captures with the normal scheduler first. Keep other clients quiet. No transmit-power or regulatory changes are needed.

1. In a separate experimental boot, supply `tx8_third_tids=0x24` to `mt7996e`. Leave `tx8_tid_secondary=0xaa`. TIDs 0, 4 and 6 prefer the primary. TIDs 1, 3 and 7 prefer the secondary. TIDs 2 and 5 can request the third radio. Verify the actual QoS TIDs on a capture. Application DSCP values alone cannot establish which TID mac80211 chose.
2. Use AP-to-client unicast data on the host TXQ path. A bound static PPE flow cannot follow a per-packet link choice. Start with one trial TID, then the other, then run trial and normal TIDs together. Take samples of `/sys/kernel/debug/ieee80211/phy*/mt76/npu_state` with the [snapshot script](../../../tools/tx8_counter_snapshot.sh). Keep repeated views of a shared radio device separate.
3. Check `tx8_air` and `tx8_probe0` through `tx8_probe2`. `prepared` counts requested descriptors. `trials` counts initial tracked requests. `confirmed` counts accepted first replies. `matched` includes later matching tracked statuses. `wrong_band`, `failed` and `stale` expose contrary or unusable results. A missing reply can leave a trial pending. TXFREE counts and a growing `prepared` value cannot establish transmission on the requested channel.
4. Use synchronized, independent captures of 2.4, 5 and 6 GHz. Correlate AP transmitter addresses, client link addresses, packet sequences, TIDs, acknowledgments and actual transmission intervals. Require overlapping downlink airtime on all three channels for the same MLD, allowing for measurement uncertainty. A sum of three throughput results or counters from one polling interval is insufficient.
5. Repeat across sleep and wake, link loss and rejoin, rekey, channel switch and queue pressure. Verify a two-link peer, NSTR peer and eMLSR peer stay on the supported path. Stop on an MCU timeout, `NO PAUSE`, stale IDs, anomalous replays, failed delivery or stuck queues. Return to `tx8_third_tids=0` for the control run.

## Do both egress directions count the right packets?

Use `tx8_cdm4_accounting=1` on `airoha-eth`. The `ppe/accounting` line must read `cdm4=active mode=1`. Mode 0 disables counting. Mode 2 also feeds TC and should wait for successful hardware calibration. The observer measures accepted NPU handoffs. Radio retry counts, successful receptions and application payload bytes are different quantities.

Test wired-to-Wi-Fi and Wi-Fi-to-Wi-Fi independently, with routed and bridged traffic. For Wi-Fi ingress use two distinct stations and verify that a PPE binding exists. Same-AP relays can bypass the PPE entirely. Test both high bands sharing group 1, both directions of a station pair, at least two packet lengths, IPv4 and IPv6. Keep an idle bound flow as a control. Reuse the same destination with separate tuples to detect wrong attribution.

1. Warm up the measured and idle flows until both have `source=npu-cdm4`. Use FlowSense to identify the target hash locally. Do not share raw debugfs entries, which contain client addresses. The five-digit `ppe_slot` in the redacted output is the hexadecimal flow hash. The smaller `slot` and `lease` identify the active counter.
2. On the board, save the output of `sh tx8_counter_snapshot.sh` before the burst, then again once the queues settle. Keep both samples within the same boot and binding lifetime. Obtain packet and byte expectations independently, including the actual frame length presented to the NPU. A byte total from a socket benchmark is insufficient.
3. On the workstation, compare the two saved samples. For example, the following checks a burst of 32 handoffs of 1,200 bytes each. Substitute the actual target, counts and filenames. Use `--direction wifi-to-wifi` for the relay case.

```sh
python3 tools/tx8_wifi_delta.py before.txt after.txt \
  --flow 00001 --direction wired-to-wifi --packets 32 --bytes 38400
```

The tool requires a stable binding set, stable slot ownership, valid measurements and no additional handoffs. An unrelated flow advancing or a changing diagnostic counter invalidates the interval. Rerun under quieter conditions if needed. If the expected flow stays unavailable or unmatched, inspect the frame engine’s CDM4 MSG1 field and radio route before trusting totals. Keep mode 2 disabled while the metadata contract is uncertain.

4. Repeat after expiry and rebinding with new baseline samples. Confirm old totals never transfer to another flow. Compare mode 0 and mode 1 for throughput, latency and drops at the same offered load. Only after attribution is established, check mode 2 for exact TC deltas, two-child bridge aggregation and unchanged results when FlowSense is open.
