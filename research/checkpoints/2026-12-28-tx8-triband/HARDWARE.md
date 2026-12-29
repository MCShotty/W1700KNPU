# W1700K stock parity measurements

**Status — test procedure only.** The emulated handoffs in this checkpoint carry no throughput or radio timing measurement.

## Preconditions

1. Preserve the original flash contents and calibration data privately. Confirm serial recovery, the exact board identity, the verified FIT, the matched firmware pair and all kernel modules before any separately authorized board operation. Make the baseline measurements on factory firmware WXK001-05.00.30.82.
2. Log client model, driver, channel, channel width, negotiated rate, RSSI, MCS, spatial streams, channel occupancy, country, thermal state and CPU frequency. Use the same client placement, AP orientation, security and regulatory settings throughout. Use a quiet, repeatable channel plan and record any DFS events. Leave transmit power within its configured limits.
3. Connect a wired traffic generator with enough headroom for the aggregate offered load. Measure the wired path between two external endpoints first. Use multiple endpoints if necessary. Capture link speed and errors. Exclude runs where the server or Ethernet link is the bottleneck.
4. Compare stock, r5, r6 with normal shared forwarding, and r6 with the carrier fallback restored via the read-only module load option `tx8_shared_ppe=N` and default `npu_bypass_5g_with_6g=Y`. Keep the firewall and flow-offload settings fixed for the three experimental runs. Confirm the active candidate, provider, PPE and radio before measuring. Record routed and bridged traffic separately.

## Workload

Use one independent client per band. Test each band alone, each pair, and all three together. Then use an MLO client for 5+6 GHz and tri-band MLO. Confirm which links actually carry data. An association advertising three links alone gives no per-link traffic evidence. Add an independent 5 GHz client to each MLO case to test contention.

Use a separate server instance per client, for example ports 5201, 5202 and 5203 on the wired endpoint. Start the participating clients together. Use the same iperf3 version everywhere and save JSON for every trial.

```sh
# On the external wired server, repeat in separate terminals for the other ports.
iperf3 -s -p 5201

# On the client assigned port 5201, set SERVER to the wired endpoint address.
iperf3 -c "$SERVER" -p 5201 -P 4 -O 5 -t 60 -J > upload.json
iperf3 -c "$SERVER" -p 5201 -P 4 -O 5 -t 60 -R -J > download.json
iperf3 -c "$SERVER" -p 5201 -P 4 -O 5 -t 60 --bidir -J > bidirectional.json
```

Use new filenames for each client, scenario and repetition. Measure idle and loaded latency from each client. Run a separate paced UDP test at the same offered rate across builds for loss and jitter. Record per-link bytes from station statistics, per-client delivered goodput, CPU and softirq usage, retransmits, queue progress, PPE hits and hardware errors. Use a client capable of reporting per-link statistics for MLO or mark the per-link comparison unavailable.

## Instrumentation and acceptance

- Capture boot and kernel logs, including mailbox warnings for operations approaching 500 ms. Require genuine device MCU completion and continued RX IRQ and TXFREE progress. Collect before/after snapshots of the mt7996 `npu_state` debugfs file and the PPE flow table or counters. Verify `tx8_dual=1` and record `tx8_shared_ppe`.
- The `tx8_bandN` lines expose group, physical ring ID, queued entries, host depth, successful path lookups, submissions, blocked or failed submissions and observed TXFREE returns. Bands 1 and 2 share one queue. Count its occupancy only once. A path lookup is insufficient to establish an installed PPE flow or an on-air delivery. Correlate per-client traffic with actual offload counters.
- Repeat each scenario and direction five times. Report medians, ranges, per-band ratios to the matching stock medians, aggregate goodput, loaded p95 latency and loss. Use the same observation interval for all clients. A parity claim requires each participating band to reach its stock median without a repeatable latency or loss regression. Report shortfalls and run-to-run variability directly.
- Repeat with asymmetric saturation, station departure and rejoin, DELBA, link disable and restoration. Check that unrelated clients progress and obsolete bindings disappear. An ambiguous multi-link destination must fall back safely. Stop on a fault, repeated timeout, incorrect destination, queue stall, token leak or stale hardware entry. Do not recycle a retained block-ack ID, force readiness or infer DMA retirement from software counters.
