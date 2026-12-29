# W1700K hardware flow defaults and Wi-Fi 7 multi-link operation

**Scope — TX8 r6, offline.** A new r6 installation requests hardware flow offload. The AP communicates a peer's simultaneous transmit and receive restrictions to the MT7996 and chooses the transmit link before locking the hardware queue. This work leaves shipping TX7, the r5 selection, both r6 RV32 payloads and saved router configurations unchanged. It has not been flashed or measured on a W1700K.

## Which features work in this build?

| Feature | What the code does | What still needs evidence |
| --- | --- | --- |
| STR and NSTR | Converts peer non-simultaneous link pairs into the MT7996 simultaneous-use mask. A restriction reported by one side disables the pair in both directions. | Actual overlap or exclusion of transmissions on the air. |
| eMLSR | Applies supported single-radio capabilities, validates the full set of enabled links and records mode changes after the radio command succeeds. A valid decrypted unicast reception can guide the next data queue selection. | Client transitions, padding, actual wake times and power draw. |
| eMLMR | The selected radio advertises eMLSR only. An eMLMR request is rejected without turning it into a single-radio disable request. | Firmware support for the multi-radio mode, including the additional MCS maps, scheduling and acknowledgements. |
| Traffic ID (TID) to link | The AP can prefer either of the two transmit station IDs per priority. Sleep and inactive-link checks take precedence. | Standards-based T2LM negotiation remains off. The firmware may transmit on a different link and there is no verified per-TID enforcement command for it. |
| Power save | Uses the existing per-station firmware sleep state, buffering and wake path. When only one usable station is awake, its queue is preferred. | No new multi-link TIM, coordinated TWT scheduling or NSTR status-update action support. |
| Shared MAC state | Keeps the existing mac80211/mt76 shared station, keys, sequence and block-ack state with separate per-link radio records. | Over-the-air reordering, key transitions and client interoperability. |

### Traffic paths

Three independent clients, one per band, can each use an eligible hardware forwarding entry. Group 0 serves 2.4 GHz on ring 18. Group 1 serves 5 and 6 GHz on ring 21. Their shared ring can limit aggregate throughput.

An MLO association can contain three links. The MT7996 firmware requires an outgoing station ID (WCID) belonging to its primary or secondary link. Sending a third WCID can make the radio stall in power save. The direct PPE lookup now enforces that same rule, along with the existing identity and queue checks. A shared client address with several possible destinations, a sleeping link and a switching eMLSR peer stay on the host forwarding path. Host-scheduled traffic can still use NPU transmit queues. An accepted queue submission does not demonstrate PPE acceleration or delivery.

The local `mt7996e` load parameter `tx8_tid_secondary` is an eight-bit preference mask. The default `0xaa` preserves the existing odd/even distribution when both links are usable. For example, `0xc0` would prefer the secondary station for TIDs 6 and 7. The secondary ID is chosen during association and does not mean a fixed frequency. This setting does not negotiate with the client. Existing eMLSR mode and available awake links take priority. The `tx8_mlo` line in `npu_state` reports scheduling decisions, actual redirects due to power save, successful or failed mode updates and restricted station records. These counts are neither throughput nor unique station totals.

## What changed in the firmware interface?

The factory WXK001-05.00.30.82 `mt_wifi.ko` builder `UniCmdStaRecEhtMld` at text offset `0xb11c0` initializes three masks to 7, clears prohibited pairs by physical band and copies EML capability bits. Tag `0x21` is 16 bytes long. Bytes 7 to 9 contain the three STR masks and bytes 10 to 11 contain little-endian EML capabilities. The earlier OpenWrt driver set every mask to 7 and left EML capabilities empty. The new driver filters the peer EML bits to the supported mode. The eMLSR operation command uses tag `0x29` and a physical-band mask. The link ID, radio index and WCID are separate namespaces.

The paired hostapd and wireless backports patches add a **private, version-specific nl80211 extension** on `ADD_LINK_STA`. The two built headers agree on attribute 383 and feature 84. Hostapd preserves both one-byte and two-byte partner masks, including during an add-link reconfiguration. It sends restrictions only with driver support. A failed restricted link add cannot silently turn into permission to use every link simultaneously. Ordinary unrestricted clients use the existing message. The kernel validates link IDs and records the mask before link activation. The r6 eMLSR update also avoids truncating 16-bit EML capabilities to eight bits and restores the prior value if the driver rejects the change.

Use the matched export as a unit. Do not install these individual packages over an older r6 or an unrelated kernel. The extra nl80211 values are private to these pins and must be reviewed on every rebase. mt76 release 11, mac80211 release 21, hostapd release 11 and firewall4 release 2 go together. The image verifier requires `w1700k_mlo=v1` in cfg80211, mac80211, mt76, mt76-connac-lib and mt7996e, the NSTR feature string in wpad and both defaults in the packaged firewall configuration. The Ethernet module retains QDMA v4. The archived 908–910 patches are outside this stack.

## Checks and reproduction

See [CHECKS.json](CHECKS.json) for the selected hashes and results. From a prepared checkout with the pinned local source stores, run

```sh
python3 tools/tx8_candidate.py --revision r6 --destination .build/tx8-r6-mlo-check
python3 tests/npu/tx8/replay.py --revision r6
python3 tests/npu/tx8/replay.py --revision r5
PYTHONPATH=.local/npu-reset/python-lib python3 -m unittest discover -s tests
```

The [triband harness](../../../tests/npu/tx8/triband/mlo.py) executes the stock ARM64 builder and its link-index helper in Unicorn. It supplies pre-parsed station records and models the station lookup, band service and logging state. The compiled r6 function extracts receive peer NSTR bits using link IDs 7, 2 and 12. All eight three-band pair combinations matched the five stock fields for the supported EML input. The C harness tests all eight TIDs against 256 preference masks and four sleep combinations. It also checks all 65,536 incoming link bitmaps and a failed mode change.

For an additional native station encoder test, use the patched hostapd and backports source directories with a host compiler, pkg-config and libnl-3 development files.

```sh
sh tests/npu/tx8/triband/mlo_wire.sh "$HOSTAPD_SOURCE" "$BACKPORTS_SOURCE"
```

All 12 encoding cases passed. The test passes the actual hostapd station builder into an in-memory libnl message. It verifies both headers, feature gating, an absent bitmap and both bitmap widths. It never opens a netlink socket.

Separate build checks reapplied 228 hostapd patches and 170 wireless build and subsystem patches. The changed files matched the compiled sources. Native hostapd with 802.11be and ubus built and passed its feature probe. ARM64 Kbuild linked cfg80211, mac80211, mt76, mt76-connac-lib and mt7996e objects. The Ethernet and netfilter objects compiled with the OpenWrt forwarding context backport. These are component builds. Full OpenWrt world, packaged modules, a verified FIT and a board boot remain outstanding.

Additional ARM64 tests linked the radio and PPE objects with modeled kernel services and hardware tables. They used injected RX descriptors, supplied station resolution, classified IPv4 or IPv6 TCP/UDP tuples, simulated table acknowledgements and both directions. Each of two runs retained 96 concurrent entries, read them back and removed them. Optional wired accounting was absent in one run and present in the other. An extra 576 scheduling cases exercised all six ordered primary/secondary choices. In 144 cases sleep changed the result. The command test intercepted the MCU transport, compared 32 combinations of EML and STR fields and rejected five invalid requests before submission.

The final repository suite had 724 passes, four skips for historical build inputs and no failures. The native ucode cases passed 25 enumeration, 24 membership, 90 SSID and 32 transaction checks. The firewall harness exercised separate three-AP and single-MLD device lists. The default flags requested hardware offload on both, and a modeled kernel refusal selected software. Both r5 and r6 started all eight workers in emulation and completed 1,025 RRO recovery cases.

The RV32 replay offered 6,326 descriptors across all scenarios. The previous 6,338 included 12 synthetic direct submissions on a third MLO WCID. The revised replay rejects that destination and omits those 12. It still exercises all three independent AP clients. This count reflects the changed workload. It cannot establish an FPS, latency or throughput difference.

## Test on a separately authorized board

1. Use a fresh matched r6 build and follow the [hardware protocol](../2026-12-28-tx8-triband/HARDWARE.md) for board identity, recovery, artifact verification and traffic generation. Existing SSIDs, network security and regulatory settings are preserved. Use a Wi-Fi 7 MLO AP in the existing LuCI MLO configuration with compatible clients. Changing a saved non-MLO SSID is a separate operator decision.
2. Verify both `firewall.@defaults[0].flow_offloading` and `firewall.@defaults[0].flow_offloading_hw` are 1. On upgrades, existing saved settings may take precedence. Hardware forwarding can bypass SQM/CAKE. Confirm actual participation of the Wi-Fi and routed interfaces with `nft list flowtable inet fw4 ft` and check for `flags offload`. Firewall4 falls back to software when the kernel rejects the hardware probe.
3. Run the [read-only snapshot script](../../../tools/tx8_counter_snapshot.sh) before and during load. Check provider, PPE, dual rings, shared PPE, per-band submissions and TXFREE. Match confirmed hardware bindings and hit evidence to each client's traffic. Only a client transfer can establish delivered speed.
4. Test STR, restricted-pair and eMLSR clients separately. Inspect `ubus call hostapd.<interface> get_clients` locally for `peer_eml_cap`, `peer_mld_cap`, `negotiated_ttlm` and per-link `nstr_partner_mask`. These are reported capabilities and constraints. Use time-aligned captures on participating channels to confirm actual overlap, power-save transitions and non-overlap of restricted pairs. Keep client identifiers private.
5. Repeat during link removal, rejoin, congestion, sleep and wake. Stop on incorrect delivery, stuck tokens, a queue or IRQ stall, or stale forwarding after a transition. Keep physical ownership and drain checks separate from simulated success.
