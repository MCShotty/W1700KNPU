# TX8 first startup and packet-engine setup

**December 28, 2026 · Gemtek W1700K UBI · Offline development candidate**

The checked TX8 image accepts the Linux hardware NAT initialization command and reaches the native packet-worker start instruction in emulation. These results are specific to the [pinned TX8 CODE and DATA](../../../firmware/tx8.json). The default [TX7 source lock](../../../firmware/source-lock.json) is preserved for reproducibility and still has both limitations.

## Findings

| Check | TX7 baseline | TX8 result |
|---|---|---|
| Linux PPE SET, function 5, 28 bytes | Reply flags `0x2803`, Linux `-EINVAL` | `0x2807`, Linux success for init and deinit before discovery and after parking |
| Cold coordinator | All eight parked, no release | All eight acknowledged readiness, admission opened, native start word became 1 |
| Reorder buffer close | Retention only | Stop requested in epoch 2, old buffers retained, all five drain counters zero |
| Real client throughput | Unmeasured | Unmeasured |

[Activation results](ACTIVATION.json) · [Transmit and completion results](TRAFFIC.json) · [Build and test summary](CHECKS.json)

### Packet processing engine

The [mailbox transport](../../../tests/npu/bootstrap-v2-platform-emulation.c) accepts the Linux PPE message only on the pinned request buffer, with the exact wait flag and function. The [receiver](../../../firmware/npu/ppe-command.c) takes a private snapshot, checks the registered dispatcher and selected native handler, and calls the existing firmware initialization or shutdown routine. Each initialization issued 101 writes to modeled frame-engine registers. The harness ran the actual Linux command constructors and reply decoder with modeled kernel and register services. Thirteen invalid messages per phase were refused.

Only the current board's SET initialization and deinitialization shapes are enabled. The pinned kernel programs SRAM through the CPU and has `CONFIG_NET_AIROHA_FLOW_STATS` disabled. The receiver refuses arbitrary selectors and DMA payloads. The firmware return status alone cannot establish that a physical flow was installed.

### Cold start

The [ring gate](../../../firmware/npu/cold-ring-gate.c) requires the completed two-stage INODE setup, matching session and boot identities, live V3 reorder ownership, all eight parked workers, no deferred interrupts, and two equal observations of valid ring geometry. It checks for overlap with retained memory, publishes the ring addresses once, and lets the worker adapters refresh their own state. It waits for the last acknowledgment before arming and opening admission. The original instruction at `0x8400e38a` sets the start word. All seven secondary workers reached stock continuations.

The transition only applies to an independently contained, fresh epoch 1. It never fabricates drain evidence. Warm restart, existing storage reuse and physical reclamation remain disabled. A correlated RRO CLOSE requests a stop. The existing RRO reset handler still requires the parked state and can fault if called on an active session. No evidence here establishes safe active-session reconfiguration or hot reset.

### Startup cost and traffic

In the first INODE command the original store-by-store strategy performed 24,752 full table scans. TX8 performed 176, a **99.29% reduction in scans for that command**. The comparison uses the same software setup model with the functionally equivalent, host-executed RAM comparator after its first native reference pass. This measures validation work. It provides no Mbit/s or silicon cycle estimate. The clear runs under the existing lock, checks each of 1,026 fixed word addresses and its preimage and readback, and retains full predecessor checks at the boundaries and before every flag publication.

- The control model sent 339 setup exchanges. Linux C and AArch64 control helpers handled initial discovery and parking. Later commands used the dual-HIF request model and a host C journal oracle. All 270 RRO journal comparisons matched. This was not a complete Linux boot.
- Eight negative guest copies tested incomplete setup, missing or corrupt state, deferred IRQ, overlap, invalid depth and stale identity. The coordinator also stayed closed with the last worker acknowledgment withheld. A separate copy corrupted the second ICV word between its native store and readback. The firmware latched a fault and kept admission closed.
- Isolated receive tests covered 32 ring selections, including 16 congested cases, and eight ordered copies on both rings with wraparound and early device completion.
- Two transmit lanes accepted 12 descriptor cases spanning 64–8,191 bytes and preserved the pending entries under 12 busy conditions. Seven separate TXFREE cases covered retries, retention, token boundaries and delayed completion. These tests used modeled GDMA and synthetic packets. They did not transmit over the air.

## Reproduce from the repository root

Run on native Linux with Python 3.12, Unicorn 2.1.4, Capstone 5, pyelftools, Clang/LLD 21.1.8 with RISC-V and AArch64 targets, GCC with sanitizer support, OpenSSL headers, Git, GNU Make, binutils, tar, device-tree-compiler, U-Boot tools and squashfs-tools. The Python dependencies can also live in `.local/npu-reset/python-lib`.

```sh
python3 tests/npu/tx8/replay.py
```

The [runner](../../../tests/npu/tx8/replay.py) exports committed HEAD into a fresh `.local/tx8-replay-*` directory. It checks the original vendor inputs extracted from the public archive, verifies both reconstructed Linux input files, builds the pair twice, exercises the checked loader and runs the guest. The historical bootstrap DTB is a harness fixture. The raw guest uses the newly provisioned Linux loader output. See [source provenance](../../../tests/npu/tx8/fixtures/SOURCES.md). Results and build intermediates stay in the new directory.

To prepare an isolated source tree for the normal OpenWrt build pipeline, use the following command.

```sh
python3 tools/tx8_candidate.py
```

This exports `.build/tx8-candidate` with its own source lock, revision `r38728-merged-3e2654d3e6-tx8`, versioned package `20261124_p4-r4` and configuration. Run the ordinary preparation, build and verification tools from that directory. Use a fresh path via `--destination` for a repeat export. The standalone `tools/build_npu_pair.py --tx8` option also builds the raw pair when the pinned vendor inputs are available. Never combine its output with a TX7 manifest or staged package.

## Before hardware acceptance

1. Measure setup latency against the Linux driver's 500 ms mailbox deadline, especially the TXDONE descriptor setup and the two INODE commands. The emulator allows longer execution and supplies no cycle-accurate timing. Confirm the real radio-ready transition, receive interrupts and continued packet progress with actual DMA.
2. Verify a complete FIT, all five kernel modules, package selection, rollback path and boot identity. The prepared-tree version checks and staged firmware files were verified separately from a board image. No full candidate FIT was sealed or flashed.
3. Test PPE flow installation, counters and teardown, active RRO session changes, lost completions, and safe recovery across all engines. Keep physical reclamation disabled until independent retirement evidence is available.
4. For speed comparisons use the same clients, cabling and radio conditions as stock. Put traffic generators on separate endpoints and test both directions through the router. Record sustained throughput, loss, latency under load, CPU, flow-table hits, queue progress and interrupts. Test routed WAN–LAN, each Wi-Fi band, simultaneous 5 + 6 GHz and MLO separately. Verify firewall offload configuration explicitly. The carrier's concurrent-band 5 GHz bypass is unchanged.
