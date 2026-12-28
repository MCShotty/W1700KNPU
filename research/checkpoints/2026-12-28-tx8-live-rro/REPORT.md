# TX8 r5 mailbox latency and live RRO recovery

**December 28, 2026 · W1700K UBI · Offline only**

The [r5 candidate](../../../firmware/tx8.json) keeps the Linux **500 ms** mailbox deadline. TXDONE setup fell from 4.68 billion to 83.3 million RV32 instructions in emulation. The second INODE command is now the largest measured request at 87.4 million. All 1,025 reorder offload (RRO) session IDs completed one reset after admission opened. Hardware timing, real radio acknowledgments and client throughput remain unmeasured.

[Build and test receipts](CHECKS.json) · [Mailbox, startup, RRO and RX results](ACTIVATION.json) · [TX and TXFREE results](TRAFFIC.json) · [Earlier r4 results](../2026-12-28-tx8-first-start/REPORT.md)

## Where the 500 ms goes

The [instruction counter](../../../tests/npu/tx8/blocks.c) decodes the 16-bit and 32-bit instructions in each entered Unicorn translation block. It meters RV32 work between mailbox dispatch and return. The r5 run executes the guest RAM scans directly. It counts 339 setup exchanges, 3,075 live reset exchanges and one CLOSE. Separate PPE probes, fault injections and isolated traffic cases are outside those 3,415 requests.

| Setup sequence | Command | r4 guest instructions | r5 guest instructions | Reduction |
| ---: | --- | ---: | ---: | ---: |
| 320 | TX buffers, header 0x15, API 21 | 148,171,387 | 28,985,169 | 80.44% |
| 324 | TX buffers, header 0x17, API 21 | 299,059,510 | 60,565,000 | 79.75% |
| 327 | TXDONE, header 0x1a, API 1 | 4,683,684,274 | 83,305,184 | 98.22% |
| 332 | INODE, header 0x12, API 24 | — | 78,915,015 | — |
| 333 | INODE, header 0x17, API 24 | — | 87,432,446 | — |

The table uses the repeat r4 measurement. The first TXDONE observation counted 4,683,684,280 instructions, six more than the repeat. The long r4 command crosses multiple emulation time slices. Both counts give the same reduction to two decimal places.

The r4 runner switched to a host RAM scan helper at sequence 328. The table omits comparisons from there onward. The largest live NPU reset took 1,898,920 guest instructions.

**Timing depends on the rate at which the board actually executes this code.** Dividing 87,432,446 by 0.5 seconds gives a lower bound of 174.865 million guest instructions per second with zero overhead. The model excludes interrupt delivery, contention, memory latency beyond the assumed effective rate, scheduling and the Linux poll. It supplies neither retired hardware instructions nor cycle counts.

| Assumed effective rate | Peak guest work | Time left in 500 ms |
| ---: | ---: | ---: |
| 150 MIPS | 582.9 ms | 82.9 ms over |
| 200 MIPS | 437.2 ms | 62.8 ms |
| 250 MIPS | 349.7 ms | 150.3 ms |
| 400 MIPS | 218.6 ms | 281.4 ms |

The regression ceiling of 100 million instructions per command uses a hypothetical 250 MIPS for 400 ms. It is a software test budget. The actual W1700K execution rate and worst-case overhead are unknown.

### Firmware and Linux changes

- The [cold setup guard](../../../firmware/npu/tx8-guard.h) checks the current request, interrupt exclusion, admission state and identity during the bulk loops. TXDONE and TX buffer writes retain their ordered address, width, value and readback checks. Full descriptor and history scans run at transaction boundaries. Word comparisons apply only to aligned RAM snapshots. The [plan optimization](../../../firmware/tx8/tx-buffer-plan.patch) applies in a private RV32 build directory, preserving the original source pinned by the PCIe scan test.
- The replay observed 53,260 TX buffer publications, 25,606 TXDONE publications and 1,026 ICV stores. Corrupting a stored value before readback in a separate guest failed each path. The successful guest continued independently.
- The [candidate Linux patch](../../../firmware/tx8/9999-w1700k-zzz-live-rro.patch) lets checked control callers sleep while polling. The lock protects a waiting flag until the caller reacquires it for reply handling. An atomic PPE caller gets `-EBUSY` even if DONE appears before the original caller copies the reply. After timeout the buffer remains pending until DONE. Atomic PPE and legacy callers retain atomic polling.
- The modeled host tested replies at 0, 399,900, 400,000, 499,900, 500,000 and 500,100 µs with a competing writer. The last case checked timeout, blocked reuse, late DONE and a subsequent clean request. These are controlled poll results. Real scheduler and register timing can change when Linux observes DONE.

## Live reorder recovery

The earlier Linux lease counted RRO transactions and missed the 38 cold commands between the hardware ticket and first active reset. It also required an empty setup history. The new provider accounts for each checked reply under the session mutex and accepts the completed V3 setup shape. A reset probe before each of the 38 commands returned `-EAGAIN` without issuing a ticket or touching the mailbox. This is a provider test. The existing mt7996 worker retains failed operations and does not automatically retry them.

The [live handler](../../../firmware/npu/tx8-rro.c) checks first-epoch admission, all eight workers, the boot and session identity, the next sequence, generation, ticket and slot table. A reset can write only the 1,024 signature bytes at offset 7 in each 8-byte entry of its 8 KiB slot. MCU begin and completion use the same ticket. A failed MCU result or wrong table binding latches a fault.

The [test](../../../tests/npu/tx8/activation.py) compared 270 initial journal states against an independent host oracle. The [host harness](../../../tests/npu/tx8/control.py) then used the patched Linux C functions with modeled kernel services and mailbox transport. It issued the 38 cold commands and exercised IDs 0–1024, including the separately mapped last slot. All 3,075 subsequent host and RV32 journal comparisons matched. The write observer checked every signature address, width and value across the modeled 12 MiB region. All 1,025 stale retries were rejected. Thirteen invalid requests or states left the guest journal and payload unchanged. CLOSE entered epoch 2, kept all five drain counters at zero and refused a late reset.

The mt7996 binding still allows one reset per retained block-ack association. A modeled MCU completion advances the journal. It cannot establish safe reuse of that session ID, a DMA drain, reclamation of pending tokens or a warm restart.

## Reproduction and scope

Run on Linux with Python 3.12, Unicorn 2.1.4 including C headers, Capstone 5, pyelftools, Clang/LLD 21.1.8 with RV32 and AArch64 support, GCC with sanitizers, OpenSSL headers, Git, GNU Make, binutils, tar, device-tree-compiler, U-Boot tools and squashfs-tools. If installed locally, put the Python dependencies in `.local/npu-reset/python-lib`.

```sh
python3 tests/npu/tx8/replay.py
PYTHONPATH=.local/npu-reset/python-lib python3 -m unittest discover -s tests -v
python3 tools/tx8_candidate.py --destination .build/tx8-r5
```

The [runner](../../../tests/npu/tx8/replay.py) exports committed HEAD into a fresh directory under `.local`. It verifies public vendor inputs and the patched driver, builds the pair twice, runs 25 image checks and 60 checked-loader cases with sanitizers, rejects eight mutants, then runs activation and traffic tests. The traffic fixtures cover 32 RX selections, eight copies, 12 accepted TX cases, 12 backpressure cases and seven TXFREE cases. The general suite ran 716 tests, with 712 passes and four historical cases skipped for missing retained objects.

To repeat the r4 column, run the same replay command in a separate checkout of `3dfce5de63d7ed13cc5c9fcaa90034abd6b63404`. From the r5 checkout, pass the absolute path printed by that r4 run to [measure_r4.py](measure_r4.py). Use a trusted local replay directory, since the script imports its original runner. It checks the r4 driver, runner and payloads before counting the three commands.

Export to a fresh directory. The [exporter](../../../tools/tx8_candidate.py) selects version `r38728-merged-3e2654d3e6-tx8-r5` and package `20261124_p4-r5`. Use the matched provider, CODE, DATA and manifest together. The OpenWrt overlay, 122 changed-file hashes, version binding and staged package inputs were checked on the pinned carrier. A separate Linux 6.18.64 ARM64 kernel build compiled and linked the nine-member `airoha_npu.o`. The default TX7 lock and both TX7 firmware hashes were preserved.

## First hardware checks

1. Complete and verify the r5 OpenWrt build, FIT, modules, board identity, payloads and rollback path before an authorized flash. No full image was sealed or flashed in this run.
2. Capture kernel logs through repeated cold starts. Look for `NPU api … seq … op … poll … us` at 400 ms and on errors. Enable driver debug logging where available to collect faster replies. For this dual-HIF sequence, inspect API 1, sequence 327, operation 1 and sequences 332–333, operation 24. Measure the actual distribution and worst case under load. Rate-limited silence cannot establish a timing margin.
3. Verify the radio's own ready signal and host RX interrupts. Trigger DELBA during bidirectional client traffic, correlate NPU reset and device MCU completion, and check continued progress on unrelated sessions. Test delayed and failed replies with retention intact. Collect PPE flow hits, packet loss, latency and throughput on external endpoints. Serialized emulation with register storage and modeled MCU outcomes cannot establish physical concurrency or full NPU performance.
