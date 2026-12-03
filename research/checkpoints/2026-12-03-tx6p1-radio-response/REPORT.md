# TX6p1: native radio response processing and ROM patch publication

Selected firmware remains `r38728-merged-3e2654d3e6-tx6p1`, lock
`b9765e92`. No driver, kernel or NPU firmware was changed for this replay.
[Qualified runs](EVIDENCE.json). Each begins at reset with the same 23
real NPU exchanges as the [PCI/DMA checkpoint](../2026-12-03-tx6-pci-dma/REPORT.md).
The radio responses are **modeled** in every case; no router was connected.

A test peripheral writes a response to an already posted WM streaming
page, sets the completion word on its actual shared descriptor, and
advances the modeled RX device index. It does not create a command-parser
result. The compiled `mt76_dma_rx_poll` consumes the page, refills the
slot, and dispatches the skb through mt7996. The Linux command waiter
dequeues the same skb and the actual response parser decides the outcome.
The poll is explicitly scheduled; no physical IRQ was delivered.

| Modeled input | Observed native host behavior |
| --- | --- |
| Matching semaphore success | Requests and checks the selected ROM patch; posts a 76-byte download-start request |
| Stale sequence then matching | Returns `-EAGAIN` on the first skb, then requests the file on the second |
| Lengths 40, 41, 43, then 44 | The first three stop in common RX dispatch, before the MCU handler or parser; only the complete response wakes the waiter |
| Already loaded | Skips the ROM patch; enters the WM RAM loader |
| Semaphore denied | Returns `-EAGAIN` from radio initialization without requesting firmware |

A 41-byte prefix reaches the last field the semaphore parser itself
needs; normal RX dispatch requires 44 bytes. No evidence here establishes
which sizes a physical ROM emits. This is not a reason to relax the
driver's common event check.

## The patch

The [asset check](rom_asset.py) reads the selected mt76 source archive and
independently extracts the matching member from a retained radio firmware
APK. Both match the selected local file: 37,216 bytes, SHA-256
`12e3b4cbb49bd175f8ef9be82f2bb36af47c441a645cc0be790b1f979fbae400`.
One region starts at file offset 160, spans 37,056 bytes and targets
`0x900000`. Only metadata and hashes are published here.

Two further resets supply explicitly modeled replies to the native
download-start, finish and semaphore-release requests. The host publishes
the exact region as **nine 4,096-byte chunks and a 192-byte tail** on
FWDL ring 16. At each producer update the [scatter audit](scatter_audit.py)
checks descriptor flags, address, skb identity, and exact payload bytes
from both CPU views against the pinned source. WM command IDs 5, 7 and 16
carry sequences 2, 13 and 14.

A successful modeled release lets the native loader release the ROM file
and request `mediatek/mt7996/mt7996_wm.bin`. The refusal control publishes
the same bytes, releases the file and returns an error instead. Nothing
advances the FWDL consumer index from zero: all ten skbs remain outstanding.
Publication is **not** a DMA drain, a ROM installation, an actual radio reply,
or a successful WM/DSP/WA boot.

## The next WM input

The [input receipt](WM-INPUT.json) binds the request to the same 2,666,168
bytes in the selected tree, source archive and retained firmware APK.
The selected loader's nine region lengths cover 2,665,616 bytes, requiring
654 FWDL submissions when each region is split separately at 4,096 bytes.
The 156 bytes between the region payloads and the table are not included
in that count.

The raw enqueue rejects `queued + 1 >= ndesc - 1`. The observed ring has
128 entries and ten outstanding patch submissions, so without consumption
only 116 further submissions can fit. Under that assumption the first
unavailable slot would be chunk 75 of the third WM region. This is a
source-based projection, not a native WM enqueue or an observed failure.
The native sender already calls TX cleanup between chunks; the next
integration needs to observe the device consumer and actual buffer
retirement, not presume that calling cleanup makes space.

## Independent review of the API workers

Eight distinct completed OpenAI API requests used `gpt-6.2-sol` at
`max`; their receipts list nine child workers. These are eight deliveries,
not nine independent acceptance reviews. Original responses and request IDs
stay in ignored local storage. Comparing each returned implementation and
test file with the reviewed version (ignoring line endings) showed five
implementation modules revised and three retained as delivered.
The [review receipt](REVIEW.json) binds both versions of each returned
module and test. For each of the eight modules the [review runner](review_workers.py)
also ran one baseline test, changed one behavior in a temporary copy, and
required that same test to fail an assertion (not fail to import). All
eight baselines passed and all eight altered copies were rejected.

| Worker output | Independent evidence and disposition |
| --- | --- |
| ROM layout | Retained. The C header/section layout and a separate big-endian read of the pinned file agree on the region. The archive and retained firmware APK supply the same bytes. This is not a validator for arbitrary firmware. |
| Response witness | Revised. The compiled common dispatcher discards 40, 41 and 43 bytes before MCU parsing. The stale, denied and already-loaded cases check distinct native paths. |
| skb queue | Retained. For 3,125 operation sequences, Python's `deque` agrees on FIFO results and order; rejected operations preserve guest memory. Native execution also dequeues the skb delivered to the command waiter. |
| Linear TX skb | Revised. The selected C layout and the native 68/76-byte commands check the model. Invalid, overlapping, unaligned or reused backing is tested separately. |
| WM RX ring | Revised. The selected C queue is 128 bytes; its buffer-offset field is one byte, not two. The nonzero-padding control passes. The ordinary posted descriptor must agree with its entry length, ring occupancy must agree with the cursors, and posted data must not alias queue storage. |
| Scatter skb | Revised. The native loader submits the full chunks and tail. Tests check retained spans, cross-page payload, mapping arguments and refusal of zero backing. |
| Scatter byte audit | Revised. The independent reader compares each chunk with the source in order, not just with the other release run. A full ring without consumption is rejected. |
| Seven-run qualification | Retained as a normalized-metadata check. The collector now also verifies the frozen implementation files, prior module/loader/command receipt, source-region hashes, ordered native callbacks and poll/parse agreement. Matching incorrect receipts are not sufficient. |

[The AArch64 layout check](layout_check.c) compiles 53 size/field
assertions with the [recorded Kbuild configuration](check_abi.py), using
`-fsyntax-only` and no target execution. The initial `response-*`
receipts and early `v2-*` attempts remain intact. They were useful for
finding discrepancies, but a run frozen before the last runtime correction
does not qualify the reviewed code. The collector binds the 37 frozen
source files it checks to both the local checkout and the run's own copies.
The compiler, emulator and all external libraries are not thereby attested.
The interrupted `v3-patch-refused` invocation left an empty result file.
It is preserved, not counted or overwritten. The replacement starts from
reset under a fresh label after checking the scratch filesystem and inputs.

All seven selected labels have distinct systemd start invocations. Their
37-file source set hashes to `24a56e6f5d64`. The combined evidence,
worker review and WM input receipt each regenerated byte-for-byte. The
full host discovery suite passed **398 tests**; this includes the 47
checkpoint component tests, not 398 additional tests on top of them.

## Reproduction

Use the preceding checkpoint's verified modules, package corpus and
C-backed scratch mount. The [launcher](../2026-12-03-tx6-pci-dma/launch.py)
freezes sources, removes network/device access and admits one replay at a
time under a 192 MiB limit. Small response receipts are under
`.local/maintenance-disk-20261203/radio-response-runs` on the canonical
WSL filesystem. Use fresh labels; existing results are never overwritten.
Regenerating the worker review uses the original, ignored API deliveries,
not new API calls. The published hashes and component tests can be checked
without access to the API account.

```sh
p=research/checkpoints/2026-12-03-tx6p1-radio-response
l=research/checkpoints/2026-12-03-tx6-pci-dma/launch.py
series=check1  # Choose an unused prefix for each new series.
python3 -B "$p/review_workers.py" "/tmp/$series-worker-review.json" || exit 1
cmp "$p/REVIEW.json" "/tmp/$series-worker-review.json" || exit 1
for pair in accepted:accepted stale:stale-then-accepted short:short-then-accepted \
            loaded:already-loaded denied:denied patch-ok:patch-release \
            patch-refused:patch-release-denied; do
    python3 -B "$l" "$series-${pair%%:*}" --response "${pair#*:}" || exit 1
done
python3 -B "$p/collect.py" --series "$series" "/tmp/$series-radio-evidence.json"
python3 -B "$p/wm_input.py" --evidence "/tmp/$series-radio-evidence.json" "/tmp/$series-wm-input.json"
python3 -B -m unittest discover -s "$p" -p 'test_*.py'
```

Next: continue from the WM RAM file request with the identified bytes,
account for device consumption separately from host publication, then test DSP/WA, the firmware-ready
transition and post-MCU NPU TX staging/RRO on this owner. TX1, physical
DMA retirement, complete FIT, board boot and real Wi-Fi remain open.
