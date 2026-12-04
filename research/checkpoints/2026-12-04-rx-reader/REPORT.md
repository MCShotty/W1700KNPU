# Composed RX indication reader

The [freestanding RV32 reader](../../../firmware/npu/rx-reader/reader.c)
reconstructs the public `0x8400c284` entry, from generation admission
through ticket retirement and packet assembly. It builds on the previous
[dispatcher and scheduler pair](../2026-12-04-rx-staging-ingress/REPORT.md).
The new image is experimental; the source lock, default firmware package
and shipping TX7 pair did not change. No board or real client was used.

## Ownership and publication

[blocks.c](../../../firmware/npu/rx-reader/blocks.c) is the only code that
writes the descriptor-block credit ring or reads a block link. It returns
a full block before reading its link, even at exactly five records. For a
short final block it gives the reader a pending raw pointer instead. The
reader invalidates the address row, writes a four-ticket ACK if due, and
then calls the same credit primitive once. A residual ACK follows the
final partial credit. Empty and stale address rows do not return a block.
Packet assembly state survives ticket boundaries within one indication.

The actual status load at `0x8400c812` samples the block once. The loop
rechecks the register, not the peripheral. The sampled-negative control
ran all ten delays (1,000 inner increments), counted the delay, and went
on to the valid test records. This is a descriptor observation, not a
permission to force radio READY. The record path preserves metadata,
cache discards, per-ID enqueue failure and the seven-entry limit.

An additional production detail is **not present in the retail listing**:
selected TX7 replaces the stores at `0x8400c96c` with a jump to
`0x84054000`. [singleton.c](../../../firmware/npu/rx-reader/singleton.c)
retains both full I/O fences around the ID and metadata stores before
the type-4 owner word. [TYPE4.json](TYPE4.json) records the retired stores
and fence PCs for the available, observed-busy-then-available and held
cases. A held slot has no payload, owner or fence event. A singleton sent
to enqueue uses the **512-entry primary** FIFO; a segmented packet uses
the 128-entry staging FIFO. A firmware source-ID return is not TXFREE.

## Evidence

| Check | Result |
| --- | --- |
| [Matched raw pair and checked Linux C loader](READER_PAIR.json) | Two source builds matched. The 1,654-byte body at `0x84054400` replaces the entry into the 1,836-byte earlier routine. The loader copied and published both matched blobs. Mixed selected/reader and ingress/reader pairs, in both directions, and a corrupt payload were refused before copy. Production selection still refused the new raw hashes. |
| [Independent ELF and DATA audit](CONTROLS.json) | RV32 entry, cache instruction, absolute helper addresses, free placement, exact CODE delta and DATA descriptor all matched. The two predecessor components are untouched. Ghidra separately decompiled the linked reader entry and singleton; the SiFive cache word was verified explicitly. |
| [15 native ticket scenarios](TICKETS.json) | Original selected, prior experimental, and new reader agreed on every recorded access to the watched firmware DATA, descriptor/source/FIFO/statistics/radio regions, return values, enqueue arguments and source IDs. A seven-fragment packet crossed six tickets. Covers exact five and ten, every-four vs residual ACK, stale/empty rows, table/ticket/credit wrap, optional credit telemetry, queue contention, and a nine-fragment drop followed by a good packet. |
| [Credit, delayed-status, station and interrupt checks](CONTROLS.json) | A separate oracle checked complete credit/link/ACK order for all 14 admitted schedules. Five block footprints and six station/special-table schedules passed, including publishing a replacement root only after the original load retired. No independent source setting host status bits 16/17 was found in the supplied evidence. |
| [ARM64 Linux readback](LINUX.json) | Selected and new firmware each passed 16 complete two-, five-, six- and seven-fragment cases and 240 partial-owner/short-queue/missing-buffer controls. The driver's mac80211 call held the correct nonlinear skb, and actual kernel skb_copy_bits returned all 1,768 expected bytes. This is not acceptance by mac80211 or reception by a client. |
| [Cold reset](READER_BOOT.json) and [hart 6 observation](HART6.json) | Exact C-loader publications, no post-copy ELF install, same strict denials, eight harts parked, admission zero. In a fresh repeat, hart 6 reached the real polling worker, followed its selected startup detour and parked at `npu_barrier_poll`. It did not call the reader. |
| [Isolated caller](POLL.json) and [singleton routes](ROUTES.json) | The real JAL at `0x8400cd8e` returned to `0x8400cd92` on all three images. Nonzero ran all 10,000 countdown stores before the retry gate; zero went directly to the outer gate. The fixture begins at the callsite and stops **before** those gates: no live worker release is implied. Nine singleton schedules also matched, including both mark bits, both FIFO destinations and a busy primary source return. |

The CODE SHA-256 is `c01c1eb471632fbdee86dab5ebaa1798ea7e715cdd651a4d3c19444c73e1d0a8`.
Raw DATA is `d4e77ba1817728f46aaaa298d3210498ff943e16a10e7c53e8b5b86c2cf324bd`;
loader-published DATA is `5cae8ff9094845aba869bcd9ca505e8e8195c3e0f07abb57f4f0b708047a0a43`.
Do not package the provisioned runtime bytes as raw firmware.

## Worker results

The [worker index](WORKERS.json) distinguishes submitted and integrated hashes.
Twelve independent workers used the direct OpenAI Responses API with
`gpt-6.2-sol` and max reasoning. Two received corrective assignments on the
same route. No provider transcripts, credentials or raw device binaries are
tracked here. The [host-side regression results](UNIT_CHECKS.json) are local
executions, not model assessments; native checks also run separately above.
All 549 repository regression tests passed, including eight portable checks
on this checkpoint. An independent no-swap default TX7 build reproduced
the selected 23 ELFs and passed all 25 linked-image test groups.

Key corrections during qualification: the selected type-4 ordering island;
the primary-vs-staging singleton distinction; the native source-free counter
at statistics offset `+0x18`; and the three checked jumps in the polling
worker that displace stock load/branch pairs. The initial stock-only oracle
and the original one-MiB search cap were not positive selected-image evidence.
The station observer confirms the load destination on the following
instruction because Unicorn's RV32 backend does not supply READ_AFTER.
Only the decoder is exercised with a null optional credit-statistics pointer:
the downstream writer requires its pre-copy statistics object.

## Replay

From the WSL checkout with the retained pinned build inputs:

```sh
export PYTHONPATH=tools:tests:tests/npu:.local/npu-reset/python-lib
D=research/checkpoints/2026-12-04-rx-reader
python3 -B "$D/reader_build.py"
python3 -B "$D/tickets.py"
python3 -B "$D/worker_checks.py" controls
python3 -B "$D/worker_checks.py" linux
python3 -B "$D/poll_contract.py"
python3 -B "$D/type4_order.py"
python3 -B "$D/worker_checks.py" routes
python3 -B "$D/workers/09-reader-reset/reader_boot.py" --receipt "$D/READER_BOOT.json" --compare
python3 -B "$D/reader_gate.py"
python3 -B "$D/worker_units.py"
```

The reader is not production-selected. The next source integration is the
staging consumer's gather/retry/release path with native queue ownership
under backpressure. In parallel, the device-side producer-to-IRQ event,
device-origin READY and per-generation DMA/TXFREE retirement still lack
physical evidence. Do not release harts or reclaim retained TX mappings to
turn the isolated-call results into apparent live traffic.
