# RX reader qualification interfaces

The candidate builds on the two-source ingress pair. It replaces the public
function entry at 0x8400c284 with a JAL x0 to a freestanding C reader at
0x84054400. All external helpers and DATA cells remain at the original ABI.
The loader and production lock are unchanged. Raw images are never installed.

Four compilation units include `reader.h`: `reader.c` owns tickets and ACKs;
`blocks.c` owns all block-credit writes and links; `records.c` owns aggregate
state and enqueue/free on the multi-fragment route; `singleton.c` owns marked,
unmarked and alternate single-record routes. The reader calls
`rxr_return_block(tail)` once only when `rxr_span` returns 1, after invalidation
and any per-four ACK. No candidate copying, stack overlays, synthetic readiness
or duplicate credit callbacks. `discard.S` implements only the cache instruction.
Tests supply already-mapped valid hardware records; test peripherals are not
evidence of real device readiness, IRQ assertion, client reception or drains.

`reader_build.build(tmp)` returns (selected_raw, ingress_raw, reader_raw, info).
`reader_build.published(tmp)` returns ((selected_live, ingress_live, reader_live),
proof). Each pair contains two bytes objects. `proof['build']` is info with
`code`, `data`, `entry`, `site`, `body_sha256`, `body_bytes`,
`symbols` (name -> absolute address), and source hashes. The build retains
`tmp / 'reader.elf'` when invoked directly. A live pair contains actual
C-loader-copied CODE and provisioned DATA; a raw pair has unprovisioned DATA.
Use new empty directories for separate builds.

`reader_guest.Reader(code,data)` extends the earlier Many fixture. It keeps the
historical native input mappings, accommodates the new reader's *checked*
cache instruction and permits an OVERSIZE diagnostic only at the original
known string. Use Guest.call(PRODUCE) from the public entry for both cohorts.
For a controlled decoder-only trial set phase='indication' and hart=0. To
exercise Linux, use the native outputs, not re-encoded descriptors. Call
`reader_guest.publications(code,data,head,n,marker)` to obtain an empty
snapshot, the early-DONE snapshot and all n prefix snapshots from a single
RX packet, with the original staging and GDMA code. These are per-slot
tuples of (24-byte slot bytes, 2048-byte page bytes) in packet order.

New worker-proposed tests may import this checkpoint and the prior ingress
and worker checkpoints. Public source interfaces are offline test contracts.
Do not write production firmware, reach a board, modify a checked receipt,
inject an IRQ, or claim a held mapping has retired.
