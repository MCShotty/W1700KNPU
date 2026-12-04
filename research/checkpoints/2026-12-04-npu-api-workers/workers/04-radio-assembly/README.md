# RX hardware-block aggregation at 0x8400c284

`rx_aggregate.c` is a C99 freestanding proposal. Its boundary is the accepted address-table pair at `0x8400c51e`, inside the indication decoder, not the indication-ring entry at `0x8400c284` itself. No addresses are dereferenced directly and no production files are changed.

## Reader and enqueue handoff

1. The reader admits the indication and calls `rxagg_begin(state, indication_word0)` once. For each accepted address-table pair in that indication, it calls `rxagg_consume_entry` with the pair's original two words. It supplies the live-in source-pool/base values and an unchanged snapshot of the native singleton routing byte (`DAT_ram_3e902a78`). Keep the same state across entries: a packet can straddle blocks **or** address entries. Begin the next indication with new local state; there is no end-of-indication synthetic terminator or flush. The complete well-formed stream for one indication ends with no pending packet.
2. The caller's memory adapter supplies already-visible blocks and native-width little-endian reads/writes. For full blocks the walker calls `recycle_block` and **then** fetches the old block's link. The adapter must preserve link readability during that handoff. A true `has_tail` result supplies a partial-block return; the reader retires the address slot (`+7 = 0xff` natively), does the per-four progress write if due, and then calls `recycle_block(ctx, tail.raw, tail.token)`. Do this before the next entry, and before the final residual progress write, if any. No tail is posted on an empty entry or an exact multiple of five. See s1:264–332. The argument named `raw` is the original hardware block pointer, not a payload source ID.
3. `ops.enqueue` gets the seven native registers after `ctx`. For s4 the adapter can simply `return w1700k_rx_enqueue(id, total, flow, reason, group, flags, segment);`. A zero return transfers only that source to the FIFO. A nonzero return leaves it with the producer, which immediately hands its raw unsigned 16-bit ID to `return_source` (stock `0x84004d0e`). Later fragments are still attempted; no retry, rollback, or free of already accepted IDs. Block recycling is independent of source release. The equality `total == segment`, not the flags, selects the primary FIFO in s2/s4. s5's host publication retry is downstream and not reproduced here.
4. If the alternate singleton path is reachable, supply `divert_single`. It takes the source by publishing a type-4 record, not by calling enqueue. Native publication waits for a `0xfe` slot, stores zero-extended ID at `+4` and metadata at `+8`, then stores type `4` at `+0` (s1:155–182, 957–978). The platform owns that queue and wait, just as it owns the existing enqueue.

## Native layout and synthesis

- The entry's word 0 is the starting raw block pointer; `(word1 >> 4) & 0x7ff` is its **descriptor** count, not its packet count. A 128-byte block contains five 24-byte descriptors, a link at `+0x78`, and a status word at `+0x7c`. Status and link use `(raw & 0x3fffffff) | 0x40000000`. Descriptor loads use the `0x80000000` alias: discard at slot 0's address and at slot 2's address **plus 24**; then load u32 at `+4`, u32 at `+0xc`, u16 at `+0x10`. All full blocks are posted once after their fifth descriptor, including a final full block (which still has a link fetch). The token is `(uint16_t)((uint32_t)(raw - recycle_base) >> 7)`; the native writer posts it to a u16 return ring and advances modulo `0x2000`. Tail posting is separate as in step 2 (s1:581–646, 654–702, 755–759, 831–843).
- The source word is at `((source_pool & 0x3fffffff) | 0x40000000) + (sext16(id) << 11)` in RV32 arithmetic. From descriptor word `+4`, bits 29:16 give `length`; bit 30 set means **last**. Metadata starts as `length << 3 | !last`, with bit 2 copied from bit 25 of word `+0xc`. When `(+4)[15:14] == 1`, also set bit 1 and place `(+4)[10:4]` into metadata bits 23:17 (s1:610–646).
- A continuing first fragment writes that synthesized word immediately. On the terminator of a fragmented packet, read back the first source word and write `(old & 0xfffe0007) | ((sum & 0x3fff) << 3)` **before** enqueueing any part. Only bits 16:3 are replaced; the first fragment's MORE and qualifiers remain. The mask agrees with the sign-extended `c.lui` immediate at `0x8400c88a`. Do not write the later source headers or OR in the indication nibble for a fragmented packet. Seven fragments are supported when the seventh is terminal. Stock also drops the seven accumulated sources if the seventh says MORE, and then returns sources until a terminator; this transition is included without the print (s1:703–754, 863–932).
- With no packet pending, a terminal descriptor is a singleton: write its metadata, OR-ing in the high indication nibble only for nibble 1 or 2. Those marks both force direct enqueue. Other nibbles use direct enqueue if the gate byte is nonzero or `(indication_word0 & 0xfff) == 0x400`; otherwise they take the alternate route above (s1:760–830, 943–978).

## Exact enqueue tuples, in a0–a6 order

| Site | Arguments |
| --- | --- |
| Singleton, `0x8400c7e2` | `(sext16(id), length, 0, 0, 1, 0x02, length)` |
| Fragmented, `0x8400c900`, index `j = 0..n-1` | `(sext16(id[j]), sum & 0xffff, 0, 0, 1, flags[j], length[j])` |

`flags[j] = ((n << 5) | ((j + 1) << 2) | (j + 1 == n ? 2 : 0)) & 0xfe`. The producer leaves bit 0 clear; enqueue sets it on publication. The singleton's seventh argument is not shown in s1's decompiled call; the assembly masks the length in `a6` and copies it to `a1` before `jal`. Both call sites sign-extend the descriptor ID to `a0`; both source-return sites pass the unsigned halfword. Example from s3: `(7, 1800, 0, 0, 1, 0x44, 984)` followed by `(13, 1800, 0, 0, 1, 0x4a, 816)`, with metadata `0x00003841` on ID 7 and no write to ID 13.

The length-family tests use the prefixes of IDs `(7, 13, 5, 29, 4, 23, 11)` and lengths `(984, 816, 157, 289, 331, 403, 509)`. Their golden flag vectors are:

| Parts | `total` | Flags in order (hex) |
| ---: | ---: | --- |
| 1 | 984 | 02 |
| 2 | 1800 | 44 4a |
| 3 | 1957 | 64 68 6e |
| 4 | 2246 | 84 88 8c 92 |
| 5 | 2577 | a4 a8 ac b0 b6 |
| 6 | 2980 | c4 c8 cc d0 d4 da |
| 7 | 3489 | e4 e8 ec f0 f4 f8 fe |

The mixed-busy case makes IDs 7, 29 and 11 fail at enqueue. The trace must show each failed call immediately followed by a return of that ID, with IDs 13, 5, 4 and 23 still transferred to the FIFO in sequence. The first-word total rewrite has already occurred and is not undone. A separate singleton-busy case returns ID 7 once.

## Engineered boundary and reference checks

The descriptor and enqueue semantics above are from s1 assembly, cross-checked where applicable by the expectations in s2–s5. Explicit local state and callbacks, a stable route snapshot, and a returned partial-tail token are engineered interfaces. No ring lookup, generation change, slot retirement, progress MMIO, readiness override, payload copy, lock operation, or enqueue implementation is hidden here. The adapter owns the return-ring cursor and telemetry (including the native singleton-only decoder busy count), alternate FIFO publication and source release. Only the ready access is modeled, not stock not-ready delay or statistics. No validation of untrusted descriptors is intended.

The hosted tests check request widths/aliases, cache discard and link-post order, exact seven-word enqueue calls, busy ownership, metadata seed/readback/rewrite, all packet sizes 1–7, exact five/ten-descriptor ends, the next-block tail, multiple packets per entry, the `4 + 0 + 3` address-entry split, and singleton route choices. The s3-shaped fixture checks the two-source call/metadata vector without simulating indication generations or downstream publication. These proposal tests have **not** been compiled or executed here.

```sh
cc -std=c99 -ffreestanding -Wall -Wextra -Werror -pedantic -c rx_aggregate.c
cc -std=c99 -Wall -Wextra -Werror -pedantic rx_aggregate.c test_rx_aggregate.c -o test_rx_aggregate
./test_rx_aggregate
```
