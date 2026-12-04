# W23: independent RV32 writer comparison

`full_writer_compare.py` runs isolated Unicorn RV32 machines from the ordinary caller at `0x84009da4`. TX7 and W22 execute the native `0x8400f1ea`; FULL takes the actual checked `0x84009eb6` JAL into its linked C writer at `0x84057400`. The real caller still checks RX ownership, runs the original `0x84004c16` pop, rearms the input descriptor, and, if the writer returns successfully, executes the real per-image publisher. No patched instructions, generated stand-in writer, or replay of receipt traces.

## Run locally

Use Python 3, Unicorn with RV32 support, and pyelftools. Point the named environment variables at the host's local files. All are whole-file SHA-256 pinned before execution or ELF parsing:

| Variable | Artifact | SHA-256 |
|---|---|---|
| `W23_PARENT` | W22 experimental raw CODE | `e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54` |
| `W23_TX7` | TX7 raw CODE | `3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b` |
| `W23_FULL` (or `W23_FULL_CODE`) | W23 FULL raw CODE | `55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac` |
| `W23_FULL_ELF` | linked FULL ELF | `f9aceb0bcd40b19afa9bb52a0ad98f3bba58cdec3144f35fc8863dc040eaf62e` |

```sh
python -m unittest discover -v
python -m unittest -v test_full_writer_compare.PinnedFullComparisonTests
python full_writer_compare.py --case lookahead-offer --case lookahead-pending
```

The raw tests fail on absent or mismatched inputs, not skip. The focused FULL suite needs only the W22 and FULL files. The CLI defaults to all cases and all three images; `--trace` adds the exact `(guest PC, effect)` stream to the local JSON receipt. It reports measured return registers, link/return PCs, request and outgoing identities, separate store/readback observations, and the pending PC where applicable. Test discovery also runs the unchanged earlier tests.

The FULL call, 514-byte `.forward_text`, and 56-byte `.forward_constants` must agree with the pinned ELF at the exact addresses in CODE. The harness checks the publisher body and the four caller JALs, maps CODE read/execute only, and byte-checks the mapping. The FULL/W22 original pop bodies must match. Callees must actually enter from their JAL with its live arguments and return by executing a `ret` to their authentic links. Checks cover SP, GP, TP and S0–S11 at each completed call and the outer return. A completed case must observe writer `a0=0` at `0x84009eba` and service `a0=1` after `0x84009f12`; a pending writer has no observed return value. Publisher `a0` is void and is not compared.

## Field and transaction checks

The 32-byte input descriptor supplies the owner/length word at `+4`, the old packet pointer at `+8`, and a request at `+0x10`. The writer reads request `W0` at `+0` and `W2` at `+8`, both 32-bit. `W0[25]` selects the outgoing band, independently of the RX ring; `W0[29:26]` is the queue field. The outgoing descriptor is `ring_base + 16*cursor`; the record is `header_base + 128*cursor`. The 16-bit cursors at `0x3e903978` and `0x3e9021f4` wrap at 512 and 1,024 respectively. The band-out argument addresses one caller byte.

After word loads observe both current and lookahead as available (bit 31 set), the required **32-bit store order** is:

| Offset | Value |
|---|---|
| record `+0x24` | `0x210000 \| (queue << 8) \| W2[30:24]` |
| record `+0x20` | `(buffer_id << 16) \| 0x180 \| (W2[31] << 2)` |
| record `+0x28` | `W0[24:14] << 16 \| 8`, or `0x0fff0008` for `0x7ff` |
| record `+0x30`, then `+0x34` | old packet pointer, then length masked to 12 bits |
| descriptor `+0`, `+8`, then `+4` | record address masked to 29 bits, zero, then `0x40800000` |

The ownership store is **not** its readback. The recorder confirms the following CPU load from its destination register at the next instruction boundary, not by rereading a guest port or reusing the store value. The cursor then has a 16-bit read and store. The caller's RX notification and publisher's 32-bit `port+8` store are later, via the actual batch or tail route. The oracle checks ordered address, width and value for all caller/writer/publisher transactions, including the band byte, with no extra external reads. Both runs' full ordered streams (including the original pop) and backing snapshots are compared directly; the receipt hash is only a summary. Only private stack traffic, verified immutable ELF constants and implementation-specific PCs are omitted from equality.

## Bounded schedules and evidence

- Both bands have normal and wrap cases with varying metadata and length, crossed from the other RX ring. The nine-packet case exercises the eight-packet and trailing publisher links.
- On current-slot and lookahead offers, the model withholds one entry at setup. After a real busy observation and 10,000 delay stores, one explicit modeled availability offer is made at the CPU's next status load. The current-slot path really reloads both metadata words. No entry already published by this CPU is released.
- With no lookahead offer, stop **before** the second status load. There are no record/descriptor writes by the writer, cursor movement, notifications, or writer/outer returns. The already executed original pop and input rearm are not rolled back. The separate readback cut stops before the first post-store load on a legitimately available slot; it records the store but no echo, cursor update, notification or return. Neither cut is resumed.
- Only the read-only `mhartid` input is supplied at the original pop CSR. The current-wait diagnostic callback validates its real arguments and returns without logging I/O. Ring/port words are local modeled storage, not sampled hardware; no callback forces a feature flag, enables a ring, produces an IRQ or completion, or changes a cursor.

**Prior evidence vs. new tests.** s1–s5 give the scope, decoded instructions and original pop boundary. s7–s8 give the linked section identities. s10–s11 contain prior host service/wait observations; s12–s13 describe those harnesses. This new code does not import them. The revision is staged, not executed here. Its assertions are for the host rerun and do not establish physical DMA, live admission, Linux delivery, production selection or per-engine retirement.
