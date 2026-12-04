# W23: RV32 band handoff (`0x8400f1ea`)

`routine.h` exports `w23_band_forward(packet, length, raw_id, src_metadata, band_output_guest_address)`. Addresses are 32-bit guest values, not host pointers. `routine.c` uses the supplied `/shared/w19.h` for all guest accesses and the native log call. It assumes the original caller's admission and valid ring configuration; it is not an admission check or a replacement for the original ID-pop decision.

## Reconstructed behavior

The assembly in **s2** is the reference. Global addresses below are resolved from its RV32 PC-relative operands. Base entries are addresses of 32-bit pointers, not the pointed-to storage.

| Band | Slots | DMA base pointer | Hardware base pointer | 16-bit cursor | Statistics pointer | Register base pointer | Log format address |
|---|---:|---|---|---|---|---|---|
| 0 | 512 | `0x3e9021ec` | `0x3e901f38` | `0x3e903978` | `0x3e901f04` | `0x3e904700` | `0x8401ce74` |
| 1 | 1024 | `0x3e90459c` | `0x3e902abc` | `0x3e9021f4` | `0x3e901f18` | `0x3e9046fc` | `0x8401ce98` |

- **Current slot (s2:187–275, 391–407):** Read metadata words `m0` at `+0` and `m2` at `+8`. Select band from `m0[25]`, read DMA base, hardware base, and the halfword cursor, then store the selected band as one byte before the DMA `+4` status read. DMA stride is 16 bytes; hardware stride is 128 bytes. Status bit 31 set exits the wait. Otherwise, a zero budget exits without reading the flag; with budget left, a nonzero byte at `0x3e9046f5` also exits. An actual wait increments the word counter at statistics base `+0x158`, delays, then re-reads both metadata words and reselects. There are at most 1000 delays and up to 1001 current probes. If the waits at budgets 1000 and 1 are reached, the routine reads the register base and its word at `+0xc`, and calls `0x840048f4` with the band's native format, current index, and observed DMA index before the counter update. The log return is unused.
- **Lookahead (s2:276–315, 408–410):** Use `(index + 1) & (slots - 1)` and reread the selected DMA base each poll. This wait is unbounded: status bit 31 or a nonzero flag ends it; otherwise it increments the word counter at `+0x188` and delays. It does not log or re-read metadata. Publication still uses the captured current DMA and hardware addresses. Neither a timeout nor the flag constitutes a grant; the flag's external lifecycle is not established.
- **Hardware descriptor (s2:316–343, 445–447):** Five word stores, in order: `+0x24 = 0x210000 | (m0[29:26] << 8) | m2[30:24]`; `+0x20 = (raw_id << 16) | (m2[31] << 2) | 0x180` with RV32 truncation; `+0x28 = (m0[24:14] << 16) | 8`, except `0x7ff` maps to `0x0fff0008`; `+0x30 = packet`; `+0x34 = length & 0xfff`.
- **DMA descriptor and return (s2:344–375, 411–455):** Store words at `+0`, `+8`, `+4` in that order: `hw_address & 0x1fffffff`, zero, and `0x40800000`. Read `+4` back. Bit 31 set enters a five-rewrite budget; each retry delays first, increments the word counter at `+0x180`, replays only the DMA stores, and reads `+4` again. Consuming all five retries returns `0xffffffff` without a cursor update, even if retry five clears bit 31. Otherwise, use a fresh halfword cursor read, add one and truncate to 16 bits, store it as a halfword if below the ring size (zero otherwise), and return `0`. Statistics pointers are loaded per increment; counter arithmetic wraps at 32 bits.

Each native delay has a 10,000-iteration register countdown with one private stack word write per iteration, down to zero. The implementation emits a native decrement/store/branch loop, not a `fence`. The stack slot and cycle timing need not match the original binary. The hosted build skips the RV32 countdown and advances the fixture by explicit poll epochs, not elapsed time. The hosted test cannot verify native delay timing or emitted instructions.

## Hosted test and build

```sh
cc -std=c11 -O2 -DW19_HOSTED -I/shared -Wall -Wextra -Werror routine.c test.c -o test
./test
```

The hosted test checks address, width, value, and ordering of every guest transaction. Loads read model bytes; stores update those bytes. The log hook checks the target and all three meaningful operands without invoking or dereferencing the guest logger. A fence call is unexpected. Fixtures cover immediate availability and wrap for each band, an offer on the 1001st current probe, lookahead availability after 1002 delays, and a prefix ending before the first lookahead read after current-budget exhaustion. The prefix cutoff is a test-harness stop, not a firmware return. The completed cases check descriptor bytes, the byte output, cursor and return; the prefix checks that no descriptor or cursor was published. Fixture offers are prearranged availability of withheld slots, never changes to an already-published descriptor. No test asserts the flag, injects a readback failure, or manufactures IRQ or completion.

For a freestanding object (toolchain name may vary):

```sh
riscv32-unknown-elf-gcc -std=c11 -Os -ffreestanding -fno-pic -fno-pie \
  -march=rv32imac -mabi=ilp32 -msmall-data-limit=0 -I/shared \
  -Wall -Wextra -Werror -c routine.c -o routine.o
```

## Scope and verification limits

These are source-derived semantics and proposed tests, not build or execution results. No native ABI run, disassembly of the compiled object, timing measurement, or placement qualification was performed. Nonzero-flag and retry behavior is derived from **s2**, not tested by forcing unavailable state. The hosted memory changes are not observations of device DMA or retirement.

Per **s1**, this proposal leaves admission, the original ID-pop decision, and the original firmware untouched. **s4** shows the `0x84009eb6` call and true return `0x84009eba`; the calls at `0x84009f58` and `0x84009f9e` target the separate `0x8400f1b4` helper. That helper publishes the CPU index at register base `+8` (**s3**); `w23_band_forward` only updates the software cursor and does not call it. The earlier W22 fixture in **s6** stops at helper entry, so it does not qualify this handoff or demonstrate completion. No raw firmware was used or staged.
