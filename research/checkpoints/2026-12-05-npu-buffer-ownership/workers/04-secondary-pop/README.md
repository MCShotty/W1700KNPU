# Secondary ID-ring pop (`0x84004d80`)

`routine.c` reconstructs the no-argument pop. `routine.h` declares the entry point and the hosted `gp()` hook; `test.c` supplies a synthetic fixture. This is an offline proposal, not a change to the firmware or its callers.

## Ring and access order

The assembly in s2:37–89 gives the order (in particular, the peer index is read before the stats pointer):

1. Call acquire at `0x840064b4` with the address of the selector word, `0x3e901b9c`. Read the 16-bit cursor at `0x3e901ba4`. Narrow `cursor + 1` to 16 bits, then set it to zero if it equals `0x4000`. This is an equality wrap, not a 14-bit mask.
2. Read the 16-bit peer index at `gp + 0x7d8`, then the 32-bit optional stats pointer at `0x3e901f08`.
3. If `next == peer`, increment the 32-bit counter at `stats + 0x20` only if `stats` is nonzero. Leave the cursor and the success count untouched, do not read the table, and return `-1` after release.
4. Otherwise increment the 32-bit success count at `gp + 0x7e8`, then the optional 32-bit counter at `stats + 0x1c`. Read the 32-bit table base at `gp + 0x7e0`, load the signed halfword at `base + 2 * cursor`, and store `next` to the 16-bit cursor before release. The counters wrap modulo 2^32. Return the sign-extended ID; a stored `0xffff` can return `-1` on an occupied path, distinguishable from empty by the state changes.
5. Both paths call release at `0x8400651c` with the same selector address. Neither helper's return value is used by the pop.

## Lock ABI and hosted bindings

Acquire takes one `uint32_t *` selector argument and returns an `int`. Release takes the same one pointer argument and returns a word (`0` in s4). Under `W19_HOSTED`, the `w19_call` hook receives the helper address, `argc = 1`, and `a0 = 0x3e901b9c` as a guest address, not the selector contents. `w19_read` and `w19_write` (s6) record guest address, access width in bytes, value and sequence. The test provides the hosted gp hook using the declaration in `routine.h`; it returns a synthetic 32-bit guest `gp`, never a host pointer. On RV32 the binding uses the live `gp` register; s7:24–28 shows the register-read precedent. Neither the call hook nor the memory hooks require dereferencing guest addresses on the host.

The helpers obtain the requester value from `0x84004212`. Acquire issues a request write and reads a requester-banked status port; release writes the requester-banked release port (s3:30–56, s4:20–39). The hosted test models normally completed helper calls, not the underlying interconnect. Hook order is not evidence of hardware arbitration, fences, or physical exclusion (s1:7).

`0x84004c16` is a different ring (s5:14–36, 41–103): its selector and cursor are at `0x3e901bb8` and `0x3e901bb4`, respectively, and its wrap limit is loaded from `gp - 0x7e8`. Its peer/table/success count are at `gp + 0x7ec`/`+0x7dc`/`+0x7f0`, with optional stats at `+0x50`/`+0x54` relative to the shared stats pointer. It uses `mhartid` and direct unbanked lock-port I/O, not the two calls above. It is left unchanged.

## Local validation

From the proposal directory, set `W19_INCLUDE` to the directory containing the provided `w19.h` (s6, `research/checkpoints/2026-12-05-npu-startup-workers` in the project):

```sh
cc -std=c11 -DW19_HOSTED -Wall -Wextra -Werror -I"$W19_INCLUDE" \
    routine.c test.c -o secondary-pop-test
./secondary-pop-test
```

For a freestanding compile-only check, set `RV32_CC` to an RV32-capable GCC-compatible compiler:

```sh
"$RV32_CC" -std=c11 -ffreestanding -Os -Wall -Wextra -Werror \
    -march=rv32imac -mabi=ilp32 -I"$W19_INCLUDE" -c routine.c -o routine-rv32.o
```

Rerun the hosted checks for ordinary success, signed occupied IDs, empty, the `0x3fff` rollover, null/non-null stats, and acquire/release bracketing with the same selector. On empty there should be no table access or cursor/mandatory-counter write; on success release comes after the cursor write. The excerpts establish the reference behavior. No builds or tests were executed in this revision, and the checks do not exercise native firmware or a physical device.
