# RX setup at `0x84009fc8`

The C entry `w19_rx_setup_9fc8(void)` models the externally observable behavior, not the native stack frame or instruction encoding. `s3:67–197` has 131 instructions; the table uses the assembly, not decompiler statement order.

| Inclusive PC range (`0x8400…`) | Instructions | Behavior |
|---|---:|---|
| `9fc8–9ffa` | 21 | Prologue; word RMW OR `0x80000000` at `1fb54710`; call `84005200(0x182)` |
| `9ffe–a040` | 21 | Write ring bases at `1fb50900/910`, low 29 bits of the result and result + `0x8000`. After each base write RMW its count word (`+4`): keep `0xffffe000`, set `0x400`. |
| `a044–a056` | 6 | Read `3e902ab8`. Each zero causes `8400420a(100)` and a new read. This is not a bounded wait. |
| `a058–a096` | 19 | Set up loops, publish the current raw base at `3e901f28 + 4*ring`, start at slot zero using that base in a register. Jump over the saved-base reload. |
| `a098–a0d2` | 18 | Successful ID: read pool word anew, then descriptor `+4`, then counter `3e9046dc`. Write `+8 = ((pool + (id << 11)) & 0x3fffffff) | 0x80000000`, increment the counter, then write `+4 = (old & 0x7fff0000) | 0x800`. Advance, testing for end. |
| `a0d6–a0e8` | 6 | For a subsequent slot reload the software ring base; latch `base + 32*index` before the no-argument `84004c16` call. Branch to success unless the returned word is `0xffffffff`. |
| `a0ec–a10a` | 11 | Failed ID: increment `3e9046d4` then call `840048f4(0x8401bc24, 0xffffffff, index)` (`skbufid=%d index=%d maclloc failed\n`). No descriptor access, retry, or early return; end check still runs. |
| `a10e–a12a` | 10 | On either last-slot path, write `0x3ff` then `0` at `1fb50908/90c` (ring 0) or `1fb50918/91c` (ring 1). Advance raw base by `0x8000` and start the second ring only after the first ring's two writes. |
| `a12e–a158` | 19 | After both rings, word RMW OR `4` at `1fb50a04`, restore frame, return `a0=0`. |

All modeled loads and stores are separate four-byte events. RV32 address and counter arithmetic wraps unsigned. No fences or payload accesses appear in this leaf. The unmasked ring base is for software; do not use the MMIO base mask on descriptor accesses. The index in the log is ring-local. Empty and busy returns from the ID helper are indistinguishable to this body. Even if every ID call fails, both rings publish their index words and the normal return is zero. The getter result has no null check in this leaf.

**Selection evidence and limits.** `s4:66–70` calls this leaf before the host-adapter step. `s5:120–166,208` describes delayed pool publication, exhaustion, the two-ring type-`0x182` footprint (called `tx` in that test), and the return expectation. `s6:58–69,245–258,272–288` shows an emulated dispatch installed at `84005200`, startup using the native footprint check, and fixed-table fallback checks. These support keeping the same public getter call in both configurations, not hardcoding its return or jumping around its selection. The native call's return PC is `84009ffe`; the C proposal does not reproduce that numerical PC or establish equivalence of linked/selected bytes. The other helper bodies and the native diagnostic string are left in place. The catalogue does not independently show the SKB mutex's busy mechanics.

**Hosted assertions.** The ordered oracle checks helper addresses/meaningful arguments and every read/write width, address, and value. It checks immediate all-success (including ID 0), three delay calls followed by all-empty, and a mixed run with transient busy at first/interior/end of ring 0, busy early in ring 1, and actual fixture depletion to the end of ring 1. A legal ID is consumed only on success. Both last-slot branches are covered. Word storage and a full descriptor image check include untouched words and failed slots. The mixed fixture uses two aliases of the same backing descriptor bank to distinguish addressing before a helper from the next iteration's reload, and two synthetic packet pool bases to distinguish fresh pool reads from a cached one. These fixture updates are not claims about real allocator side effects. The test deliberately provides no fence hook.

From the proposal directory, set `shared` to the directory containing the catalogue's `w19.h` (`s2`). Intended commands, not run here:

```sh
cc -std=c11 -DW19_HOSTED -Wall -Wextra -Werror -I"$shared" routine.c test.c -o rx-test
./rx-test
clang --target=riscv32 -march=rv32imac_zicsr -mabi=ilp32 -std=c11 -O2 \
    -ffreestanding -Wall -Wextra -Werror -I"$shared" -c routine.c -o rx-setup.o
```

No selected binary or device was driven. The hosted checks validate only logical effects in storage and opaque call contracts, not DMA visibility, interrupt delivery, allocator internals, or hardware readiness.
