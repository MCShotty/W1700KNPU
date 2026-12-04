# Offline reconstruction: 84004ccc and 84004e76

## Observed native order

`W32`/`W16` are exactly 4/2 bytes. Instruction PCs below omit the common `0x8400` prefix. The first eight non-stack writes of both routines are the same (s2:19–40, s3:57–80). Compressed `c.sw` is still a word store.

| Order | W32 address | Value | 4ccc PC | 4e76 PC |
|---:|---|---:|---|---|
| 1 | `0x3e901b9c` | `0x1c` | `4cde` | `4e7c` |
| 2 | `0x3e901ba0` | `0` | `4ce0` | `4e84` |
| 3 | `0x3e901ba8` | `0x1d` | `4cee` | `4e8e` |
| 4 | `0x3e901bac` | `0` | `4cf0` | `4e96` |
| 5 | `0x3e901bb8` | `0x13` | `4cfe` | `4ea0` |
| 6 | `0x3e901bbc` | `0` | `4d00` | `4ea8` |
| 7 | `0x3e901bc4` | `0x14` | `4d06` | `4eb8` |
| 8 | `0x3e901bc8` | `0` | `4d08` | `4ec2` |

`4ccc` then returns at `4d0c`. It makes no calls, does not set a result, and does not write native `a0`. The C model exposes `void`, not a portable register-preservation promise. `4e76` has its own copy of this prefix in the listing; it does not call `4ccc`.

`4e76` continues as follows (s3:81–125). `A`, `B`, and `C` are the three normal `5200` replies. `P` comes from a separate data slot, not from `5200` or the delay return.

| PC(s) | Ordered operation |
|---|---|
| `4ec8` | `A = 0x84005200(0x8a)`, native link `0x84004eca` |
| `4eca` | `W32(gp+0x7e0, A)` |
| `4ed2` | `W16(A+2*i, i)` for `i=0..0x3fff` in ascending order (16,384 stores; `0x8000` bytes) |
| `4ee4`, `4ee8` | `W16(0x3e901ba4, 0)` then `W16(gp+0x7d8, 0)` |
| `4eec` | `B = 0x84005200(0x12)`, native link `0x84004eee` |
| `4eee` | `W32(gp+0x7dc, B)` |
| `4ef6` | `W16(B+2*i, i)` for `i=0..0x6fff` in ascending order (28,672 stores; `0xe000` bytes) |
| `4f0a`–`4f18` | First `R32(0x3e90469c)`; for each zero, call `0x8400420a(100)` at `4f12`, ignore its return, and reload the same word at `4f16` (also the native link). An initial nonzero word skips the call. |
| `4f1e` | Given the first nonzero word `P`, `W16(P+2*i, 0)` for `i=0..0x6fff` (28,672 stores, exclusive end `P+0xe000`) |
| `4f2a` | `C = 0x84005200(0x1d)`, native link `0x84004f2c` |
| `4f34`, `4f3c`, `4f40` | `W32(0x3e901bc0, C)`, then `W16(0x3e901bb4, 0)`, then `W16(gp+0x7ec, 0)` |
| `4f44`, `4f48` | Set `a0=0` and return |

For completeness, the native 16-byte stack frame starts at `4eae`. Its word save of `ra` at `sp+0xc` (`4ebc`) is between prefix writes 7 and 8; the word save of `s0` at `sp+8` (`4ec6`) precedes the first call. The corresponding word loads at `4f2c` and `4f2e` follow the last call and precede the write at `4f34`; `sp` is restored at `4f46`. These are private ABI accesses, not synthetic memory transactions in the C model.

The pool guard tests only `P != 0`. No pool-slot write, fence instruction, timeout, or readiness flag appears in this body. The table traversals use the returned bases without local null checks. The halfword resets do not touch their adjacent upper halves. Field names such as “cursor” and “count” are descriptive; the offsets, widths, and order come from the assembly rather than inferred struct types.

## Hosted tests and build recipes (not run)

```sh
cc -std=c11 -O2 -DW19_HOSTED -Wall -Wextra -Werror routine.c test.c -o test_buffer_init
./test_buffer_init

clang --target=riscv32 -march=rv32imac_zicsr -mabi=ilp32 -std=c11 -O2 \
  -ffreestanding -DW19_HOSTED -Wall -Wextra -Werror -c routine.c -o routine-rv32.o
```

The test oracle checks all 73,728 strided halfword stores in **each** completed `4e76` run, including the first and last addresses/values of each span. It also checks every metadata write, lookup argument, poll, and delay in one ordered stream. Extra events fail even if they would leave the same final bytes. The cases are `4ccc` alone, an already-present pool, and three zero observations followed by normal publication. A negative test supplies only zero pool observations, verifies 64 read/wait pairs, and unwinds from the last mock delay without returning to the tested routine. A premature return or any attempt at the pool clear/final lookup or tail writes before publication fails that script. This is a finite test witness; the implementation itself has no wait budget.

The absolute call addresses are hook labels, and `gp` is supplied explicitly because it is the native x3 value, not a known constant or native function parameter. `w19.h` is the supplied s6 header; both recipes select only its declarations for model hooks. The RV32 object is compile-only and does not link to any firmware. No caller is moved, no return address is fabricated, and no selected-entry code or admission rule is supplied or changed. s1 and s4 explain why caller identity matters; s5 provides test context, not evidence that this C model can be installed or that real hardware will publish the pool. The assembly listing, not an executed trace, is the basis for the order above.
