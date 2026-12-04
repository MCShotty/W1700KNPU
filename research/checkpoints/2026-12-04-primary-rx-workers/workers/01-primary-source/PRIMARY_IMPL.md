# Primary RX implementation note

`rxp_consume` implements the public entry at `0x8400a3f6` (s1, s2). The observed callers pass 0 and 1 at `0x8400e500` and `0x8400e510` (s4); this is not the separate staging consumer.

| Lane | Index halfword | Ring pointer word | Stats pointer word | Budget |
| --- | --- | --- | --- | --- |
| 0 | `0x3e902cec` | `0x3e902aa8` | `0x3e901f04` | 256 |
| 1 | `0x3e902aac` | `0x3e901f48` | `0x3e901f18` | 1 |

The addresses come from s2's PC-relative instructions. Ring selection and commit distinguish zero from nonzero; work counters distinguish `lane == 1`. The index is loaded once; each probe reloads the ring pointer and reads bit 0 of slot byte `+10`. An unowned slot returns without touching counters or advancing the index.

- On ownership, s2 `a468`–`a480` / `a592`–`a5a6` read the stats pointer, then the ID word, then increment `+0x24`. The ID's sign bit selects `+0x28`; otherwise a zero `lhu` at slot `+6` selects `+0x2c`. Both drops reload the stats pointer and skip both helpers.
- Publish at `a570` uses the word ID shifted left 11 and pool word at `0x3e90396c`. The metadata alias is formed **before** adding the offset; the payload alias is formed **after** adding the offset, then biased by `0x80`. In `a528`–`a556`, the reads are pool, fresh flags byte, metadata word, slot `+8` halfword, `+11` byte, `+4` halfword. Both flags arguments come from that one fresh byte. The assembly uses `lhu` for length and both auxiliary halfwords, not signed shorts. The ninth argument is the metadata word at `0(sp)` on RV32 ILP32.
- Only after publish returns does the routine reload the stats pointer for `+0x30` (zero) or `+0x6c` (nonzero). At `a582`–`a58c`, it reads that counter, rereads ID via **unsigned halfword** at slot `+0`, writes the incremented counter, and calls free on that fresh ID for either status. A call that has not returned does not run the continuation.
- `a490`–`a4ce` / `a518`–`a526` clear the slot with stores `32@0 = -1`, `32@4 = 0`, `16@8 = 0`, `8@11 = 0`, `8@10 = 0`. Then the routine reloads the commit stats pointer, stores the next index (16-bit increment, only 512 maps to zero), and increments `+0x14`. The C uses separately sequenced width-specific accesses and modulo-32-bit counter arithmetic; it adds no fence or readiness check.

## Use and limits

Compile `primary.c` as freestanding RV32 ILP32 (e.g. Clang `--target=riscv32 -march=rv32imac -mabi=ilp32 -std=c99 -Os -ffreestanding -fno-builtin -fno-stack-protector -fno-pic -msmall-data-limit=0 -mno-relax -c`). With `RXP_TEST` off, define the absolute link symbols `rxp_publish = 0x8400f8be` and `rxp_free = 0x84004d0e` (s1/s2, also the helper addresses in s3). No placement or detour is provided; the reservations and unchanged-code requirements in s1 would need separate verification.

Run `python3 -m unittest -v test_primary_source` with Python 3.8+ and a host C99 compiler (`CC`, default `cc`). The test compiles with `RXP_TEST` and checks synthetic call/access transcripts, including a hold at helper entry using a test process exit. It does not execute the original RV32, exercise real helpers, or validate a CODE/DATA pair. Neither compilation nor test execution was performed here.
