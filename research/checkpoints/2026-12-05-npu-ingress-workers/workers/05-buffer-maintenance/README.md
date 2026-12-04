# 4b96 / 4e1c: offline RX buffer maintenance reconstruction

## Observed at the RV32 entries

`84004b96` saves incoming `a0` in `s0` and eventually uses `sh s0`; the input is a raw slot value, of which only the low 16 bits are used. There is no separate mode, cursor, or limit argument. `84004e1c` overwrites `a0` to form a lock descriptor pointer and does not consume any incoming argument or mode. `gp` is the ambient register in both, not a caller argument to either reconstruction.

* **4b96 (s2:29–70).** Acquire with `a0=0x3e901bc4`. Load, in order: `u16[gp+0x7ec]` (old cursor, loaded once), `u32[gp-0x7e8]` (limit), `u32[gp+0x7dc]` (ring pointer), `u32[0x3e901bb0]` (word counter), `u32[0x3e901f08]` (optional pointer). Store the input halfword to `ring + 2*old`, then store the incremented word counter, then the new cursor halfword. Compute `next16 = (old+1) & 0xffff`; write zero if the zero-extended `next16` equals the **full 32-bit** limit, otherwise write `next16`. This is not a general remainder or clamping operation. If the optional pointer is nonzero, read its word at `+0x4c` and write that word incremented. Both word additions wrap modulo 2^32. The old slot contents are not read and no empty/full decision is made. Tail-release `0x3e901bc4` at `84004c12`.
* **4e1c (s3:28–54).** Acquire `0x3e901ba8`, then `0x3e901b9c`. Read the word pointer at `gp+0x7e0` only after both calls. Store each halfword ID `0x0000` through `0x3fff` at consecutive addresses in ascending order (0x4000 stores, 0x8000 bytes). Clear `0x3e901ba4` and then `gp+0x7d8`, both by halfword store. Release `0x3e901ba8` first, then tail-release `0x3e901b9c` at `84004e72`. This is same-order release, not LIFO. There is no access to the 4b96 cursor or optional counter in this sequence.
* **Return.** Despite the `void` decompilations, both original final jumps leave the final release helper's result in `a0`, which s5:38–41 sets to zero. This is not a slot, count, or acquisition-status return. The C source forwards it without requiring the compiler to emit the original tail jump.

## Helper boundary (s4:25–62, s5:15–41)

The call argument is a **descriptor address**, not a selector or a constant mode. Each helper calls `84004212` first. Write `t` for that result, `sel = (load32(descriptor) & 31) << 2`, `bank = (t & 3) << 10`, and `tag = (t & 255) << 8`:

| Entry | Observed native actions |
| --- | --- |
| `840064b4` | Write a word `tag \| 0x40` to `0x1ec03180 \| sel`. Then read one word from `0x1ec03000 \| bank \| sel`. Return 0 if status bit 16 is set and status bits 15:8 equal the **full** `t`; otherwise return -1. Neither caller branches on this result. |
| `8400651c` | Write a word `tag` to `0x1ec03200 \| bank \| sel`. Return 0. The first release in 4e1c has its result discarded. |

No retry, extra fence, or alternate release order is added. The origin and meaning of `t` and the production descriptor values are not established. The code keeps the calls at this boundary rather than implementing the MMIO, and the hosted seam merely checks call events.

## Independent tests

The test plans are built from the listing and literal fixture outcomes, not from the worker implementation's constants or arithmetic. They check each access and call in order, including address, width or arity, and value. They also compare the entire private RAM image, including guards on both sides of the tables, the upper halves next to clear fields, and unrelated state. Cases include a zero/no-context state, a slot with stale RX data and a non-null context, non-power-of-two equality wrap, a one-slot boundary, 16-bit rollover, both word increment rollovers, and reset of both zeroed and populated tables. Negative transcript checks cover skipped/reversed acquire, early/reversed release, a word-width clear, and an extra table store. Those checks do not invoke any bad synchronization sequence.

“Empty” and “populated” describe test contents, not an inferred native occupancy convention. The fixture sizes (including a fully backed 65536-slot arithmetic fixture) and word rollover values test widths and are not claims about production geometry or occupancy limits. No live or pending owner is represented. The hosted call stub only models normal success and release; no device, helper MMIO, IRQ, drain, READY, TX resource, or firmware image is accessed. Context layout, actual callers, inter-hart locking behavior, and native code placement are unverified. s6:36–56 and 219–241 motivated the test style only. The included `w19.h` is from s7.

## Build commands (not run)

From the proposal directory:

```sh
cc -std=c11 -O2 -DW19_HOSTED -Wall -Wextra -Werror \
  buffer_maintenance.c test_buffer_maintenance.c -o buffer-maintenance-test
./buffer-maintenance-test

# Compile-only RV32 review object; do not link into firmware or deploy.
clang --target=riscv32 -march=rv32imac_zicsr -mabi=ilp32 \
  -std=c11 -O2 -ffreestanding -fno-builtin -msmall-data-limit=0 -mno-relax \
  -Wall -Wextra -Werror -c buffer_maintenance.c -o buffer-maintenance-rv32.o
```
