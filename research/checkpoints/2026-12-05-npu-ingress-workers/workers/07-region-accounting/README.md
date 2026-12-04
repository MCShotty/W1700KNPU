# 4f8e: diagnostic trace and independent region accounting

`routine.c` reconstructs the observable accesses, helper calls and outgoing RV32 `a0` of `0x84004f8e`. `test.c` scripts those accesses and replies on a guarded byte array using `w19.h` (s6). `region_accounting.py` and `test_region_accounting.py` independently model and test the native trace and the consistency of a quiescent snapshot. They do not load the existing placement test or execute firmware.

## Diagnostic (s2:14–29,35–72)

| Call PC → helper | `a0` format pointer | `a1`, `a2`, `a3` |
| --- | --- | --- |
| `84004fbc` → `840048f4` | `8401b25c` | `3e800000`, `78000`, word read once at `3e901be0` |
| `84004fd6` → `840048f4` | `8401b28c` | zero-based index, zero-extended type, base word |

Formats are `base:%x,total size:%x,current max use size:%x\n` and `Idx=%d,AddrType=%d,baseaddr=%x\n`. Header first. The table begins at `0x3e901be4`, stride eight. A probe loads the word at `slot+4` first and advances the index even on zero. Zero ends reporting without a type read, pointer advance, or row call. Nonzero loads the halfword at `slot+0`, advances the pointer and calls the logger. The count, attempts, and halfword at `slot+2` are not read. Recorded bases are printed, never followed as pointers.

After `k < 100` rows and a zero probe, `a0 = 0x8401b28c`: the probe overwrites it even though it makes no call. On the 100th row the cap branch returns the last helper's `a0` unchanged and never probes slot 100. The trace has 21 entry steps, six per probe, four more per printed row, and seven exit steps. This is `34 + 10*k` steps on a zero stop (34 on empty), or 1028 on the cap path; the helper bodies are excluded.

## Audit (s3, s4, s5)

The offline image is exactly `[0x3e901bcc,0x3e901f04)` (824 little-endian bytes). It includes the count (`0x3e901bd4`), attempts (`0x3e901bdc`), cursor (`0x3e901be0`), and all 100 records. `report(Image(...))` is purely a raw projection of it. `audit(Capture(inventory, image), expected_inventory)` requires the capture's out-of-band inventory to match by value, including the pool, definitions, mode and fixed layout. Identical bytes or messages are not evidence of matching inventories. `counter_delta` compares only captures checked under one inventory; the attempts difference is modulo 2^32, not a history of calls. s3 increments attempts on a new definition scan, including one that fails the start check, not on a cache hit.

* Native ordinary replay checks the **counted** prefix, the cursor and bounded, non-overlapping extents in `[0x3e800000,0x3e878000)`. It supports the two small-ID ordinary groups evidenced by s4 (`0..0x80` with selector 1; `0x81..0xff` with selector 0). Other lookup paths are outside the checker. It uses the s3 tag rules (32-byte, 16-byte, or no added alignment) and the `0x3e877ffe` start limit; it additionally checks the whole extent without RV32 wrap. It allows a recorded ordinary miss with base zero and cursor reset, but does not make it an owner or discard prior extents. It rejects an overlap if a later append reuses those bytes.
* The separate s5-shaped placement profile is only for synthetic fixtures, with the same metadata offsets. It requires defined kinds, zero reserved halfwords and explicit normal-data windows for fixed extents. Fixed records consume a counted slot but no primary cursor space. It cannot be substituted for the native inventory.
* A counted owner can be hidden behind a zero-base miss; an uncounted tail word can be printed. The header's “current max use size” is a cursor, not a sum of live extent sizes or a monotone high-water mark. This audit is a consistency check under the stated layout, not a liveness, backing, or synchronization proof. It must not be used to release memory. There is no allocator invocation or selected lookup change.

## Proposed checks (not run)

From this folder, with a hosted C compiler, a Clang RV32 toolchain and Python 3.10+:

```sh
out=$(mktemp -d)
cc -std=c11 -O2 -DW19_HOSTED -Wall -Wextra -Werror routine.c test.c -o "$out/diag-test"
"$out/diag-test"
clang --target=riscv32-unknown-elf -march=rv32imac -mabi=ilp32 -std=c11 \
  -O2 -ffreestanding -Wall -Wextra -Werror -c routine.c -o "$out/diag-rv32.o"
python3 -B -m unittest -v test_region_accounting
```

The hosted test rejects unplanned reads, calls, writes or fences and checks the data image is unchanged. The Python suite checks all zero-stop positions and the full-cap path, exact messages and register words, read order and bounds, sparse and empty accounting, wrap-aware counter differences, exact-end placements and extent overruns, and mismatched inventories even when the raw images are identical. The freestanding command is only an object build, not an execution or firmware patch.
