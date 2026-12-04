# 0x840103aa functional memory fill

`w19_memfill(dst, value, count)` returns the original guest destination (RV32 `a0`) and fills `count` bytes with the low byte of `value`. Zero length has no memory effect. The proposal is for ordinary writable RAM with a non-wrapping, representable one-past address; it does not install a detour or alter the L2 caller.

**Observed:** `s3:55–71,77–82` shows the cursor in `a4`, byte replication, and four ascending 32-bit stores per aligned 16-byte group. The visible no-tail return leaves `a0` intact. The caller in `s4:25–30` supplies `(0x3e880000, 0, 0x40000)`. In the earlier emulator report, only L2 seed 7 actually ran the native clear; it recorded an unchanged destination return and 65,536 consecutive zero word stores (`s5:94–97,110,118–124,137–140`; `s6:244–271`).

**Inferred:** The proposal extends the byte/return contract to short, remainder, and unaligned inputs. It uses byte stores to peel and finish, without reconstructing the indirect targets (`s3:72–76,83–93`). Native widths, access order, and other access effects on those paths are not certified. Do not use this as an MMIO-equivalent substitute.

**Hosted checks:** All lengths 0 through 64, all 16 destination residues, and ten explicit input/byte pairs. The oracle checks the entire mapped window, including canaries on both sides, and the returned guest pointer on every case. The mock rejects stores outside the interval (including any store at length zero) without assuming a matrix write sequence. The separate 256 KiB case also checks each ascending zero word store and the final store count.

Build suggestions only; neither command nor test was run here:

```sh
shared=/path/to/research/checkpoints/2026-12-05-npu-startup-workers
out=$(mktemp -d)
cc -std=c11 -O2 -DW19_HOSTED -Wall -Wextra -Werror -I"$shared" \
    routine.c test.c -o "$out/test"
"$out/test"
clang --target=riscv32 -march=rv32imac -mabi=ilp32 -std=c11 -Os \
    -ffreestanding -fno-builtin -Wall -Wextra -Werror -I"$shared" \
    -c routine.c -o "$out/routine.o"
```
