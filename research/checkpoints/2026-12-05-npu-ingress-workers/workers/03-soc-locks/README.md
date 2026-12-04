# Offline W1700K semaphore reconstruction

`soc_semaphore.c` maps `w19_sem_try_acquire_64b4` and `w19_sem_release_651c` to the entries at `0x840064b4` and `0x8400651c`. This is an access/return reconstruction, not a byte-identical patch.

## Contract from the listings

- **64b4 (s2:30–62):** Read the hart ID, then load one descriptor word. Use `slot = (word & 31) << 2`, `bank = (hart & 3) << 10` and `owner = (hart & 255) << 8`. Store `owner | 0x40` at `0x1ec03180 | slot`, then read from `0x1ec03000 | bank | slot`, both as words. Return 0 only when status bit 16 is set and bits 15:8 equal the **full** hart ID; otherwise return -1. The bit test avoids the decompiler's signed-shift expression.
- **651c (s3:20–41):** Read the hart ID, then load the descriptor word. Store `owner` at `0x1ec03200 | bank | slot`, and return 0. No status read, software owner/flag update, or hardware fence is in either entry. The tests issue this command only after a successful acquire on the same descriptor and hart.
- **Hart ID (s4:11–13):** Read `mhartid` (`0xf14`) on RV32. The hosted build routes the helper through the s7 call hook instead. The descriptor load and RV32 MMIO accesses are volatile.

**Wait distinction:** The acquire listing contains one store and one status load, not an unbounded software wait. Its jump at `0x8400651a` lands at the return epilogue. The fixtures with delayed grants therefore retry from the **hosted caller**, repeating the whole attempt until the real bit/owner check succeeds. Each attempt's failed or successful return is checked before the next. No retry limit, forged grant or added poll is present in the reconstructed routines; any physical bus wait is outside the evidence.

The hosted test checks each helper call, MMIO direction, address, width, payload/response, and return in order. It covers flag-clear status with a matching byte, the grant bit with another owner in the same bank, delayed and immediate grants, slots 0/18/31, all four banks, high descriptor bits masked out, and descriptor/canary preservation after every call. Unexpected or extra transactions fail the script. The fixture is not an arbiter, a timing model, or a differential run against the native image.

## Validation commands (not run here)

From this private proposal directory, build and run only the hosted executable:

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror -DW19_HOSTED \
  soc_semaphore.c test_soc_semaphore.c -o test_soc_semaphore
./test_soc_semaphore
```

For the freestanding branch, compile an RV32 object only; do not link it into firmware or run it on a device:

```sh
clang --target=riscv32 -march=rv32imac_zicsr -mabi=ilp32 -ffreestanding \
  -std=c11 -O2 -Wall -Wextra -Werror -c soc_semaphore.c -o soc_semaphore.rv32.o
```
