# Proposed cold-wrapper prefix

`w17_setup_prefix` covers the first helper through RX init, including the two out-of-line prefix diagnostics. Both lookup paths load the same pointer word independently; the second load follows the ring0 diagnostic when taken. The two lookup results are stored as words before their zero tests. The native lookup remains authoritative (s2:48–68,82–101; s6).

The ROM arguments in s2 are `0x8400e3ae + 0xf000 - 0x692 = 0x8401cd1c` and `0x8400e3d8 + 0xf000 - 0x68c = 0x8401cd4c`; `0x8400e3a6 + 0xe000 - 0x36` and `0x8400e3d0 + 0xe000 - 0x60` both yield `0x8401c370`.

## ABI cut

- On target, `prefix.c` reserves x8 and omits the frame pointer. The first helper sees inherited s0; the prefix installs `0x3e9030fc` only after that call and before the second. Native helpers are assumed to preserve the RV32 callee-saved registers. C restores its incoming s0 on return; the bridge reinstates the native live value before rejoin. `W17_FIXED_S0` is an explicit build opt-in, not a check that the compiler honored the flags.
- The bridge creates no frame. At rejoin, `sp` is the original aligned wrapper `sp`, caller s0/ra are still stored at +8/+12, and a0 is the actual RX helper result. The no-link jump lands at `0x8400e37a`; the instruction there sets ra to `0x8400e37e` and invokes the selected gate. The native listing shows the unselected destination `0x8400f832`; the selected instruction must target `0x84047000` (s1:5; s2:69). No gate, READY, or tail logic is reproduced.
- The original helper-entry SP, return PCs, incidental a0 values between no-argument helpers, and other caller-saved registers are not guaranteed. The C frame may need extra stack headroom. The outer caller in s5:20–29 discards the wrapper result; this does not change the required a0 at the gate.

## Proposed build and checks (not run)

```sh
clang --target=riscv32 -march=rv32imac -mabi=ilp32 -std=c11 -Os \
  -Wall -Wextra -Werror -ffreestanding -fno-builtin -fno-stack-protector \
  -fno-pic -fno-jump-tables -fno-unwind-tables -fno-asynchronous-unwind-tables \
  -msmall-data-limit=0 -mno-relax -ffixed-x8 -fomit-frame-pointer \
  -DW17_FIXED_S0=1 -c prefix.c -o prefix.o
clang --target=riscv32 -march=rv32imac -mabi=ilp32 -mno-relax -c enter.S -o enter.o
ld.lld -m elf32lriscv --no-relax --build-id=none -T prefix.ld -o prefix.elf enter.o prefix.o
llvm-readelf -h -SW -s prefix.elf
llvm-objdump -d -M no-aliases --section=.cold_prefix prefix.elf

cc -DW17_HOSTED -std=c11 -O2 -Wall -Wextra -Werror \
  prefix.c test_prefix.c -o test_prefix
./test_prefix
```

Check that the ELF has only one nonempty allocatable section (AX `.cold_prefix`), the proposed entry and bound, absolute helper bindings, and no unresolved named symbols. Check the x8 transition, word accesses, preserved RX result, and final `jal x0,0x8400e37a` in the disassembly. The hosted test checks the ordered word-access and helper trace on all four combinations of zero/nonzero descriptors. It changes the stub pointer both during the first lookup and during the ring0 diagnostic to catch caching or an early reload. It does not test RV32 registers or the gate.

**Before any offline overlay:** check the actual qualified primary parent's manifest reservations, sections, and predecessor overlays against the linked range. In particular, check `primary_meta['entry'] + primary_meta['body_bytes'] <= 0x84055600`, all reserved ranges, and the actual unused parent slice; the ceiling in s4 is not a free-space proof. Verify the original prologue and the `jal ra,0x8400d1a0` preimage at `0x8400e336`, and decode the existing selected `jal ra,0x84047000` at `0x8400e37a`. Reject on any mismatch. Only a four-byte no-link detour at `0x8400e336` and the `.cold_prefix` bytes may differ in CODE; the selected callsite and the entire original tail stay unchanged. Parent and publication checks belong to the coordinator; this proposal neither modifies nor verifies any pair.
