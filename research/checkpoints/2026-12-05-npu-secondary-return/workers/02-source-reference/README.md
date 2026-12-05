# Stationary native secondary return

`put_reference.S` is the unchanged public producer at `[0x84004d0e, 0x84004d80)` (114 bytes, 39 instructions), not the regular pool return or the secondary pop. It retains `addi a5,gp,0x7e0` at `0x84004d22`; no selector or patched return is included. Scope is s1's ordinary CPU-held ID, below `0x4000`, in the guarded secondary table with room and no duplicate token. This is a static reference, not a runnable harness; the helpers are address symbols, not implementations.

**Evidence.** s2:29–67 supplies the instructions and their boundaries; the verifier words are derived from that listing, not extracted firmware. The explicit instruction widths, non-relaxing relocations and pinned VMA follow the pattern in s3/s4. The native call at `0x84004d1e` links to `0x84004d22` and targets `0x840064b4`; the release at `0x84004d7c` is a no-link JAL to `0x8400651c`. Both pass `0x3e901ba8` in `a0`.

**Order.** The listing loads the table pointer (`gp+0x7e0`), cursor halfword (`gp+0x7d8`), total word (`gp+0x7e4`) and optional stats pointer (`0x3e901f08`) before storing the ID. The total store sits between the narrowing shifts on the incremented cursor, before the optional `+0x18` counter update. The mask block starts at `0x84004d5a` with `C.LUI` for `0x4000`, then SUB/SLTU/NEG form `-(next16 != 0x4000)`. The `s0` and `ra` restores precede the AND at `0x84004d6c`, then `SH` writes the cursor at `0x84004d6e`, before release setup, stack adjustment and tail.

## Build and check locally

```sh
riscv64-unknown-elf-gcc -march=rv32imac -mabi=ilp32 -mno-relax -c \
  put_reference.S -o put_reference.o
riscv64-unknown-elf-ld -m elf32lriscv --no-relax -T put_reference.ld \
  -o put_reference.elf put_reference.o
python3 -m unittest -v test_stationary
python3 stationary.py --reference-elf put_reference.elf
```

Both verifier inputs are optional and local. `--parent-code` (or `W27_PARENT_CODE`) checks the entire CODE SHA-256 against s1 before slicing at base `0x84000000`. `--reference-elf` (or `W27_REFERENCE_ELF`) maps the range through an executable, file-backed `PT_LOAD` in a linked little-endian RV32 ELF. Each supplied body must match the listing-derived oracle byte for byte; the verifier also checks the full width/boundary sequence, call/tail, address pairs, stats branch and mask/restore/cursor window. With neither input, `python3 stationary.py` reports a listing-only self-check, not binary verification.

The tests require only Python 3 and use synthetic byte strings. The build, tests and comparisons against local binaries have not been run for this proposal.
