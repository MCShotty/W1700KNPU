# W26 stationary boot initializer reference

`boot_reference.S` reconstructs the **original**, unredirected routine at `0x84004e76` through the return at `0x84004f48`. `boot_reference.ld` fixes its VMA and end. The reference is not a patch, a firmware image, or a standalone routine to run. The verifier and tests never execute guest instructions, simulate helper returns, or access a device.

## What is preserved

The instruction ordering is from **s2:57–125** (the decompilation at **s2:12–52** corroborates the effects). In particular:

- Four synchronization descriptor pairs are written as words: `(0x1c,0)` at `0x3e901b9c/a0`, `(0x1d,0)` at `0x3e901ba8/ac`, `(0x13,0)` at `0x3e901bb8/bc`, and `(0x14,0)` at `0x3e901bc4/c8`. The 16-byte frame and the `ra`/`s0` saves retain their positions among these stores.
- After the `0x8a` getter, the routine publishes at `gp+0x7e0` and index-fills `0x4000` halfwords. Its `sh` is at `0x84004ed2`. Before the `0x12` getter it clears halfwords at `0x3e901ba4` and `gp+0x7d8`. The `0x12` result goes to `gp+0x7dc`, followed by the `0x7000`-halfword index fill whose `sh` is at `0x84004ef6`.
- The wait computes the address of the resident slot at `0x3e90469c`, loads it, and skips the delay only on a nonzero value. On zero it invokes the native delay with `100`, reloads the same slot, and retries on zero. The original 32-bit `jal` is at `0x84004f12`, targets `0x8400420a`, and links to `0x84004f16`. There is no timeout, injected slot write, or replacement helper in the reference. After the wait, the `sh` at `0x84004f1e` clears `0x7000` halfwords using the end pointer `start+0xe000` bytes. All three loops use advancing, ordered halfword stores.
- After the `0x1d` getter, the routine reloads `ra`/`s0`, publishes at `0x3e901bc0`, clears halfwords at `0x3e901bb4` and `gp+0x7ec`, returns zero in `a0`, restores `sp`, and returns at `0x84004f48`.

All three getter calls are RV32 **`c.jal`**, not `call` pseudos or unlinked jumps:

| Getter ID | Call PC | Native target | Native `ra` link |
|---|---|---|---|
| `0x8a` | `0x84004ec8` | `0x84005200` | `0x84004eca` |
| `0x12` | `0x84004eec` | `0x84005200` | `0x84004eee` |
| `0x1d` | `0x84004f2a` | `0x84005200` | `0x84004f2c` |

The separate `0x84004e1c` reinitializer and W26 replacement sites are not part of this reference. Per **s1:3–7**, the two tables are distinct, and `0x7000` is an initializer bound, not evidence of the live allocation limit.

## Encoding and link contract

- Little-endian RV32IMAC, ILP32, compressed instructions enabled, no assembler/linker relaxation. Link the single object at VMA `0x84004e76`, with two-byte instruction alignment and no prefix or tail padding. The AUIPC immediates are literal; their arithmetic depends on the original instruction PCs (modulo 32 bits). `gp` and the caller's stack are incoming ABI state, not set up by this file. **s4:23–34** gives `gp=0x3e9013a8` for its offline fixture; the reference only encodes the observed `gp` offsets.
- The getter symbol is a section-relative address anchor `entry+0x38a` so an assembler can keep the calls compressed before link. The script checks that the anchor resolves to `0x84005200` and supplies `0x8400420a` as the delay symbol. Neither helper is linked in or implemented. `ENTRY` is ELF metadata only. **s5:1–12** is precedent for a fixed-VMA section with link assertions, not evidence for this routine's operands.
- **Observed:** s2 ends with `ret` at `0x84004f48`; it does not give the final raw parcel or successor PC. **Inferred:** `c.jr ra` (`82 80` little-endian), hence the exclusive end `0x84004f4a`, 69 instructions and **212 bytes**. As corroboration, **s3:40** prints the same alias at `0x84004d0c`, and **s1:3** identifies the next entry at `0x84004d0e`. The final width is an explicit hypothesis checked by the exact verifier, not a reported byte capture.

Optional local build with an existing GNU RISC-V binutils toolchain that supports RV32 (substitute its prefix):

```sh
riscv64-unknown-elf-as -march=rv32imac -mabi=ilp32 -mno-relax -o boot_reference.o boot_reference.S
riscv64-unknown-elf-ld -m elf32lriscv --no-relax --build-id=none -T boot_reference.ld -o boot_reference.elf boot_reference.o
python3 w26_bootref.py --elf boot_reference.elf
```

To verify just the payload, GNU `objcopy -O binary -j .text.boot_reference boot_reference.elf boot_reference.bin` extracts the section; `python3 w26_bootref.py --section boot_reference.bin` checks the bytes, **not** where they were linked. The ELF path also checks the section VMA and entry, and is a section-table check, not a loader or a validation of a memory map.

## Verification and tests

Python 3.10+; standard library only. The baseline is entirely local and uses no hardware, network, toolchain, or external binary inputs:

```sh
python3 -m unittest -v test_w26_bootref
python3 w26_bootref.py
```

With no arguments, the verifier only decodes the internal **s2-derived byte witness** and checks its control topology and links. In particular, that mode does not claim to have assembled the `.S`. Given a candidate, `verify_section` requires literal equality of the whole span, not a matching disassembly, control shape, return value, or hash alone. It reports the first differing byte address and section-relative offset. Tests construct all input bytes in memory and include `c.xor a0,a0` in place of `c.li a0,0`: same width, control flow and register result, but rejected by the exact verifier. They also cover an unlinked getter jump, a missing wait retry, a missing or widened RET, trailing data, and an ELF at the wrong VMA.

An optional `--native-code ROLE FILE` mode allows corroboration with an already-local full raw CODE file. It enforces the **s4:16–26** SHA-256 pin for `production`, `w20`, or `retail` before slicing by CODE base `0x84000000`. It does not accept a snippet as native proof. If used with `--elf` or `--section`, the report distinguishes agreement with the reconstructed witness from equality to the pinned native span. Input reads are restricted to regular files with size caps; there is no deployment or alteration of inputs.

This is static verification only. No startup publication, wait retirement, helper behavior, live ownership transition, or physical endpoint binding is exercised or inferred. Neither the build nor the tests were run for this proposal.
