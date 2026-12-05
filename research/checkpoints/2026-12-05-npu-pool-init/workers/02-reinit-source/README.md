# Stationary public reinitializer (W26, 4e1c)

`reinit_reference.S` is the full caller at **`[0x84004e1c, 0x84004e76)`**: 90 bytes, 9 compressed and 18 32-bit instructions. It does not include the boot initializer starting at `0x84004e76`. The table pointer comes from the word at `gp+0x7e0`, not the regular table at `gp+0x7dc`. The original `sh` at `0x84004e42` writes indices `0..0x3fff` in order as halfwords. The loop then falls through at `0x84004e4e`; the halfword zero stores at `0x84004e5a` and `0x84004e5e` clear `0x3e901ba4` and `gp+0x7d8`, respectively, before the first release.

| Transfer PC | Native destination | Descriptor in `a0` | Link written to `ra` |
|---|---|---|---|
| `0x84004e28` | acquire `0x840064b4` | A `0x3e901ba8` | `0x84004e2c` |
| `0x84004e34` | acquire `0x840064b4` | B `0x3e901b9c` | `0x84004e38` |
| `0x84004e62` | release `0x8400651c` | A `0x3e901ba8` | `0x84004e66` |
| `0x84004e72` | release `0x8400651c` | B `0x3e901b9c` | none (`jal zero`; `ra` and `sp` already restored) |

These are direct transfers to the original helper entries, not PLT calls, replacement helpers, or stubs. The reference is the original body, **not** the W26 loop-adapter patch.

## Link at the original VMA and check

In a local scratch directory with the proposal files, use Clang's integrated assembler for RV32IMAC/ILP32 and link the single object with LLD:

```sh
cat > reinit_reference.ld <<'EOF'
ENTRY(reinit_reference)

w26_reinit_desc_a = 0x3e901ba8;
w26_reinit_desc_b = 0x3e901b9c;
w26_reinit_cursor = 0x3e901ba4;
w26_native_acquire = 0x840064b4;
w26_native_release = 0x8400651c;

PHDRS {
    reference PT_LOAD FLAGS(5);
}
SECTIONS {
    .text.reinit_reference 0x84004e1c : {
        KEEP(*(.text.reinit_reference))
    } :reference
    ASSERT(ADDR(.text.reinit_reference) == 0x84004e1c, "wrong section VMA")
    ASSERT(reinit_reference == 0x84004e1c, "wrong public entry VMA")
    ASSERT(SIZEOF(.text.reinit_reference) == 0x5a, "wrong body size")
}
EOF

clang --target=riscv32-unknown-elf -march=rv32imac -mabi=ilp32 \
    -fintegrated-as -mno-relax -c reinit_reference.S -o reinit_reference.o
ld.lld -m elf32lriscv --no-relax --build-id=none -z max-page-size=4096 \
    -T reinit_reference.ld -o reinit_reference.elf reinit_reference.o
python3 w26_reinit.py reinit_reference.elf
```

The entry field is a placement marker. The ELF contains no implementation of the helpers and is not a runnable image. The symbol assignments resolve the instruction relocations only. Keep both assembly and link relaxation disabled, and keep the explicit `c.*` instructions and `.option norvc` regions. This includes `c.addi sp` rather than `c.addi16sp`, and the 32-bit `jal zero` rather than `c.j`. Each `%pcrel_lo` names its own AUIPC anchor. At these VMAs the five pairs have upper field `0xba8fd` and lows `-0x276`, `-0x290`, `-0x2a6`, `-0x2b2` (SH), and `-0x2cc` in instruction order.

The checker first verifies the named section and file-backed RX segment mapping at the original VMA. It checks each instruction's PC, size, opcode and operands, derives the descriptor/clear addresses and transfer links, and requires equality of all 90 bytes to the listing-derived oracle. It exits nonzero on a mismatch. This accepts the standalone little-endian ELF32 layout above, not arbitrary firmware containers. Its limits are 1 MiB, 64 program headers, and 256 section headers.

For offline reuse, `check_elf(image_bytes)` verifies a reference ELF and `check_body(body_bytes, vma=...)` verifies an exact slice whose VMA the caller already knows. Both return a `ReinitReport` or raise `CheckError` on a mismatch. `extract_elf_body(image_bytes)` checks placement and extracts the slice without checking its instruction contents.

## Baseline tests

```sh
python3 -m unittest -v test_w26_reinit
```

Python 3.10+ and its standard library suffice. The tests construct their own body bytes and ELF envelope in memory. No network, clang/LLD, hardware, ELF file, or native binary input is needed for the baseline. The host assembly/byte check is the separate step above.

## Evidence and limits

- **Observed:** s2:28–54 gives the full instruction listing; s2:10–22 and s1:3–7 distinguish the table, clears, and synchronization order from boot initialization. s3:1 and s4:1 identify the native helper entries. s5 is a precedent for the stationary source and relocation style, not evidence of this body's bytes.
- **Derived:** the exact byte oracle, link addresses, and PC-relative relocations are reconstructed from the listing and RV32IMAC encodings. The host comparison checks against that oracle, not against a separately captured firmware image. This proposal has not been assembled, linked, run, or deployed; the tests have not been run.
- **Scope:** file-only verification, with no helper execution or endpoint binding. Any project fixture use remains limited to the original public entry and unmodified helpers on healthy, initialized, fresh pre-use CPU-owned state. No live resets, in-flight or device-owned data, failed locks, forced grants, or hardware mappings.
