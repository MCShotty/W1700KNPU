# Original stationary wrapper reference

This is an offline reconstruction of the **original** six public RV32IMAC wrappers in the W28 parent described by s1. It is not the W29 routed form. It covers 142 bytes in six named sections. The native setters, diagnostic implementation, and diagnostic string contents are not linked into the reference. No request generation, device interaction, physical binding, or change to firmware is involved.

## Byte and call contract

Rows are in nominal request order. Each load reads offset 8 of the already validated local snapshot. `lbu` zero-extends one byte into `a0`; `c.lw` supplies the full RV32 word to `a0`. Argument width and instruction length are distinct. Each setter call is a four-byte `jal ra`, so its nested link is the instruction at JAL PC + 4.

| Request / section suffix | Entry VMA | Span (bytes) | Load (argument / instruction bytes) | Setter JAL PC → target | Setter link | Wrapper `c.jr ra` PC |
|---|---|---:|---|---|---|---|
| 18 / `band0` | `0x8400ff88` | 20 | `lbu`, 1 / 4 | `0x8400ff90` → `0x8400dcc0` | `0x8400ff94` | `0x8400ff9a` |
| 32 / `txcheck` | `0x8400fb84` | 48 | `c.lw`, 4 / 2 | `0x8400fba6` → `0x8400e30e` | `0x8400fbaa` | `0x8400fbb2` |
| 8 / `pkt` | `0x8400febe` | 18 | `c.lw`, 4 / 2 | `0x8400fec4` → `0x8400dbbe` | `0x8400fec8` | `0x8400fece` |
| 23 / `txpkt` | `0x8400fb2e` | 18 | `c.lw`, 4 / 2 | `0x8400fb34` → `0x8400e2bc` | `0x8400fb38` | `0x8400fb3e` |
| 7 / `ba` | `0x8400feac` | 18 | `c.lw`, 4 / 2 | `0x8400feb2` → `0x8400dc0e` | `0x8400feb6` | `0x8400febc` |
| 12 / `force` | `0x8400ff0c` | 20 | `lbu`, 1 / 4 | `0x8400ff14` → `0x8400dace` | `0x8400ff18` | `0x8400ff1e` |

All six allocate a 16-byte frame and save incoming `ra` at `12(sp)`. On the normal path they restore it, set `a0 = 1`, restore `sp`, and return to the wrapper's caller. That outer return address is not either of the fixed nested call links. The constant `1` is the wrapper's software result, not evidence of device retirement.

### TXcheck has two different calls

1. TXcheck saves `s0` at `8(sp)`, holds the snapshot pointer in `s0`, and sets the diagnostic arguments. From s3, `a2 = 0xbe` (190); the `a1` name reference is `0x8400fb8e + 0xd000 + 0x526 = 0x8401d0b4`, and the `a0` format reference is `0x8400fb96 + 0xd000 + 0x6ae = 0x8401d244`. The decompilation labels them `"wifi_mail_set_wait_tx_buf_check_addr"` and `"%s:%d !!!!! \n"`; the verifier checks the references, not the string bytes.
2. The **diagnostic** JAL at `0x8400fba0` calls `0x840048f4` with `ra = 0x8400fba4`. This link lands on the two-byte `c.lw a0,8(s0)` that loads the actual setter argument. The diagnostic return value is not used as that argument.
3. The **setter** JAL at `0x8400fba6` calls `0x8400e30e` with `ra = 0x8400fbaa`. This link lands on `c.lwsp ra,12(sp)` in the epilogue. TXcheck also restores `s0` at `0x8400fbac`. Its `c.jr ra` at `0x8400fbb2` uses the outer caller's saved link, not either nested link.

## Build and verify locally

Use GNU RISC-V binutils and Python 3.9 or newer. `reference.S` uses explicit compressed instructions and a 32-bit J-format `.insn` for each native JAL. Those calls have `R_RISCV_JAL` relocations; the two AUIPC/ADDI pairs use paired PC-relative relocations. No original image is needed to build. Relaxation stays off, and halfword-aligned 32-bit instructions need no padding.

```sh
tool=${RISCV_PREFIX:-riscv64-unknown-elf-}
"${tool}as" -march=rv32imac -mabi=ilp32 -o reference.o reference.S
"${tool}ld" -m elf32lriscv --no-relax --build-id=none -T reference.ld -o reference.elf reference.o
python3 stationary.py --elf reference.elf
```

`reference.o` is relocatable. `reference.ld` resolves the external symbol addresses, places each `.ref.*` section at its original software VMA, and asserts each span size. The sections are the byte deliverable; do not flatten the ELF to a gap-filled binary. It is not a runnable image.

The verifier extracts the six named executable sections from the linked ELF32 reference and checks their VMAs, sizes, and bytes. It independently decodes payload loads, direct JALs and their links, TXcheck's diagnostic argument setup, and each return sequence. Its JSON report gives address fields as integers and lists the diagnostic and setter as separate call records. It emits no image data. For a direct-parent flat CODE artifact **already present locally**, the equivalent fixed-offset comparison is:

```sh
python3 stationary.py --elf reference.elf --parent-code "$W29_PARENT_CODE"
```

`--parent-code` can also be used on its own. It maps the fixed six VMAs relative to `0x84000000` and requests only those spans. Matching the spans does not authenticate the whole file or establish its role. The experimental child and shipping comparator are not substitutes for the original parent.

Library entry points: `reference_bytes()` builds the independent ISA byte oracle, `extract_reference_elf(image)` and `extract_parent_code(stream)` return `{name: bytes}`, and `verify_spans(spans)` raises `VerificationError` on disagreement or returns the decoded report. The ELF reader is section-based and specific to this reference layout, not a loader or a general firmware extractor.

```sh
python3 -m unittest -v test_stationary
```

The tests compare the encoder with a separately transcribed hex fixture, assert the six load widths, seven native calls and their links, and all return sequences, and check extraction and mismatch rejection with disposable synthetic fixtures. The build test assembles and links in a temporary directory and compares the final sections to that same literal fixture. It skips if GNU `as` and `ld` for the selected `RISCV_PREFIX` are unavailable; relocation counts are checked if the matching `readelf` is also present.

## Evidence and limits

- **Observed in the catalogue:** s1 lines 3, 5–12 and 16 give the original spans, CODE base, widths, links, and parent/child distinction; s2–s7 supply the instruction listings for `band0`, `txcheck`, `pkt`, `txpkt`, `ba`, and `force`, respectively.
- **Derived from the listings:** little-endian RV32IMAC encodings and the AUIPC target addresses. The listing PCs imply a two-byte `ret` (`c.jr ra`) and a four-byte `li a2,0xbe` (`addi a2,zero,190`). The independent oracle and linker relocations are two constructions of those bytes, not a measurement of an original binary.
- **Unverified here:** the tests and build were not run, and no comparison with local parent CODE was performed. There are no claims about a native setter's behavior, a runtime trace, or hardware correspondence.
