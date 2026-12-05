# W25 stationary ordinary ID-put reference

`put_reference.S` is the unchanged source from the host's byte-identical W24
reference build. It reconstructs `[0x84004b96, 0x84004c16)`: 128 bytes, with
20 compressed and 22 four-byte instructions. It does not implement the W25
redirection or replace any caller or callee. The linked output is a comparison
artifact, not an image to run or install.

## Basis and critical evidence

- **Observed listing:** s2 lines 28–70 give the native instruction PCs and
  operands. s3 and s4 corroborate the original acquire and release entry PCs.
  s1 gives ordinary-call context; neither the W25 patch nor the W23 material
  in s5 is a byte baseline for this routine.
- **Derived from the listing and RV32 encodings:** acquire is `jal ra` at
  `0x84004ba6` to `0x840064b4` (delta `+0x190e`, word `0x10f010ef`). Its link
  is `0x84004baa`, occupied by the original four-byte `lhu a3,0x7ec(gp)`
  (word `0x7ec1d683`). The optional-stats `c.beqz` at `0x84004bfc` targets
  the restore at `0x84004c04`. After restoring `s0`, `ra`, and `sp`, the tail
  at `0x84004c12` is `jal zero` to `0x8400651c` (delta `+0x190a`, word
  `0x10b0106f`), so it leaves the original caller's `ra` intact.
- Each `auipc` has encoded high immediate `0xba8fd`. Add the signed low
  immediate to the result at the **AUIPC's own PC**, modulo `2^32`:

  | AUIPC PC | Low consumer | Signed low | Resolved address |
  | --- | --- | ---: | --- |
  | `0x84004b9c` | `addi` (acquire argument) | `+0x28` | `0x3e901bc4` |
  | `0x84004bc2` | `addi` (total load address) | `-0x12` | `0x3e901bb0` |
  | `0x84004bd8` | `addi` (stats pointer address) | `+0x330` | `0x3e901f08` |
  | `0x84004bf0` | `sw` (total store) | `-0x40` | `0x3e901bb0` |
  | `0x84004c08` | `addi` (release argument) | `-0x44` | `0x3e901bc4` |

For the ordinary path, the listing reads the 16-bit cursor at `gp+0x7ec`,
the word capacity at `gp-0x7e8`, and the table pointer at `gp+0x7dc`. It
stores the saved ID as a halfword at `table + 2 * old_cursor`, then increments
the word total, stores the halfword next cursor, and increments the word at
`stats+0x4c` only if the loaded stats pointer is nonzero. The cursor math
truncates `old_cursor+1` to 16 bits and replaces it with zero if it equals
capacity. The source preserves the original arithmetic and memory order.

## Standalone build and extraction

Use an already-installed little-endian GNU RISC-V binutils with RV32IMAC and
ILP32 support (`CROSS` is the executable prefix). The entry is halfword-aligned,
not word-aligned. Link at the exact virtual address; the absolute symbols below
resolve operands only. No startup code, callee bodies, data sections, or C
runtime are needed. Use explicit `c.` instructions for two-byte encodings,
`norvc` for four-byte groups, and disable relaxation in both stages (including
possible GP-relative substitutions). The linked ELF is only a section container.

```sh
cat > put_reference.ld <<'EOF'
OUTPUT_ARCH(riscv)
ENTRY(put_reference)
w25_native_acquire = 0x840064b4;
w25_native_release = 0x8400651c;
w25_id_lock = 0x3e901bc4;
w25_id_total = 0x3e901bb0;
w25_id_stats_ptr = 0x3e901f08;
SECTIONS
{
  .text.put_reference 0x84004b96 : { KEEP(*(.text.put_reference)) }
  ASSERT(ADDR(.text.put_reference) == 0x84004b96, "wrong section VMA")
  ASSERT(put_reference == 0x84004b96, "wrong put entry")
  ASSERT(SIZEOF(.text.put_reference) == 0x80, "wrong put size")
}
EOF
CROSS=${CROSS:-riscv64-unknown-elf-}
"${CROSS}as" -march=rv32imac -mabi=ilp32 -mno-relax -o put_reference.o put_reference.S
"${CROSS}ld" -m elf32lriscv --no-relax --build-id=none -T put_reference.ld \
    -o put_reference.elf put_reference.o
"${CROSS}objcopy" -O binary --only-section=.text.put_reference \
    put_reference.elf put_reference.bin
```

## Offline unit tests

Run with `W25_ACTUAL` unset for the default suite. Only Python 3 and its
standard library are required; there is no toolchain, guest execution, or host
input dependency.

```sh
python3 -m unittest -v test_w25_stationary test_actual_reference
```

The original verifier tests still cover the length walk, same-width operand
corruptions, file pin and range checks, and exact comparison. The arithmetic
mutation keeps the first byte at `0x84004bb4`; the mismatch is correctly
expected at `0x84004bb5`. Adapter tests use synthetic raw CODE and a minimal
ELF container, and check whole-file pins, the ELF address and bytes, receipt
agreement, and rejection of changes outside the word or a different jump.
Unchecked arithmetic slots in the synthetic baseline are NOPs, not native code.

## Opt-in actual inputs

In the offline host sandbox (s6), use these local, read-only inputs:

| Variable | Input |
| --- | --- |
| `W25_HERE` | Checkpoint directory containing `REFERENCE.json` (s15). |
| `W25_REFERENCE_ELF` | Linked stationary reference ELF corresponding to the receipt's `elf` hash, not the W25 candidate ELF. |
| `W25_PARENT_CODE` | Raw W24 experimental CODE, not selected production CODE or DATA. |
| `W25_CHILD_CODE` | Raw W25 experimental CODE of the matched pair. |

```sh
W25_ACTUAL=1 python3 -m unittest -v test_actual_reference
python3 actual_reference.py  # print the JSON result for the same local inputs
```

`actual_reference.actual_inputs()` returns the same JSON-serializable summary
without printing. It pins both complete CODE files against s11 `build.parent_code`
and `build.code` (corroborated in s12), checks the receipt's pair ID and geometry,
and checks the whole ELF hash against the receipt. It uses the common flat
CODE mapping in s7: the file offset is located independently of the ELF by the
known W24 `lhu` word and the receipt's 128-byte `original` SHA-256. The match
must be unique, and W25 must pass at that same offset. No guessed file offset
or assumed ELF section name is needed.

The original verifier checks all 42 boundaries and the critical operands. The
adapter extracts the file-backed executable ELF range by VMA and compares
**all 128 bytes** to W24. It compares all 124 stationary bytes in the W25
window, requires the sole changed instruction to be the four-byte no-link JAL
at `0x84004baa` to `0x84058c00`, and checks the W25 slice against the receipt's
`candidate` hash. This is a delta check **within the put range**, not a claim
that the rest of W25 matches W24. The receipt's source and linker hashes are
build provenance; the adapter does not reopen their paths.

To compare a fresh local build independently of the receipted ELF, use the
original W24-only CLI with the whole W24 CODE pin and its trusted put offset
(e.g. `file_offset` reported by the actual-input check):

```sh
python3 w25_stationary.py "$W25_PARENT_CODE" --sha256 "$W24_CODE_SHA256" \
    --offset "$W24_PUT_OFFSET" --assembled put_reference.bin
```

Omit `--assembled` for the pinned boundary and operand check alone; only the
full comparison establishes byte identity.

**Test status and limits:** The prior host build matched the 128-byte W24
window, as reported with s15. The revised tests and new adapter have not been
run by the author. These checks do not execute guest instructions, alter
lock status, contact hardware, or reuse device-owned buffers. Static equality
cannot establish arbitration or DMA retirement.