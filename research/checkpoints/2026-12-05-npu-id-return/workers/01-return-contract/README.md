# W25 static return contract

`w25_contract.verify(parent_code, child_code, elf, spec)` accepts immutable bytes for the W24 and W25 raw CODE images and the linked W25 ELF. It returns a static edge/extent report or raises `ContractError`. The verifier does not open files or execute guest instructions. The other selector arm is inspected as bytes only.

## Receipt-pinned W24/W25 inputs

`actual_link_contract.actual_inputs()` is the read-only adapter for the offline host sandbox. It returns a JSON-serializable dictionary. Set `W25_PARENT_CODE`, `W25_CHILD_CODE`, and `W25_ELF` to the supplied local W24 raw CODE, W25 raw CODE, and W25 `return.elf`, respectively. The adapter reads only those inputs, checks all three whole-file SHA-256 pins against the W25 build receipt (`s10:6–12`), and verifies the named allocated ELF sections and their published hashes (`s10:36–51`):

| Section | PC | Bytes |
| --- | --- | ---: |
| `.return_hook` | `0x84004baa` | 4 |
| `.return_select` | `0x84058c00` | 24 |
| `.return_text` (`w25_put_owned`) | `0x84058c18` | 78 |

The receipt has whole-file hashes but no separate file lengths. Lengths are taken from the authenticated bytes. The CODE base is inferred from the first unequal byte of the pinned images: all bytes before the hook must match, and the hook's first byte changes from `0x83` to `0x6f`. The verifier then checks that mapping against the native anchors, zero window, ELF sections and *entire* CODE pair. ELF `e_entry` is checked as link metadata, not used as a boot or invocation PC.

For a compact JSON report, with the three host paths already set:

```sh
python3 -B -m actual_link_contract
```

The report gives the authenticated pins, decoded links and targets, the 106 overlay bytes matched to the ELF, and the number of unchanged CODE bytes outside those extents. Overlay size is not a count of individually changed bytes.

## Core API and checked properties

For independently pinned fixtures, pass a `Spec` with a CODE base, whole-file `Pin(size, sha256)` for each input, declared ELF entry, dispatch and C `Extent(pc, size)` in bytes, and C symbol name. Expected hashes must come from trusted metadata, not be derived from the files being authenticated. The core checks:

- **Native hook and preservation.** The original frame saves the ID in `s0` and the caller link; the four-byte acquire `JAL x1` at `0x84004ba6` reaches `0x840064b4` with link `0x84004baa`. The child replaces only that native word, `lhu a3,0x7ec(gp)` (`0x7ec1d683`), with a four-byte `JAL x0` to `0x84058c00`. The parent reservation `[0x84058c00, 0x84059000)` must be all zero. The child must match the ELF bytes throughout the overlay, and the parent at every CODE byte outside it, including window slack, native pop, acquire and release.
- **Ordinary return.** The zero edge of a branch comparing `a0` to zero moves `s0` into `a0`. In the recorded W25 layout, `JAL x1` at `0x84058c08` calls `w25_put_owned` at `0x84058c18`, linking to `0x84058c0c`. The instruction at the link is a no-link jump to native `0x84004c04`. That unchanged epilogue restores `s0`, caller `ra`, and `sp`, sets up the semaphore argument, and tail-jumps from `0x84004c12` to `0x8400651c` without replacing `ra`.
- **Other edge, static only.** The recorded replay at `0x84058c10` must be the exact displaced word. Its immediate no-link jump at `0x84058c14` must reach `0x84004bae`, the first undisplaced instruction. No extra dispatch instructions, shared tails, veneers, padding, or edges into the second half of a 32-bit word are accepted. A correctly declared RV32C entry can be halfword aligned.
- **Bounded ELF.** The core requires little-endian ELF32 RISC-V `ET_EXEC`, bounded ELF tables, and a defined `STT_FUNC` at the declared C extent. Nonempty allocated sections must be `AX PROGBITS` at the declared overlay addresses with matching file-backed RX `PT_LOAD` mappings. Segment padding is not copied. The core additionally supports `C.JAL` and a canonical `AUIPC ra` / `JALR ra,imm(ra)` call for generic inputs, and permits one section to cover adjacent dispatch and C extents. The actual adapter requires the recorded split layout and direct `JAL` instead.

## Tests

Python 3.8+, standard library only. By default the actual-host test is skipped; all other tests are in-memory and require no device, toolchain, packages, or network.

```sh
python3 -B -m unittest -v test_w25_contract test_actual_link_contract
```

The original negatives include a wrong destination register, mid-instruction halfword targets, and a missing replay word, with synthetic pins recomputed so the decoder is tested beyond the hash check. The adapter tests add a synthetic 4/24/78-byte layout, pin mismatch checks and rejection of a repinned CODE change outside the overlay.

Only in the offline host sandbox with all three paths set, opt into the real-file test:

```sh
W25_ACTUAL=1 python3 -B -m unittest -v test_actual_link_contract
```

Opting in with missing or incorrect files fails; it does not skip. Neither the baseline tests nor the real-file test were executed for this proposal.

## Evidence and limits

The native anchors come from the listing in `s2:29–37,65–70`; the exact native encodings are derived from that listing. The recorded W25 layout and byte constraints come from the build/validation code and receipt (`s6:19–24,37–64,94–108`, `s10`), the selector source (`s15:5–24`), and the linker script (`s17:1–13`). The selector edges and links are statically decoded from supplied bytes at verification time, not taken as observed execution from the source. The report establishes where a call links and where its continuation jumps **if the C body returns to that link**. It does not prove C behavior, ABI compliance, DATA or loader publication, semaphore arbitration, DMA retirement, or production eligibility. It does not start a hart, force a grant, exercise a failed lock, or reclaim any buffer.
