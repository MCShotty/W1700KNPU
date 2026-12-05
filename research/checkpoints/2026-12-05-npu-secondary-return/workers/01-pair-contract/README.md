# W27 offline ELF-to-CODE differ

`image_contract.validate(elf, parent, child)` takes three immutable `bytes` objects. It returns a JSON-ready report of section PCs, sizes, hashes and actual differing-byte counts, or raises `ValidationError`. It is read-only and uses only the Python 3 standard library.

```sh
python3 -m unittest -v test_image_contract
python3 image_contract.py ELF PARENT_CODE CHILD_CODE
```

The CLI can instead read the paths in `W27_ELF`, `W27_PARENT_CODE` and `W27_CHILD_CODE`. No receipt, separate reference ELF, or binary is included.

## Contract

The raw CODE base is `0x84000000`. The parent must match the W26 CODE SHA-256 in s1:3 and s3:3. The linked little-endian RISC-V ELF32 must have exactly these three allocatable, file-backed RX sections:

| Role | Address | Bounds |
|---|---:|---|
| Hook | `0x84004d22` | 4 bytes |
| Selector | `0x84059800` | 28 bytes |
| C body | `0x8405981c` | nonempty, halfword-sized, ending no later than `0x84059c00` |

s1:5 pins the geometry, not section-name spellings. The differ uses section addresses, not loader segments. It checks the original word `93 87 01 7e`, the non-linking hook JAL, and the full seven-word selector. The zero path passes `s0` in `a0`, links to the body, moves the return from `a0` to `a5` and jumps without link to the native mask at `0x84004d5a`. The other path is checked **statically only**: it preserves the old instruction and jumps without link to `0x84004d26`. s4 shows the predecessor's selector style, not W27 bytes.

Each child section must equal its ELF payload; every other raw byte must equal the parent. This preserves the native acquire and release sites and the mask/cursor-store sequence (s2:29–67). The adjacent secondary-pop entry at `0x84004d80` is also checked explicitly. The historical caller sites in s1:7 are covered by raw equality, not treated as evidence of loaded routes or actual visits.

The synthetic suite exercises the structural core with fixtures and rejects coherent but wrong ELF/child instruction pairs, malformed section layouts, and stray raw edits. The public entry point retains the real parent pin. Neither the suite nor a real image check was run here. This proves no C-body semantics, loader behavior or runtime outcome, and makes no claim of child/ELF authenticity against an independently pinned digest.
