# W28 offline image contract

`contract.validate(elf, parent, child)` takes three `bytes` objects: a linked RV32 ELF32, W27 raw CODE, and candidate raw CODE. It returns a JSON-ready dictionary or raises `ContractError` (`ValueError`). No dependencies beyond Python 3's standard library.

- Raw CODE starts at `0x84000000` and both images must have the same length. File-backed, nonwritable executable (`AX PROGBITS`) sections must exactly tile the two stationary spans `[0x84004ccc,0x84004d0e)` and `[0x84004e76,0x84004f4a)` (66 and 212 bytes) and may occupy parts of `[0x8405b000,0x8405b800)`. Sections may not overlap. Every mapped ELF byte must match the candidate.
- In stationary CODE only the six designated four-byte site words may differ. Each must be replaced by a decoded `JAL x0` at an instruction boundary, targeting its own named `w28_*_route` entry in an executable island section. The original three W26 fill words must still redirect to their recorded targets. The three unchanged RV32 `C.JAL` calls must link to `0x84004eca`, `0x84004eee`, and `0x84004f2c`; their target PCs are decoded from the parent, not guessed. All other raw bytes, including the stationary gap, unused island space and file tail, must equal the parent.
- `elf_file_bytes` counts the entire ELF on disk; `elf_payload_bytes` counts just the mapped section bytes. `different_code_bytes` counts unequal parent/child byte positions and is split into `different_stationary_bytes` and `different_island_bytes`. A four-byte replacement need not change all four bytes.

## Run locally

```sh
python3 -m unittest -v
python3 contract.py /local/w28.elf /local/parent.code /local/child.code
```

With no positional arguments the CLI reads `W28_ELF`, `W28_PARENT_CODE`, and `W28_CHILD_CODE`. It opens only local, bounded regular files read-only and pins the recorded W27 parent SHA-256 before checking the triple. The library API is relative to its supplied parent so synthetic tests need no real image. No W28 digest is assumed. A successful CLI check prints the report; a refusal exits nonzero.

## Scope and evidence

- **s1:3,5** specifies the base, spans, six sites, adapter names, rejoin PCs, island, inherited fill destinations and getter links. **s2:7–31,62–86** records the earlier fill sites and patch sections. **s3:3–11** corroborates the direct parent CODE digest and W26 lineage. **s1:11** gives the local input variables.
- The checker is a section-overlay validator, not an ELF loader. It expects little-endian `ET_EXEC` with a static symbol table and 16/32-bit code in the checked ranges. It never applies segments or relocations. Inputs are capped at 64 MiB each. Nominal rejoin PCs are checked as instruction boundaries, not as proof of adapter control flow, register restoration, or runtime behavior.
- Tests construct synthetic ELF and raw CODE in memory. Neither the tests nor an actual-input run was executed in this proposal. Nothing is uploaded, loaded, or bound to a device.
