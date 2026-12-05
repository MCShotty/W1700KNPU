# W26 offline image contract

`w26_contract.py` validates an RV32 ELF and the corresponding flat parent/child `CODE` pair. It does not produce, load, or execute a firmware image. It has two separate profiles: the original independent `.w26.*` proposal and the recorded W26 build. A pass in one profile is not a pass in the other.

## Recorded W26 layout

Addresses below are **linked VMAs**, not ELF offsets or hardware endpoint addresses. Old little-endian `SH` encodings and native continuations are from **s1–s3, s7**. The actual symbols and extents are from **s11, s16, s18–s19**.

| Path / section | Original store VMA | Old bytes | Route VMA | Linked C callee | Native join VMA |
|---|---:|---|---:|---|---:|
| Boot auxiliary, `.hook_small` | `0x84004ed2` | `23 10 f5 00` | `0x84059000` | `w26_index_fill` | `0x84004ede` |
| Boot regular, `.hook_regular` | `0x84004ef6` | `23 10 f5 00` | `0x840590a0` | `w26_index_fill` | `0x84004f02` |
| Boot resident scratch, `.hook_zero` | `0x84004f1e` | `23 90 07 00` | `0x84059140` | `w26_zero_fill` | `0x84004f28` |
| Independent auxiliary reinit, `.hook_reset` | `0x84004e42` | `23 10 f7 00` | `0x840591e0` | `w26_index_fill` | `0x84004e4e` |

Each hook is exactly one 32-bit `JAL x0`. `routes.S` is the recorded assembly specification (s18), separate from the earlier `w26_adapters.S` proposal. In `.pool_routes` the checker verifies the save/restore and argument/recovery instructions, the single `JAL ra` in each route to the correct function entry, and the final `JAL x0` to the exact native join. The two required C symbols, `w26_index_fill` (28 bytes) and `w26_zero_fill` (30 bytes), cover `.pool_text` at `0x84059284` and `0x840592a0`, respectively. The verifier checks extents, targets and pins; it is not a C semantics verifier.

Boot at `0x84004e76` retains the original three linked getter calls with arguments `0x8a`, `0x12`, `0x1d`, descriptor and pointer publication, the resident-pointer wait, and the original epilogue. In particular the scratch route is after the original nonzero check. Reinit at `0x84004e1c` fills only the auxiliary table, following the two original linked acquisitions; it preserves the cursor clears, linked release A and no-link release B tail. Both profiles guard the native joins and old loop tails. The old loop suffixes remain in the image, but the new routes rejoin past them. The auxiliary table, regular W25 pool and W20 startup ring are distinct. `0x7000` is a fill count, not an inferred live allocation limit.

## File extent versus overlay versus actual differences

- Both profiles require a bounded little-endian ELF32 RV32C/ILP32 `ET_EXEC`, with entry metadata `0x84004ed2` (not a public entry). Every allocated section must be a named, bounded RX `PROGBITS` section of the selected layout. Unknown allocations are rejected even when empty or `NOBITS`. The checker checks file extents, alignment, nonoverlap and named function extents; it does not apply relocations. When present, actual-format program headers must map the approved sections consistently; a LOAD may group sections, but padding and metadata never authorize any CODE changes.
- The actual authorized spans are four hooks (**16 bytes**), `.pool_routes` (**644 bytes**), and `.pool_text` (**58 bytes**): **718 linked section bytes**. The recorded raw pair has **670 unequal byte positions** (s11); the remaining 48 positions inside the overlays have the same byte value. The source *file* lengths, including `fill.c`, `pool.ld` and `routes.S`, are separately measured and pinned by the adapter. The native-retained byte counts in `SOURCE.json` (s15) refer to different reference ELFs, not to the actual payload or delta totals.
- Each parent/child CODE file has the same length. The actual flat origin is `0x84000000`, and the recorded length is 1,099,244 bytes (s17). With that origin, `code_offset = section_vma - code_base`. The report separately gives the **whole ELF file length**, ELF section file offsets, linked VMAs, flat CODE offsets, and runs of unequal bytes. Headers, symbols, gaps and unused window bytes are not overlays. The child must equal the exact ELF payload inside each approved span and match the parent **everywhere else**, including the W25 path, the unused window and the file suffix.
- Both profiles check that the whole parent `[0x84059000, 0x84059800)` window is zero. Its prechecked reservation status (s1, s7) is a premise, not a device-memory conclusion from those zeros. Native old words, links, joins and unchanged bytes are checked independently of digests. The actual API additionally pins the whole ELF, parent and child CODE, and each of the six payloads.

## Use and tests

Python 3.10+, standard library only. The baseline suites build both layouts in memory; the C payload stand-ins and raw fixtures are not runnable firmware. No binaries, network, compiler or hardware are needed:

```sh
python -m unittest -v test_w26_contract test_actual_image
```

For the recorded shape, use `inspect_actual_elf(elf_bytes)` for bounds, symbols and edges, or `validate_actual(elf_bytes, parent_bytes, child_bytes)` for the pinned exact overlay. The latter returns an `ActualValidationReport` with `delta`, the function extents and the four routes. Alternate `ActualPins` or a different `code_base` are for independent offline fixtures and controls, not evidence of a canonical match. The tests re-digest altered objects where applicable, so incorrect `rd`, VMA/width, hidden allocations, wrong calls/joins and outside-span edits must be refused for structural reasons, not just because their file hashes changed.

### Optional checks of existing local artifacts

Set `W26_ROOT` to the checkout used for the literal `firmware/npu/pool-init` source paths, `W26_HERE` and `W25_HERE` to the two checkpoint directories, and `W26_ELF`, `W26_PARENT_CODE`, `W26_CHILD_CODE` to the three existing offline files. The W26 parent is the **W25 return image**, not the production image. `actual_image.actual_inputs()` reads exactly those files, the two `PAIR.json` records, and W26 `BOOT.json`. It does not discover inputs, import the project runtime, run a producer, or read `DATA`. The optional CLI emits metadata/counts only, not image payloads:

```sh
W26_ACTUAL=1 python -m unittest -v test_actual_image
W26_ACTUAL=1 python actual_image.py
```

The cold record is checked against the verified CODE fingerprints and matching PAIR, not an exact BOOT digest. The verifier checks the three boot fill counts (16,384 / 28,672 / 28,672 halfwords), normalized fill hashes, native rejoins, actual child C entries and linked return PCs, original wait structure, and downstream recorded counts. Expanded `sequence` records on both sides must match the producer's order, including **15 fixed stores** (eight descriptor fields, three pointer publications and four cursor clears). A legacy record with no `sequence` on either side reports that count as unavailable, not zero; partial or inconsistent expansions fail. This is a check of an existing nonphysical observation (s8, s10, s17), not a replay, cold-entry simulation, or evidence about reinit execution.

### Original independent proposal

`inspect_elf`, `validate`, `validate_files`, and the `w26_contract.py` CLI still use the original layout in `w26_adapters.S`, `w26_loops.c`, and `w26.ld`. That profile has four separate 4-byte hooks, four separate 32-byte adapters at `0x84059000/40/80/c0`, and two bounded, opaque loop sections starting at `0x84059100` and `0x84059400`. If supplied, its program headers must be the original one exact RX LOAD per allocated section in VMA order. The raw comparison defaults to the W25 CODE pin (s5); an independent fixture can supply `expected_parent_sha256`. To pin the opaque bodies use `loop_sha256` with both original names, or both CLI loop hashes. No source fixture or optional artifact weakens those checks.

```sh
python w26_contract.py --elf w26.elf --parent-code parent.CODE --child-code child.CODE --code-base "$CODE_BASE"
```

A caller supplies the flat-file VMA for offset zero for this profile. Both profiles use `ContractError` for contract failures, with an ELF cap of 2 MiB and a CODE cap of 64 MiB per file. All file reads are of bounded, stable regular files.

## Limits

The source scope assumes ordinary public flow on healthy, initialized, pre-use CPU-owned fixtures and unmodified native helpers. Nothing here performs a reset, exercises a failed acquisition, forces a grant or startup gate, fabricates retirement, or resolves physical binding. The proposal does not authorize execution or deployment. No tests, compile/link steps, or device operations were performed for this submission.
