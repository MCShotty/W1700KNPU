# W28 standalone public leaf oracle

This proposal replays one fresh-idle call to `0x84004ccc` in a private RV32 CPU/SRAM model. It is neither a cold-boot replay nor a device qualification. The eight words are descriptor setup, not lock grants, device ownership, admission, or permission to reset a live pool.

## Run locally

Python 3.10+; standard library only.

```sh
python3 -m unittest -v test_leaf_runtime
```

For an actual-input replay, use the normal **local read-only** flat CODE files and the unstripped linked ELF named by s1. No file contents are sent anywhere. The synthetic test fixtures cannot qualify through the CLI.

```sh
export W28_PARENT_CODE=/local/path/to/W27_CODE
export W28_CHILD_CODE=/local/path/to/W28_CODE
export W28_ELF=/local/path/to/W28_ELF
# Optional: export W28_SELECTED_CODE=/local/path/to/selected_CODE
python3 leaf_runtime.py record > leaf-evidence.json
python3 leaf_runtime.py verify leaf-evidence.json
```

`--parent-code`, `--child-code`, `--elf`, and `--selected-code` override the corresponding environment paths. The direct W27 parent SHA-256 is pinned to s1. If selected CODE is supplied it must equal the child byte for byte; otherwise the report makes no assertion about a selected file. Record and verify must use the same inputs and options. `qualify(Inputs(...))` and `verify_evidence(report, Inputs(...))` are the equivalent Python APIs. Checkpoint directories and historical BOOT reports do not substitute for CODE or ELF.

## What is asserted

- **Code and dispatch:** CODE is based at `0x84000000`. Differences are allowed only at the six four-byte slots and in the `0x8405b000` window from s1, including preservation of the gap between the two native functions. The child public slot must be `JAL x0` to `w28_stand_route`. The adapter and `w28_descriptors` extents come from the ELF symbol table and their executable section bytes must match child CODE. An unsized adapter is bounded by its section end or the next named W28 entry in that section. The compiled function requires a positive symbol size. No other adapter or builder path is exercised.
- **Call and return:** The private caller executes `JAL ra` to the public entry, setting `ra=0x83fff004` rather than preloading it. The child also makes a linked guest call into the compiled function and returns to that link. Both images execute the preserved native `ret` at `0x84004d0c` and retire an instruction at the original caller's link. All 32 GPRs agree with the historical native state at the `ret`, including incoming `a0`, original link, and aligned `sp`; s2 clobbers `a1`–`a5`. Adapter stack scratch is private and is not compared byte for byte.
- **Stores:** Each retired SRAM store is checked for width, address, value, order and provenance. Child store PCs come from executing the matched CODE, and every store instruction must be wholly inside `w28_descriptors`. Native store PCs must be the historical ones in s2.

| SRAM address | u32 value | Historical store PC |
|---|---:|---|
| `0x3e901b9c` | 28 | `0x84004cde` |
| `0x3e901ba0` | 0 | `0x84004ce0` |
| `0x3e901ba8` | 29 | `0x84004cee` |
| `0x3e901bac` | 0 | `0x84004cf0` |
| `0x3e901bb8` | 19 | `0x84004cfe` |
| `0x3e901bbc` | 0 | `0x84004d00` |
| `0x3e901bc4` | 20 | `0x84004d06` |
| `0x3e901bc8` | 0 | `0x84004d08` |

Every byte of the modeled SRAM starts with a nonzero fill, defaulting to two independent cases (`0xa5` and `0x5a`). The default region is the software snapshot span from s3 (`0x3e900000`, 25728 bytes), **not** a claimed physical bank size. `--sram-bytes` can expand it (word-aligned, up to 4 MiB); repeat `--fill BYTE` for two to eight distinct nonzero bytes. For each image and fill there is a full run and eight separate fresh runs. Cut `i` decodes store `i` (zero-based) but stops before its retirement or any effect. It checks the full run's pre-store PC, GPRs, retired count and trace digest, the exact committed prefix, the pending store and the absence of a return. The final memory of each run is compared byte for byte against an independent prefix oracle; this includes the two 16-byte guards, all interior gaps and every other unmodified byte.

## Evidence and limits

`record` emits `w28-standalone-leaf-replay/v1` JSON: input SHA-256s, bounds and caller addresses, ordered fill cases with `native` and `compiled` cohorts, and full/cut records. Each record includes entire-SRAM hashes, both guard windows and the eight words before and after; executed transitions, real store records, and a stop state. The retired trace hash covers little-endian `(u32 PC, u8 instruction length, u32 instruction bits)` records. `verify` independently replays the supplied images and compares the whole typed report, not just claimed pass flags or final hashes. This is reproducibility evidence, not an authenticated observation or an alternate verifier for a host schema that was not supplied.

Sources: s1 lines 3–7, 11 define the slots, route, ABI, writes and local-input contract; s2 lines 20–40 give the native sequence; s3 lines 268–270 give the snapshot span. s3's cold builder enters at `0x84004e76` (lines 1015–1027) and starts with the same eight writes, but proceeds to getters, fills and other actions (lines 1045–1184). Neither those eight inline markers nor the builder return establish a standalone invocation. The replay excludes the builder address range entirely.

The executor is intentionally bounded to this RV32 integer/compressed path and private data/stack, with a 1024-instruction budget per run. It rejects unsupported instructions, control transfers and unmapped accesses rather than modeling hardware, supplying readiness, or fetching another routine. It does not check other W28 routes, startup, physical bindings, or deployment. Only source excerpts were available for this proposal; the unit suite and the actual-input commands were not executed here.
