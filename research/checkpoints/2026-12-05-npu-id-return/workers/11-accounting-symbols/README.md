# W25 offline ELF / CODE accounting

This utility compares the W25 implementation ELF and a **separate** independently
assembled original ELF against the direct W24 parent and W25 child raw CODE.
It does not run, change, rebuild, load, or publish firmware.

## Tests and reviewed inputs

Python 3.8+; standard library only. The original `test_w25_layout.py` and the
new two-ELF tests run on synthetic bytes with no compiler, device or download:

```sh
python3 -m unittest -v test_w25_layout test_actual_layout
```

The real-file test is skipped unless `W25_ACTUAL=1`. In the verified offline
host sandbox, with the paths below already set, use:

```sh
W25_ACTUAL=1 python3 -m unittest -v test_w25_layout test_actual_layout
python3 actual_layout.py
```

`actual_layout.actual_inputs()` takes no arguments and returns the same
JSON-compatible record as the second command. It reads only these local inputs:

| Host variable | Input |
| --- | --- |
| `W25_HERE` | Checkpoint directory containing `PAIR.json` and `REFERENCE.json`. |
| `W25_ROOT` | Checkout containing `firmware/npu/id-return/{return.S,return.c,return.ld}`. |
| `W25_PARENT_CODE`, `W25_CHILD_CODE` | Raw CODE snapshots for the W24 candidate and W25 candidate, respectively. The selected production CODE is not the direct W25 parent. |
| `W25_ELF`, `W25_REFERENCE_ELF` | The linked W25 implementation and the separately linked original, respectively. |

The adapter checks the exact pair-receipt file SHA-256 from the reviewed
reference receipt, and checks the reference receipt's fields against the
reviewed values. The receipts bind both CODE files, both ELFs, the three
implementation sources, and the original and candidate public slices. Section
names not attested in the receipts (metadata and the standalone original
payload name) are taken only from full-file SHA-256-pinned ELFs. The raw base is
recovered from a unique match of the pinned original payload in the pinned
parent, then checked by the linked offsets, the inherited W24 ranges, and the
complete CODE comparison. No range is guessed from a neighboring symbol.

`actual_inputs()` applies the common verifier to the sealed manifest and actual
file bytes. It also requires the verifier to reject in-memory decoys: a stale
file pin, redigested changes to retained original bytes, C and bytes past C,
a redigested mismatching reference ELF, overlapping extents, a wrong
continuation alias, and a changed source. Each must fail for the intended
reason. The synthetic tests also exercise unexpected sections, exact bounds,
and file-range overlap in the separate reference ELF. No input file is modified.

## Reviewed accounting

These are the expected extents from the receipts; the adapter reports numbers
only after verification. All intervals are half-open.

| Classification | Linked interval | Bytes |
| --- | --- | ---: |
| Changed entry (`.return_hook`) | `[0x84004baa, 0x84004bae)` | 4 |
| Selector and return glue (`.return_select`) | `[0x84058c00, 0x84058c18)` | 24 |
| New executable C (`.return_text`) | `[0x84058c18, 0x84058c66)` | 78 |
| Separately assembled original `native_put_id` | `[0x84004b96, 0x84004c16)` | 128 originally, 124 retained |

The 128 original bytes must all match the parent at that address. The child
must retain `[0x84004b96, 0x84004baa)` and `[0x84004bae, 0x84004c16)` byte for
byte; only the four-byte hook is subtracted from the original. The W25
footprint is **106** bytes, of which **78** are executable C. The union of this
footprint and the retained original is **230** bytes. The generic
`unique_accounted_bytes` also includes the three inherited W24 sections (514
bytes), for **744** bytes total. `different_raw_bytes` counts unequal byte
values, not occupied section space.

The `jal ra` at `0x84058c08` links to `0x84058c0c` and targets the C body. Its
four bytes are already part of the selector's 24. The inherited acquire call
still links to `0x84004baa`. The absolute names `w25_original_next` and
`w25_original_epilogue` alias retained PCs, not new code. Linked-call and alias
annotations each add zero implementation bytes.

## Standalone verifier and manifest

`w25_layout.py` remains usable with a separately reviewed JSON manifest and its
trusted SHA-256. The byte-oriented API is
`verify(manifest_bytes, expected_digest, parent_bytes, child_bytes, elf_bytes,
source_bytes_by_basename, *, reference_elf=None)`. It raises `LayoutError` on
validation failure. The CLI equivalent is:

```sh
python3 w25_layout.py --manifest "$LAYOUT_EVIDENCE" --manifest-sha256 "$TRUSTED_SHA256" \
  --parent-code "$W25_PARENT_CODE" --child-code "$W25_CHILD_CODE" --elf "$W25_ELF" \
  --source-dir "$PINNED_SOURCE_DIR" --reference-elf "$W25_REFERENCE_ELF"
```

Omit `--reference-elf` for the original schema 1. Schema 2 requires it and is
what `actual_layout.reviewed_manifest(...)` builds. `manifest_bytes(record)`
serializes that record deterministically. Do not substitute digests computed
from unchecked inputs for independently reviewed pins.

In both schemas the record specifies `raw_base`, `elf_entry`, `files` (pins
for `parent_code`, `child_code`, `elf`), `sources` (basename/hash map),
`sections` (ranges for `entry`, `selector`, `c`), `metadata` (exact remaining
section names), `c_symbol`, `public` (the parent frame), `references` (ordered
`{layer, functions}` records), `aliases` (alias to canonical name), and `calls`
(`{pc, target, kind}` annotations for `jal` or `auipc_jalr`). Range records are
`{name, pc, bytes, sha256}`. Schema 1 requires the four bounded native helper
references as before. Schema 2 adds `files.reference_elf` and
`reference: {section, elf_entry, metadata, child_sha256}`; `public` now also
binds the independent ELF payload. Numeric aliases in schema 2 must be
zero-sized absolute symbols at retained public PCs. Only the independently
bounded public frame is claimed for the reviewed original; entry addresses
alone do not establish sizes for any other native functions.

The reader supports linked little-endian RV32 ELF with ordinary section indexes.
Payloads must match exact `PROGBITS`, allocated/executable, file-backed ranges.
The complete section inventory is checked, and file ranges and implementation
VMAs may not overlap. No undeclared empty section is ignored; an explicitly
listed, zero-sized default `.text` in the reference ELF can carry no credit.
The full W25 parent window must be zero and all bytes outside the three patch
ranges must be unchanged. Reference ranges must be disjoint within each layer;
verified overlapping stationary views across layers subtract already credited
coverage. Overlap never excuses a byte mismatch.

## Evidence and limits

- **s3** gives the direct W24 CODE pin, inherited section extents, and caller
  sites. **s6**, **s10**, and **s15–s17** bind the W25 files, ranges and symbols.
  **s14** supplies the independent original and candidate slice pins and bounds.
- The adapter verifies the implementation `build.source` files. It does not
  verify contents of unexposed reference build inputs or external build
  dependencies, or prove that a source rebuild reproduces an ELF.
- The result is a section/raw comparison, not a segment-loader or runtime
  witness. It says nothing about DATA publication, live lock behavior, grants,
  DMA retirement, or pending-buffer ownership. No hardware is contacted.
- Neither suite has been executed in preparing this proposal. The optional
  test is for the host with the pinned private files.
