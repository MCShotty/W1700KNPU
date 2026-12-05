# W23 full → W24 public-outer: offline byte validation

`w24_actual.py` is the exact-profile validator for the completed W24 link. It reads artifacts; it does not build, alter, load, or execute them. All PCs below are virtual addresses in the CODE image, not hardware endpoint addresses.

## Run the tests

```sh
python -m unittest -v test_w24_actual
```

Python 3.9+ is sufficient for the comparison tests. They use synthetic CODE, raw DATA, sections and symbols. ELF tests also use `pyelftools` and assemble a small **in-memory** ELF container with `struct`; there is no compiler or external binary fixture. If `pyelftools` is absent, only the ELF parser/pin tests skip. The actual-artifact tests are opt-in, enabled when all nine variables below are set. There is no device, network, credential, or generated binary prerequisite for the baseline tests.

## Validate the actual artifacts

Bind already available local files. `W24_ROOT` is the source tree root; `W24_HERE` contains the checked-in W24 `PAIR.json`. The W23 checkpoint is read at its catalogue path under `W24_ROOT`.

```sh
export W24_ROOT=/path/to/source-tree
export W24_HERE="$W24_ROOT/research/checkpoints/2026-12-05-npu-outer-service"
export W24_PARENT_CODE=/path/to/local-artifacts/parent/CODE
export W24_PARENT_DATA=/path/to/local-artifacts/parent.data
export W24_CHILD_CODE=/path/to/local-artifacts/child/CODE
export W24_CHILD_DATA=/path/to/local-artifacts/child.data
export W24_ELF=/path/to/local-artifacts/outer.elf
export W24_SOURCE_LOCK="$W24_ROOT/firmware/source-lock.json"
export W24_MANIFEST=/path/to/local-artifacts/manifest.json
python -m w24_actual
python -m unittest -v test_w24_actual.ActualArtifactTests
```

Use **full raw DATA** (`parent.data`, `child.data` in the producer's export naming), not the loader's `parent/DATA` or `child/DATA`. The latter have `runtime_data` pins rather than raw `build.data` pins (s2, s4, s5). The validator does not trim, regenerate, or substitute runtime bytes.

```python
from w24_actual import actual_inputs, ValidationError

try:
    result = actual_inputs()  # alternatively pass a mapping of the nine bindings
except ValidationError as exc:
    print(exc.check, str(exc))
    raise
print(result['status'], result['negative_control_count'])
```

The entrypoint returns a JSON-serializable dictionary with `status: "tested"` only after successful validation and nonzero independently executed negative controls. The CLI prints that dictionary as JSON and exits nonzero on refusal. Missing bindings are errors for the entrypoint. Each negative control reports its name, the check that refused it, and whether the CODE hash in DATA was repaired for the trial. A control that passes or fails at the wrong check aborts the run.

## Strict Python API

```python
from w24_actual import Inputs, Pair, Pins, validate_pair

# All image inputs are immutable bytes; trusted_pins is supplied independently.
inputs = Inputs(Pair(parent_code, parent_raw_data, child_code, child_raw_data),
                elf_bytes, manifest_bytes, source_lock_bytes)
report = validate_pair(inputs, trusted_pins)
```

`Pins` takes seven lowercase SHA-256 strings named `parent_code`, `parent_data`, `child_code`, `child_data`, `elf`, `manifest`, `source_lock`, and `sections`, a tuple of `(section_name, sha256)` entries (one per exact section). Do not derive expectations by hashing the unchecked files. `validate_pair` is pin-bound and requires `pyelftools`; `actual_inputs` also binds the named checkpoint lineage and verifies the source files and W23 retention anchors. For synthetic comparisons, `compare_delta(pair, Linked(sections, symbols))` checks structure and bytes without claiming artifact identity. `read_w24_elf(elf_bytes)` extracts and verifies the section/symbol model; it does not check the pair or pin the ELF on its own. `ValidationError.check` is a category suitable for tests or tooling.

## Checked, using the supplied bytes

| Nonempty ELF allocation | PC | Bytes | Flags |
| --- | ---: | ---: | --- |
| `.outer_entry` | `0x84009da4` | 4 | RX (`SHF_ALLOC\|SHF_EXECINSTR`) |
| `.outer_dispatch` | `0x84058800` | 20 | RX |
| `.outer_text` | `0x84058814` | 490 | RX |

* The linked ELF must be little-endian RV32 RISC-V, with the public entry and exactly these three **separate** file-backed allocations. Section bytes match child CODE at their own locations. The three function symbols have matching section indices, addresses and sizes; the six declared externals have the expected absolute bindings. Program segments are not used to compose CODE.
* The parent page `[0x84058800, 0x84058c00)` must be all zero. Before, between and after approved section extents the entire CODE complement is compared directly. This includes the byte immediately after the C body, the rest of the page and all trailing CODE. Named retained ranges also check the existing publisher, forward body and constants, native band neighborhood, pop, and startup/core-2 checks.
* The replaced parent word is the original `slli`. The exact public `jal x0` and unsigned selector admit only RV32 values 0 and 1 into the C body through this entry. Other inputs replay the displaced instruction and jump to `0x84009da8` without adding a link. Both original caller words remain unchanged; they are decoded as `jal ra` to `0x84009da4` with return PCs `0x8400ed92` and `0x8400eddc`. The existing W23 band edges and links are also decoded from CODE.
* The C body walk uses RV32IMAC halfword boundaries. It decodes adjacent 32-bit AUIPC/JALR direct transfers, checks external targets against the helper bindings and reports their actual sites and link registers/return PCs. It requires a forward edge to `0x84057400` and **two distinct** publisher sites to `0x84057200`. Observed native helper sites are also reported. Immediate `JAL`/`C.J`/`C.JAL` outside the C body are not accepted as substitutes for the nonrelaxed helper transfers.
* DATA lengths match and include the 32-byte CODE SHA-256 at offset `25664` (`0x6440`, descriptor + 64). Each stored digest is checked against its complete CODE. The prefix and suffix of **both full raw DATA files** are byte-compared, preserving all other descriptor and payload bytes.
* The actual entrypoint pins the W23 `FULL_PAIR.json` and W24 `PAIR.json` bytes against the independently recorded hashes in s3 and s6. From the authenticated `build` records it binds parent and child CODE/raw DATA pins, the child ELF and separate section hashes, manifest, shared source lock, and outer source file hashes. Pin checks and byte comparisons are separate. A self-consistent new CODE/DATA pair with a repaired digest cannot change the expected pins.

## Evidence and limits

* s1–s3 describe the direct **full** W23 checkpoint, the retained spans and calls, CODE extent, and the raw DATA hash-field offset. The earlier publisher-only pair and production-selected pair are not valid substitutes.
* s4–s6 describe W24 validation, exports, and the expected pin records and section extents. s7–s8 specify the selector and linker layout. The host's observation identifies the decoder shape and two publisher sites; the report derives their PCs/targets from bytes, not from an assertion in a JSON record.
* A matching manifest/source-lock hash is an identity check, not a proof of its contents' policy semantics. The catalogue does not provide the reservation parser/schema. The producer's no-reservation check is for this pinned manifest; this implementation checks the manifest's exact bytes and the parent page contents, and does not claim to re-run that manifest reservation calculation.
* Section/delta verification is not a C control-flow or ABI proof beyond the checked entry/edges. The decoder checks the listed static jump forms, not arbitrary indirect transfers or runtime paths. This is not a reproducible-build, loader publication, device safety, or admission test. Producer JSON loader rows, recorded refusals, Ghidra annotations, and deployment assertions are not treated as observations by this validator. The reported negative controls are newly evaluated **in memory**, using the structural checker rather than relying on known-bad files failing their outer SHA pins.
* No tests, builds, or actual artifact comparison were run by the author in this proposal environment.
