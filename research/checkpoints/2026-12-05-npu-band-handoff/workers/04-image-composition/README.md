# W23 image composition verifier

Read-only Python verifier for the recorded W22 → W23 publication → W23 full chain. It neither creates firmware nor selects or loads a candidate. Both W23 results are experimental, with `production_selected: false` and `physical: false`.

## Ordinary entry and link PCs

At the listed instruction boundaries inside the service at `0x84009da4`, the verifier decodes the little-endian JAL immediate and destination register and checks the actual continuation instruction at `ra = pc + 4`. These words are the host's pinned baseline bytes, not re-encodings of a disassembly:

| PC | Four bytes | Native target | True link PC |
|---|---|---|---|
| `0x84009eb6` | `ef504033` | forward `0x8400f1ea` | `0x84009eba` |
| `0x84009f58` | `ef50c025` | batch publish `0x8400f1b4` | `0x84009f5c` |
| `0x84009f9e` | `ef506021` | partial publish `0x8400f1b4` | `0x84009fa2` |
| `0x84009e74` | `efa03fda` | original ID pop `0x84004c16` | `0x84009e78` |

W22 and selected TX7 CODE are pinned independently before decoding. The W22 native caller and original ID-pop extents are pinned from `RUNTIME.json` (s4); the original pop returns through `x1` at `0x84004cb2` and `0x84004cca`. W22's separate startup-only route has a compressed `JALR` and a **two-byte** link at `0x84055c34`; it does not replace the runtime pop. The three selected no-link worker gate sites (`0x8400ec7e`, `0x8400ecc2`, `0x8400ece6`) and the selected startup guard at `0x8400e37a` are compared to actual TX7 bytes and preserved in both W23 candidates. Their actual selected targets are decoded and checked; retail branch positions are not substituted for selected hooks. The whole-CODE check also preserves gate and native body bytes outside these explicitly reported guards.

## Two distinct contracts

| Stage | Direct parent | Call edits against direct parent | New ELF payload in CODE |
|---|---|---|---|
| `publication` | W22 | Batch and partial → `0x84057200` | `.band_publish` at `[0x84057200,0x84057230)`, inside the publisher window `[0x84057200,0x84057400)` |
| `full` | Verified publication pair | Forward → `0x84057400` | Executable `.forward_text` at `[0x84057400,0x84057602)` and read-only, non-executable `.forward_constants` at `[0x84057604,0x8405763c)`, inside the handoff window `[0x84057400,0x84058000)` |

The exact nonempty allocated ELF section names, addresses, sizes and content hashes are qualified by s9/s10. In the publication ELF, `.band_batch_call` and `.band_partial_call` supply the two instructions; `.band_record` and `.band_special` must be present and byte-identical in place at `0x8400f386` and `0x8400f508`. Neither stationary section grants write permission. In the full ELF, `.forward_call` supplies the single additional instruction. The full check verifies the publication evidence first, pins the direct parent pair, and also compares the full candidate directly to W22 with exactly **three** changed call sites and **two** used windows. Text and constants are separate edit extents; the gap is not writable. Publication-only retains native forward and its original ownership path; it is not evidence of substituting the writer. The full classification attests a forward route replacement, not dynamic writer behavior.

The verifier requires both windows to be zero in W22 and unreserved in **both** `sections` and `memory_layout.occupied` of the selected raw manifest. It sanity-checks the rejected header reservation recorded in s2/s3. For each transition it compares every CODE byte outside the exact call and new payload extents, including old bodies, fences, gates, header reservations, unused window tails and any trailing file bytes. It locates the recorded descriptor CODE-SHA field (s3: descriptor offset + 64) as the unique binary W22 CODE SHA in the whole-file pinned W22 **raw** DATA. That anchored 32-byte field alone may change to the new CODE SHA; all other DATA bytes must match against the direct parent and W22. Loader-initialized runtime DATA is not a raw DATA substitute.

## Run on local inputs

Use Python 3 and `pyelftools`. The verifier reads the following environment variables as paths. No stage swaps, missing-file skips, synthetic ELF fallbacks, or network inputs are used.

- `W23_PARENT`: exact W22 raw CODE. `W23_TX7`: selected production-reference CODE. These are the two `baseline` inputs.
- `W23_PARENT_DATA`: exact W22 raw DATA. `W23_MANIFEST`: selected raw `manifest.json` (or the selected root directory containing it). These are also required for candidate verification. The selected manifest is a host trust input; for an independently pinned manifest, pass `--manifest-sha256`. Without that option only its structure/reservations and correspondence to the recorded header reservation are checked, not its provenance.
- `W23_CHILD`, `W23_CHILD_DATA`, `W23_CHILD_ELF`: the actual publication CODE, raw DATA and ELF from `PAIR.json` (s9).
- `W23_FULL`, `W23_FULL_DATA`, `W23_FULL_ELF`: the actual full CODE, raw DATA and ELF from `FULL_PAIR.json` (s10). `full` additionally requires all `W23_CHILD*` inputs.

For the receipt runs, set the six SHA variables below from the `build.code`, `build.data`, `build.elf` entries of s9 and s10, respectively. Do not derive an expected digest from the same untrusted input file being checked.

```sh
python w23_verify.py baseline
python w23_verify.py publication \
  --code-sha256 "$PUB_CODE_SHA" --data-sha256 "$PUB_DATA_SHA" --elf-sha256 "$PUB_ELF_SHA"
python w23_verify.py full \
  --publisher-code-sha256 "$PUB_CODE_SHA" --publisher-data-sha256 "$PUB_DATA_SHA" \
  --publisher-elf-sha256 "$PUB_ELF_SHA" \
  --code-sha256 "$FULL_CODE_SHA" --data-sha256 "$FULL_DATA_SHA" --elf-sha256 "$FULL_ELF_SHA"
python -m unittest -v test_w23_verify
```

Python API: `verify_baselines(w22_code, tx7_code)` or `verify_candidate(mode, parent_code=…, parent_data=…, tx7_code=…, manifest=…, candidate=Candidate(code, data, elf, Pins(code_sha, data_sha, elf_sha)), publication=…)`. Pass file bytes and explicit whole-file candidate pins (no defaults); `publication` is required only for `full` and forbidden for `publication`. `manifest_sha256` is an optional independent pin. Invalid evidence raises `VerificationError`. The report lists decoded calls, exact edits and hashes of the complementary unchanged intervals. The section contract is deliberately closed to the two recorded payloads; a new payload needs independent qualification, not just new whole-file digests.

## Evidence and limits

- **Observed inputs:** s1/s4/s5/s6/s7 identify the routes, extents and upstream checks; s2/s3 identify the W22 CODE/DATA and raw descriptor delta; s8 specifies the fence/store sequence; s9/s10 record the two linked builds and historical loader outcomes. The host supplied the four actual parent JAL words above.
- **Proposed tests, not run here:** separate receipt-pinned tests use actual W22, TX7, publication, and full paths. Controls re-digest altered inputs to exercise structural checks, not just pin mismatches: mode swaps, mixed DATA, protected CODE and call mutations, padding/constant/section changes and reserved windows. Synthetic inputs are limited to isolated decoder unit vectors and deliberately invalid controls, not successful candidate evidence.
- **Not established:** runtime behavior, ABI traces for the new code, hardware or DMA retirement, interrupt or READY state, ring enablement or admission, source-to-ELF reproducibility, and production selection. ELF is section byte evidence, not an ELF load attempt. No hardware contact or production changes are made by the verifier.
