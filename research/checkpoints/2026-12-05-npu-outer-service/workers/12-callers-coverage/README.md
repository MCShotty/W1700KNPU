# W24 offline caller and service evidence join

This is a Python 3.8+ read-only verifier for the documented W23/W24 checkpoints. It does not execute any guest code, including the worker, and uses only the standard library. It does not run the experiment scripts that produced the receipts.

## What is joined

The two documented hart2 worker call sites have this public ABI and these link addresses:

| Worker call PC | Public RX target | `ra` continuation |
| --- | --- | --- |
| `0x8400ed8e` | `0x84009da4` | `0x8400ed92` |
| `0x8400edd8` | `0x84009da4` | `0x8400eddc` |

The verifier checks these against instruction bytes in **each** raw loader image, not just the `PAIR` caller table. The images must contain the same complete bounded worker window `[0x8400ec48, 0x8400ee0a)` and exactly these two statically proven transfers to the public address in that window. It reports the link register, width, bytes, and local `a0`/`a1` setup records. A value is numeric only if the local definition is provable. `definitions` gives PCs, encodings, destination, inputs and immediate, in use-to-source order. Unknown register or memory inputs are explicit. `same_abi_service_cases` lists separate fixture cases with identical numeric `a0`/`a1` (or is `null` for unproved arguments); matching inputs are not a worker path witness.

The report deliberately separates four scopes:

- **`caller_coverage`**: static edges and preparation bytes tied to the two whole-code SHA-256s and a common worker-window SHA-256. There is no claimed worker instruction history.
- **`cold_coverage`**: on the matching W23 and W24 closed reset captures, hart 2 was observed at the worker/startup sites, but there are zero observed public RX entries. W24 also has zero watched hits at its selector and C body. Zero public entry is evidence of no observed completed worker-to-public edge in those captures, **not** a measured zero at each call PC. `worker_callsite_counts` is `null`. Code and recorded runtime-data identifiers are paired with the appropriate loader evidence.
- **`standalone_coverage`**: W23 `OUTER` compares a native outer service to a distinct standalone C proposal at `0x85280000`. Reported text/ELF hashes, case event digests and the native input hash identify that comparison. A common source-file hash does not make the standalone and integrated text identical. The standalone proposal was not linked into the W23 candidate.
- **`selected_integrated_coverage`**: W24 `SERVICE` records separate ordinary ABI fixture calls on the checked images. The parent route is `[0x84009da4]`. The child route is `0x84009da4 -> 0x84058800 -> 0x84058814`. The two decoded no-link transfers preserve the incoming link; neither is a new call from the worker. `PAIR` declares selector inputs 0 and 1 for the C route, and the ordinary receipt witnesses both. The verifier checks the copied first native word and the no-link fallback rejoin at `0x84009da8`; it does not run the fallback. `static_guard` describes the predicate if its two-word unsigned form is recognized, or is `null` (the declared policy and observed normal inputs are still reported separately). Each claimed helper call must match the caller instruction boundary, proven target and `ra` link in that side's code. This includes the inherited C forward (`0x84057400`) and C publisher (`0x84057200`), and the recorded native pop and empty-delay helpers. The section bytes must match both `PAIR` and `LINKED`. Here **selected** means the C body was entered in the ordinary service fixture, not natural worker selection, production selection, or any hardware observation.

## Inputs and examples

`actual_inputs()` reads seven original JSON files plus two raw code snapshots. It returns a dictionary with the parsed JSON under the keys below, `receipt_bytes` with the exact JSON bytes under the same keys, `parent_code`/`child_code` as `bytes`, and `paths` for provenance. `join(inputs)` validates and returns a JSON-serializable report. Neither function writes the input files.

| Directory | JSON files and dictionary keys |
| --- | --- |
| `W24_HERE` | `PAIR.json` (`pair`), `BOOT.json` (`boot`), `SERVICE.json` (`service`), `LINKED.json` (`linked`) |
| `W23_HERE` | `FULL_PAIR.json` (`full_pair`), `BOOT.json` (`w23_boot`), `OUTER.json` (`outer`) |

`W24_ROOT` defaults to the working directory. If the two receipt-directory variables are not set, the catalogue's `research/checkpoints/2026-12-05-npu-outer-service` and `research/checkpoints/2026-12-05-npu-band-handoff` directories under that root are used. Relative paths for the directories and the raw files are relative to `W24_ROOT`. The host configures `W24_PARENT_CODE` and `W24_CHILD_CODE` as paths to the raw loader code beginning at `0x84000000`; ELF files or wrapped payloads are not inputs. No search, extraction, download or rebuild is performed.

From the checkout or with the host paths configured:

```sh
W24_ROOT=/path/to/checkout \
W24_PARENT_CODE=/path/to/parent.raw W24_CHILD_CODE=/path/to/child.raw \
python -m w24_evidence_join
```

The equivalent CLI options are `--root`, `--w24-here`, `--w23-here`, `--parent-code` and `--child-code`. Rejection produces an error on stderr and nonzero exit status. PCs in report JSON are integers; use `hex()` for display:

```python
from w24_evidence_join import actual_inputs, join

report = join(actual_inputs())
for edge in report['caller_coverage']['edges']:
    print(hex(edge['pc']), hex(edge['target']), hex(edge['link']), edge['arguments'])
print(report['selected_integrated_coverage']['routes'])
```

## Tests

```sh
python -m unittest discover -v -p 'test_*.py'
```

The baseline new tests use tiny instruction encodings, synthetic receipt mappings and a temporary-file reader test. They require no checkpoint binaries, external generator, extra packages, network or device. There are negative cases for swapped code/cold roles/linked evidence, a malformed return link, changed worker bytes, a third public edge, and unknown JALR bases even when the synthetic evidence has been redigested. Prior test modules remain separate.

`python -m unittest -v test_w24_actual_inputs` also checks the real receipts when the host sets the raw-code paths. With neither raw-code variable set it skips the host-only suite; with one set, missing or incorrect inputs are errors rather than skips. These commands are supplied for the host; the tests were not run as part of this submission.

## Assumptions and limits

- This is a version-specific evidence join, not a permissive tool for arbitrary firmware. Hashes are SHA-256 of original file bytes, including whitespace for receipt identities. Do not reserialize the actual anchored `PAIR`, `FULL_PAIR` or W23 `BOOT` receipts. W24 `PAIR.build.parent` identifies W23 `FULL_PAIR`; the W24 pre-image is joined through the W23 candidate copy evidence, **not** through the unrelated W24 loader test row named `parent`.
- Decoding is little-endian RV32 with 16-/32-bit instruction boundaries. It recognizes direct link/no-link transfers and uses an adjacent register-matched `AUIPC`/`LUI` materializer for indirect targets, never a receipt-provided destination. It rejects alternate decoded local entrances that could bypass the materializer. The named windows are assumed to be code with no undocumented entry into the middle of such a pair. Unresolved transfers are not counted as known calls, and static enumeration of this window is not a claim about every dynamically possible target. Local argument proofs stop at transfers, alternate entries, or unsupported instructions; they do not dereference data or solve worker branches.
- `PAIR` and the code digests establish image identity and the allowed code delta. The verification is not a signature scheme. `BOOT`, `SERVICE`, and `LINKED` supply prior observations or linked-output claims, which are checked for consistency and hashed in the report; the tool cannot independently recreate those observations. In particular, it does not rebuild the standalone proposal or check the original ELF or pseudocode files. No raw data snapshot is required; runtime-data digests are receipt joins, not a new measurement.
- No complete worker trace, service injection, hardware binding, physical endpoint mapping, admission change, or device access is performed. In the service receipt the legacy `ring` key is used only as the ordinary numerical `a0` selector. Other fixture state/indices are not interpreted. Neither the cold nonentry nor the separate ordinary calls imply natural service selection.

Evidence references: s2 (W23 cold counters and lineage), s3 (standalone comparison), s4 (W23 checked full pair and C forward), s5 (native public ABI), s6 (ordinary caller harness and helper-link/return checks), s7 (W24 layout, caller table and loader evidence), s8 (W24 cold counters), s9 (observed W24 routes and helper calls), and s10 (linked section identities). The predecessor experiment in s1 is not run or used as worker coverage.
