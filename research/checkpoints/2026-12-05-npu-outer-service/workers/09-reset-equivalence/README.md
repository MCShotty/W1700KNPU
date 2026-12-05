# W23/W24 normal cold-reset receipt comparator

`reset_compare.py` is a read-only Python 3.10+ comparator for the two checkpoint BOOT schemas. It compares **W23 `forward` to both W24 `parent` and W24 `child`**, using the checked publication records to establish which images the BOOT rows describe. It does not build or read firmware images, import either observer/producer, start an emulator, map a port, or contact a device. It uses only the standard library.

## Inputs and command line

Supply the original UTF-8 JSON files, not reserialized copies. References in these schemas are SHA-256 of the **file bytes**, including whitespace and the final newline.

| Required file | Role |
| --- | --- |
| W23 `BOOT.json` | `w23-band-cold/v1`, `three-loader-resets/closed-worker/normal-cpu-only`; the reference reset. The exact bytes are anchored by the `boot` digest in W23 `ADMISSION.json` (s3). |
| W23 `FULL_PAIR.json` | Exact `w23.full_pair` reference. Its `loader.rows.candidate` `copied`/`runtime_data` pair is the W23-forward publication. |
| W24 `PAIR.json` | The **checked** W24 PAIR (s5). `build.parent` names W23 `FULL_PAIR.json`; `build.parent_code` and `parent_data` bind the predecessor's raw identities. `loader.rows.candidate` must be a checked, exposed, successful two-copy publication, matching the build identities and independent checkpoint pins. |
| W24 `BOOT.json` | `w24-outer-cold/v1`, `two-loader-resets/normal-cold/no-service-injection`; `previous` binds W23 `BOOT.json` and `pair` binds W24 `PAIR.json`. Supply an existing capture, not a row synthesized from W23. |

```sh
python reset_compare.py --root /path/to/canonical/checkout

# Explicit checkpoint locations (also read from the environment if flags are absent):
python reset_compare.py --w23-here "$W23_HERE" --w24-here "$W24_HERE" \
    --w22-boot /path/to/existing/w22/BOOT.json
```

`--root` defaults to `W24_ROOT` or the current directory. In the absence of `--w23-here`/`--w24-here` and `W23_HERE`/`W24_HERE`, the directories are `research/checkpoints/2026-12-05-npu-band-handoff` and `research/checkpoints/2026-12-05-npu-outer-service`, respectively, under the root. `--w24-boot` and `--w24-pair` select individual paths if stored separately. W23's publisher `PAIR.json` is an optional byte-reference check, read if present in the W23 directory (override with `--w23-publisher-pair`). The W22 archive is optional and only read if `--w22-boot` is given. A supplied file that is missing, unparseable, or has the wrong digest fails the comparison.

Exit `0` prints the structured match report as JSON. Exit `1` prints a JSON mismatch to stderr (no partial match report). `argparse` usage errors exit `2`. For example, if the child C-entry count is nonzero:

```json
{"path": "w24.cohorts.child.observed_sites.outer_c", "reason": "value differs from the required value", "status": "mismatch"}
```

The Python entry point `compare_receipts(w23_boot_bytes, w24_boot_bytes, w23_full_pair_bytes, w24_pair_bytes, ...)` returns the same report or raises `Mismatch` with `path` and `reason`. `validate_baseline(w23_boot_bytes, w23_full_pair_bytes, w24_pair_bytes)` validates the checked publication identities without a W24 BOOT; a valid baseline is **not** a reset comparison.

## What must match

* The `physical`, `forced_ready`, and `observer_writes` fields must all be the JSON boolean `false`. Schema, scope, key sets and all old hook PCs are exact. Unknown or missing BOOT fields, duplicate JSON keys, extra cohorts/sites, unexpected types and reordered event arrays are not normalized away.
* The two W24 rows must match the W23 row field for field. The W24 parent `pre` is identical to W23 forward; the W24 child must report the checked candidate's **copied CODE and runtime DATA** digests on the same CPU spans. Raw build DATA digest is *not* runtime DATA digest. In s6 `views()`, W24 `loader.rows.parent` is the separately **selected** input, not the W24 cold-reset parent. The parent comes from W23 `FULL_PAIR.json` instead. A different child program digest is required; redigesting a substituted candidate and its BOOT will not replace the checked identities.
* The only additions are `outer_dispatch` at `0x84058800` and `outer_c` at `0x84058814`, both with integer count `0` in **each** W24 row. The entire first-site list, not just its length or a final PC, must match. The PAIR metadata describes the public entry at `0x84009da4`, dispatch/C text in the checked range, normal selectors `[0, 1]`, native fallback, the existing C forward/publish links (`0x84057400` / `0x84057200`), and unchanged caller links. s6 checks the permitted byte changes and original caller instructions when creating the PAIR. This comparator checks the relevant metadata, not instructions or ELF contents.

The report's `equal_observations` holds the entire common observation, including:

| Evidence | W23 forward reference from s1 / comparison rule |
| --- | --- |
| ID allocation and normalized pop trace | Exactly `2048` allocated IDs and the exact `pop_port_trace` digest `70ecf9bb93b688f5cc3aee1d3391b340b90f8d0a9bd4d170c26facb85d94a632`. Matching a count alone is not enough. |
| Descriptor history | Exactly `8192` descriptor events and `descriptor_events` digest `9477b5f7c46bb12bab59103ebc0d88f10748e583a55657bea52dfef5e2935c4b`. |
| Full captured L2 | Exact `l2` digest `76717ae9c218b9c0624320319f811670abe6e3961c3ee8021383fe5c384c6757`, not a hash of a selected row/slice computed by this tool. |
| True entries and saved PCs | Ordered hart-2 entries `hart2_entry`, `worker`, `gate_core2_startup_site`, `gate_core2_startup`. Compare all named counts, PCs and ordered triples, plus every gate and initializer record (including registers, args and returns as captured). Hart 2's saved terminal PC is `0x840400b2` (poll context); this is distinct from entry observations. All eight terminal PCs must match. |
| Complete parked samples | Compare all **five** rows in order, each carrying admission `0` and all eight parked words equal to `1`; a last-sample check or reduction to a boolean is insufficient. |

## Provenance and limits

* **External L2/pop/lock evidence.** Before projecting their BOOT rows, both producers (s2:49–62, s4:46–61) compare the **entire** pop object with W22 `pops.child` and the **entire** reset row other than `pre` with W22 `views.child`. BOOT keeps only the stated projections, in particular `views.child.footprint.l2_sha256` and `pops.child.normalized`, not raw L2 bytes, IDs, a descriptor event stream, or a standalone lock chronology. The report retains the exact W22 archive digest and producer comparison paths instead of replacing them with a thinner synthetic history. With the W22 archive, it checks the exact file digest and rechecks the exposed projections; it does not have live rows to replay the producers' full-object comparisons. Any finer lock/event history is only as strong as that upstream evidence. The PAIR's **build source lock** digest is a separate static fingerprint, not evidence of runtime lock activity.
* **Time and instrumentation.** Named counts and first sites come from code hooks in the normal observed reset; zeros mean no entry **at those sites in that window**. Sampled parked words, even when all are one, are not proof of their writers, code entry, or retirement. W23 `ADMISSION.json` (s3) separately discusses an earlier observation window that excludes pre-wire execution and Python instruction/MMIO hooks during isolated accelerated slices. It is not a substitute for BOOT and its sampled `f8` mode establishes neither `f9` nor `fa` at any worker read.
* **Meaning of success.** This is equality and identity checking on archived evidence, not attestation of producer execution. The comparator cannot detect a producer change or unobserved action leaving the exact same records; the provenance assumes the supplied checked PAIR and BOOT were genuinely produced by the cited instruments. Independent pins bind the W23 reference, W24 candidate/loader identities and source-lock fingerprint; the CLI has no option to repin evidence. `optional_files_verified` distinguishes a reference carried from anchored W23 from an additional archive actually read and checked. Neither normal service execution after the gate, an admission transition, permission, hardware grant, IRQ, DMA, engine retirement nor physical behavior follows from a match.

Sources: s1 W23 BOOT; s2 `band_boot.py`; s3 W23 `ADMISSION.json`; s4 `outer_boot.py`; s5 W24 checked PAIR; s6 `outer_pair.py` (notably `validate()` and `views()`). CPU PCs and ranges in the report are those of the receipts, not a physical endpoint or ring mapping.

## Tests

```sh
python -m unittest discover -p 'test_*.py'

# Optional: use the host's canonical and checkpoint directories with the same command.
W24_ROOT=/path/to/repo W23_HERE=/path/to/w23 W24_HERE=/path/to/w24 \
    python -m unittest discover -p 'test_*.py'
```

`test_reset_compare.py` uses self-contained, invented JSON fixtures and a test-only pin set; it checks exact matches, malformed/missing/extra fields, rehashed substitutions, reference failures, individual observation changes, and CLI statuses. No generated binary, network, device or credentials are needed. `test_checkpoint_receipts.py` is opt-in via `W24_ROOT`; it parses the existing checked PAIR and predecessor records and compares the existing W24 BOOT if present. It does not generate a missing capture. These tests are supplied for the host to run; no execution is claimed here.
