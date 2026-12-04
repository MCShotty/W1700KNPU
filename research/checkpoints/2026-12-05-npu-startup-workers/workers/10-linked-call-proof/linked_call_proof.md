# Linked-call byte proof (offline)

Call `linked_call_proof.verify(linked_call_proof.Inputs(...))` with the following already allowlisted byte buffers. No archive, path, executable, or caller-supplied hash is an input.

| Input | Receipt identity |
| --- | --- |
| `prefix_code`, `prefix_raw_data` | s5 `build.code`/`build.data`, corroborated by s6 and s3 `build.parent_*` |
| `leaf_code`, `leaf_raw_data` | s3 `build.code`/`build.raw_data` |
| `selected_manifest` | exact bytes pinned by s6 `evidence.selected_manifest_sha256` |
| `prefix_published_data`, `leaf_published_data` (optional together) | s5 and s3, respectively, `loader.rows.candidate.runtime_data` |

The copied CODE pins equal the raw CODE pins, so either CODE view can be used. The prefix parent is **not** s3's loader `parent` row. Runtime DATA does not substitute for raw DATA. The `[25664, 25696)` exception is for raw DATA only; both copies must embed the binary SHA-256 of their own CODE.

The verifier raises `VerificationError` on a mismatch. It uses whole-file receipt pins plus independent byte checks: little-endian RV32 call decoding at the receipt sites, a comparison of every CODE byte outside those three windows and the exact leaf section, and a comparison of all raw DATA outside its digest field. Original helper portions, both RX fences, and the full inherited gate are protected by byte comparison, not by a guessed function length or a test of only the gate's incoming branch.

Proposed hosted check: `python3 -B -m unittest -v test_linked_call_proof`. The tests use synthetic bytes and do not validate the actual images. Static byte integrity does not establish loader execution, hardware readiness, or production selection.
