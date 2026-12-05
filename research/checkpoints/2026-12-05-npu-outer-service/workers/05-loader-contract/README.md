# Offline loader-result replay

`loader_result.py` checks a saved packet rather than running a loader. It does not execute an observer, build or patch firmware, contact a device, or select anything for production. It needs only Python 3.10+ and the standard library. The baseline `unittest` suite uses inert synthetic bytes, not generated binaries or checkout-specific files.

## Which predecessor?

The W24 profile (`w24`, the default) uses **FULL** as `previous`: raw CODE/DATA from `s2:3–4`, checked against the same input identities and publication in `s2:58–72`. Neither `FULL_PAIR.build.parent_code/parent_data` (the **band** pair; `s2:10–11`, `s1:17–18`) nor `FULL_PAIR.loader.rows.parent` (the **comparison** pair; `s2:122–137`) is the W24 predecessor. `s3:99–119` separates the predecessor publication from the selected comparison and checks two extra crossed cases against the actual build predecessor. The table below is the W24 matrix in `s7:20–30`. `s8` is a checked summary of that layout, not a substitute for a fresh capture.

| Exact row name | CODE input | Raw DATA input | Expected |
| --- | --- | --- | --- |
| `candidate` | candidate | candidate | accept |
| `previous` | previous | previous | accept |
| `repeated` | candidate | candidate | same result and bytes as `candidate`, distinct capture ID |
| `mixed-code` | candidate | comparison | refuse |
| `mixed-data` | comparison | candidate | refuse |
| `corrupt-data-payload` | candidate | pinned payload-only corruption of candidate | refuse |
| `new-code-parent-data` | candidate | previous | refuse |
| `parent-code-new-data` | previous | candidate | refuse |

The mixed-code/mixed-data naming follows `s1:116–147` and `s2:90–121`. The historical `w23-full` profile uses the same table with FULL as `candidate`, band as `previous`, and the same comparison pair and observer. It also pins FULL's reported corruption from `s2:79`. `synthetic` explicitly selects the same contract without historical digest anchors; it is not a fallback for a failed W24 replay.

## Inputs and byte checks

Use **two separate inputs**. Do not build the policy from the packet being evaluated.

1. **Trusted policy JSON** with `format: "loader-policy-v1"`. Its other keys are:
   - `binary`, `kernel_source`: SHA-256 of the actual archived observer and source byte objects. Both historical profiles use the common pins at `s1:80–81` / `s2:54–55`. The W24 profile assumes reuse of that exact observer; a different observer needs a separately specified contract.
   - `candidate` and `previous`: each an object with `code`, `data`, `runtime_data` SHA-256 pins. The first two are approved **raw** object pins, not output-view pins. Obtain the candidate runtime pin independently of the observed candidate/repeat, e.g. from an independently reviewed expected snapshot for the fixed mock initialization. The checker does not guess the runtime DATA transformation. The accepted runtime fingerprints in this contract are distinct across generations and from the raw DATA fingerprints, as in the supplied records.
   - `reference`: an object with `code` and `data` SHA-256 pins for the comparison pair, only used in the two comparison-crossed cases. It is not a third success run. `corrupt_data` is the independently pinned corrupted raw DATA object for the single payload-negative case.
   - `descriptor_offset`: the positive byte offset of the raw DATA descriptor, supplied from the trusted fixture layout. For the two generations the 32 bytes starting at `descriptor_offset + 64` must equal SHA-256 of their corresponding raw CODE as bytes (`s3:64–66`). The corruption must have the same length and change at least one byte before the descriptor, with the descriptor and all following bytes unchanged. The packet verifier is parameterized by policy; the W24 directory adapter below also checks the exact documented bit.
2. **Captured evidence JSON** with exactly the members `format: "loader-evidence-v1"`, `physical: false`, `production_selected: false`, `loader`, and `blobs`. `loader` contains `binary`, `kernel_source`, `production_selected: false`, and `rows` (the eight rows above). Each row contains:
   - `run_id`: a distinct capture ID, 1–128 characters from `A–Z a–z 0–9 _ . : -` (no spaces). Both `binary` and `kernel_source` must agree with the packet header and policy in each row.
   - `code`, `data` (input digests), `copied`, `runtime_data` (post-run buffer digests, including on refusals). `blobs` maps each referenced digest to nonempty bytes encoded as canonical standard base64. All digests are lowercase SHA-256 hex of the decoded bytes. Identical snapshots can share a byte object, but a digest without its verified bytes is not accepted. No unused blobs, extra fields, or duplicate JSON keys are accepted.
   - The following strictly typed observations (e.g. `0` is not `false`, `2.0` is not `2`):

     | Observation | Accept | Refuse |
     | --- | ---: | ---: |
     | `result` | `0` | `-22` |
     | `requests` | `2` | `2` |
     | `checked_pair` | `true` | `false` |
     | `copies` | `2` | `0` |
     | `io_reads`, `io_writes` | `19`, `14` | `0`, `0` |
     | `module_pins`, `random_calls` | `1`, `1` | `0`, `0` |
     | `exposed`, `published` | `true`, `true` | `false`, `false` |

In all rows the two output buffer lengths must match their respective input lengths. On success, copied CODE must equal input CODE byte-for-byte and the DATA buffer must match the independent runtime pin. On refusal the two buffers must still be entirely `0xa5`, the initial fill used in the mock (`s3:107–109`). This is checked in addition to zero copies, device reads/writes, RNG calls and pins, and no exposure or publication. It is not enough to report `-22`, or to use old sentinel hashes regardless of the current input sizes.

These JSON documents are the normalized replay format, **not** the original checkpoint manifest format. A collector must bind the four snapshots and measurements to their corresponding run. For example, the top-level `mixed` summaries in `s1:182–207` and `s2:156–181` do not include sufficient byte provenance by themselves. Historical replay requires the corresponding local archived observations and bytes; the manifests alone are not a complete capture.

## Replay the host's eight fresh directories

`capture_adapter.actual_inputs()` takes no arguments. It reads the following environment paths when called and returns the compact W24 `ReplayReport` on success:

| Variable | Local input |
| --- | --- |
| `W24_LOADER_CAPTURE` | Root containing exactly the eight case directories in the table |
| `W24_LOADER_BINARY` | Checked C harness binary (read as bytes, never executed) |
| `W24_LOADER_SOURCE` | Checked kernel source (read as bytes) |
| `W24_HERE` | Directory containing independently checked W24 `PAIR.json` |
| `W23_HERE` | Directory containing independently checked W23 `FULL_PAIR.json` |

- `policy_from_receipts(w24_here, w23_here)` takes raw pins from each `build` and the runtime DATA pin from each `loader.rows.candidate`, checking that the raw pins in those two sections agree. W24 must reference the exact W23 receipt digest and its raw pair; comparison pins come from W23 `loader.rows.parent` and must agree with W24. The observer pins and the W24 corruption pin also come from these receipts, not the fresh runs.
- `read_capture(root, binary, source)` reads each `row.json` and hashes the actual `CODE.bin`, `DATA.bin`, `CODE-copied.bin`, and `DATA-published.bin` from the same case (layout from `s7:31–46`). It preserves the measurement types and does not fill missing fields or buffers from the receipts, from another case, or from a model. Case directories and these five files must not be symlinks. Only these files are read in each case. Run IDs come from the case names because the harness output does not carry invocation IDs.
- `actual_inputs()` calls `verify` in the W24 profile using the separately loaded policy and fresh packet. The descriptor offset is fixed at `25600` (`0x6400`, `s8:153`). It also compares the captured corrupt DATA directly with the pinned candidate's raw DATA: byte `0x124` must differ by exactly XOR `0x01`, with every other byte unchanged (`s7:26`). `LOADER.json` is layout/format evidence, not an input or a fallback source for measured rows. The adapter only reads stable local files; missing configuration, missing snapshots, or mismatched evidence fail the replay.

For an already collected local export (this command does not collect or run anything):

```sh
W24_LOADER_CAPTURE=/local/capture W24_LOADER_BINARY=/local/observer \
W24_LOADER_SOURCE=/local/driver.c W24_HERE=/local/w24 W23_HERE=/local/w23 \
python - <<'PY'
from dataclasses import asdict
import json
from capture_adapter import actual_inputs

print(json.dumps(asdict(actual_inputs()), sort_keys=True))
PY
```

`test_capture_adapter.py` always exercises the adapter with inert temporary files. Its additional `HostCaptureTests` replay is enabled only when all five environment variables are set; it reads existing local captures rather than invoking the C harness.

## Examples

Run discovery from the proposal directory:

```sh
python -m unittest discover -s . -p 'test_*.py' -v
```

Use the API on a complete synthetic example, then check that a correctly hashed but wrong-generation output is refused:

```sh
python - <<'PY'
from loader_result import CheckError, verify
from test_loader_result import fixture

policy, packet = fixture()
print(verify(policy, packet, profile="synthetic"))  # three accepted, five refused
packet["loader"]["rows"]["repeated"]["runtime_data"] = policy["previous"]["runtime_data"]
try:
    verify(policy, packet, profile="synthetic")
except CheckError as exc:
    print(exc)  # loader.rows.repeated.runtime_data: ...
else:
    raise AssertionError("cross-generation publication was not detected")
PY
```

For an existing local approved policy and normalized capture:

```sh
python -m loader_result --profile w24 approved-policy.json recorded-evidence.json
```

The CLI takes regular JSON files, writes only a report to stdout on success (exit `0`), or a validation/I/O diagnostic to stderr (exit `1`). `verify(policy, evidence, profile=...)` takes the decoded objects and returns a `ReplayReport` or raises `CheckError`. Use `decode_json` for strict JSON decoding if not using the CLI. The tests also show how to serialize the full synthetic example for the CLI.

## Independent controls and limits

- **A loader receipt is not a build-integrity receipt.** Use raw pins from a separate, trusted build check. For W24 that check must cover the requested unchanged outer ABI at `0x84009da4`, source placement in the checked free page at `0x84058800`, links to the existing C forward at `0x84057400` and C publisher at `0x84057200`, untouched original caller instructions, and the 0/1-only normal C path. `s4:40–79,95–105` and `s5:3–69` describe or record those separate W24 checks. Byte scope, ELF/source identity, reservations, and re-digested build refusals are not proved by replaying a loader capture; the adapter does not rerun them. In particular, a newly re-digested build may produce an internally matched pair while violating build scope. This checker neither runs those controls nor treats their metadata as a loader result.
- The trusted policy, stable local files, fixture layout, correct capture association, mock counters and initial fill are assumptions. Digest checks establish content identity and rule out distinguishable mix-ups; they do not authenticate a collector, prove capture IDs were generated independently, or prove two runs occurred. A colluding policy and packet are not an independent replay. An accepted pair does not establish the order of individual events. For refusal, the claim is limited to the absence of recorded effects and unchanged output bytes in the specified mock, not a physical guarantee.
- This is a fixed eight-row functional contract, not a general descriptor parser, fuzzing/attack tool, hardware simulator, or production approval path. It makes no physical endpoint mappings. Tests are supplied but were not executed for this proposal.
