# W29 nominal request identity

`wire_identity.py` checks a content join across three distinct observations: the recorded digest of accepted **host staging contents**, the bytes of a frozen **local guest snapshot** for each image, and the **observed CPU payload read** in that image. It emits a report only if every required row joins. It does not send requests, inspect addresses, or change any execution path.

## Evidence and scope

- **s1, lines 3 and 5–12:** the workload is exactly six successful 12-byte SET requests in the order `18, 32, 8, 23, 7, 12`. The logical read is at byte offset 8 in the validated snapshot: one unsigned byte for 18 and 12, and four bytes for 32, 8, 23 and 7.
- **s1, lines 14 and 16:** replay of captured requests is not a continuous host/guest interaction. Prior helper-based traces do not by themselves establish execution of the real Linux producer for each request. Parent, experimental child and shipping comparator have distinct roles.
- **s2, lines 4–39 and 46–50:** WAIT records the CPU's zero observation, guest publication, native delay and reread. It is not an accepted request manifest or a per-image payload receipt. This verifier neither ingests WAIT nor exports its address-bearing fields.

The JSON schemas below are a proposed contract, not a claim about the format or contents of an existing capture. Neither source supplies the six accepted digests or the corresponding per-image receipts.

## Private input contract

Use two local, regular UTF-8 JSON files, at most 64 KiB each. Objects must have exactly the listed fields and no duplicate keys. Numbers must be JSON integers where specified, not booleans or floats. Digests are SHA-256 of the specified bytes, encoded as 64 lowercase hex characters without a prefix. Other hex fields likewise use two lowercase digits per byte, without separators.

**Accepted manifest** — top-level keys `schema`, `accepted`, `images`:

- `schema`: `w29-wire-accepted-v1`.
- `accepted`: six rows in the fixed order above. Each row has integer `seq` (1 through 6), integer `operation_id`, integer `length` (12), and `host_staging_sha256`. That digest is the trusted capture's record of hashing all 12 staged bytes for the accepted request. The verifier does not read or rehash host staging memory. Operation IDs are recorded acceptance metadata; no header encoding is assumed.
- `images`: an independently pinned, nonempty ordered list of `{role, image_sha256}` objects. `role` is `parent`, `child`, or `shipping`; `image_sha256` identifies the exact image artefact expected in that role. Pin all images whose receipts are required. No coverage is claimed for an omitted role (for example, a comparator used only for static comparison). Do not derive the pins from the receipts being checked. Duplicate roles, duplicate image digests, and reuse of an accepted request digest at another slot are rejected. The last rule is a strict workload policy, not a claim about the wire header.

**Per-image receipts** — top-level keys `schema`, `delivery`, `images`:

- `schema`: `w29-wire-receipts-v1`; `delivery`: `offline-replay`. Continuous evidence is not supported by this verifier.
- `images`: exactly the pinned images, in manifest order. Each object has `role`, `image_sha256`, and `receipts`. `receipts` consists of six checked rows in acceptance order; there is no sorting, deduplication, partial match, or fallback to another image.
- Each row has exactly these fields:

  | Field(s) | Required meaning and check |
  | --- | --- |
  | `seq`, `operation_id`, `length`, `request_sha256` | Same slot, operation, full length and digest as the accepted row. |
  | `image_sha256`, `checked` | Receipt's own image pin and a literal JSON `true` from the trusted checker. The flag does not replace the checks below. |
  | `guest_snapshot` | Object with `length`, `sha256`, `bytes_hex`. The receipt supplies a private frozen 12-byte local copy. The verifier decodes it to immutable bytes, rehashes it and requires the recorded digest and accepted staging digest to agree with the result. |
  | `cpu_read` | Object with `snapshot_sha256`, `offset`, `width`, `value_hex`. The reported snapshot digest must match the row's verified snapshot. Offset and width are relative byte counts in the fixed plan. The verifier compares the reported payload bytes to the corresponding slice of the copy. |

`cpu_read.value_hex` is the separately observed load result, reduced to its logical 8 or 32 bits and encoded in increasing load-byte-offset order. The receipt producer must normalize the observed result using the image's load byte order, independently of the snapshot used for comparison. A second dump or a value computed from the expected slice is not a CPU observation. No raw register, program counter or address is needed in the export.

## Running the proposal

Standard library only (Python 3.9+):

```sh
python3 wire_identity.py accepted.json receipts.json
python3 -m unittest -v test_wire_identity
```

Exit `0` writes the complete JSON report. It keeps acceptance digests separate from the per-image verified snapshot digests and reports only the relative read geometry and match result, not snapshot bytes or CPU values. Exit `1` writes a sanitized evidence error to stderr, with no partial report; exit `2` indicates incorrect invocation. The library entry point is `verify(accepted_json: bytes, receipts_json: bytes)`, which returns the same report or raises `EvidenceError`.

The supplied tests use only fabricated local evidence, including rejected mutations of evidence files rather than invalid dispatched requests. They cover the full join, duplicate/missing/extra/reordered records, image substitution, wrong request/snapshot/read, strict JSON, and output redaction. They were not executed as part of this proposal.

## What a match does not establish

Digest equality is a content check under the usual SHA-256 assumption and the trust placed in the capture and receipt producers. It does not authenticate those producers, prove runtime immutability, verify that a particular image actually executed, or distinguish identical contents observed in different replay runs. The read comparison is a software consistency check, not evidence of shared physical memory, address binding, simultaneity, uninterrupted host-to-guest transfer, or device retirement. No physical, branch, or hardware behavior is inferred.
