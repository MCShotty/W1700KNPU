# W29 checked-loader capture audit

`loader.py` audits an existing local capture from the software-only checked Linux
loader. It needs the capture bytes, not just counters or a list of digests. It
is read-only, uses the Python 3 standard library, and does not run the loader,
send messages, or contact a device.

## Run locally

With `W29_CAPTURE`, `W29_HERE`, and `W28_HERE` set to the evidence directories:

```sh
python3 loader.py
python3 -m unittest -v test_loader
```

The explicit path flags are `--capture`, `--w29`, and `--w28`. The Python API is:

```python
from loader import verify

report = verify(capture, w29_here, w28_here)
```

`verify` returns a JSON-serializable report or raises `EvidenceError`. The CLI
prints the report only on success and exits nonzero on missing or inconsistent
evidence. Run against a stable set of files.

Optional `child_code`, `parent_code`, and `shipping_code` paths must match the
entire captured W29, W28, and stock CODE bytes, respectively. The CLI equivalents
are `--child-code`, `--parent-code`, and `--shipping-code`, defaulting to
`W29_CHILD_CODE`, `W29_PARENT_CODE`, and `W29_SHIPPING_CODE`. These files cannot
stand in for any capture file. If you have a separately trusted raw W29
observation digest, use `obs_sha256=` or `--obs-sha256` to require it.

## Required evidence and assertions

- `W29_HERE`: `PAIR.json` and `LOADER_OBS.json`. `W28_HERE`: the original
  `PAIR.json`, checked against the raw SHA-256 recorded in W28's observation.
  W29 must link to W28's receipt **and** its build CODE and raw DATA hashes;
  the parent CODE is also pinned by the W29 interface. The observation links
  both receipts and the W29 observer digest. The kernel source pin must agree
  with W28. The fixture is `healthy-initialized-cpu-owned`, with I/O mocked by
  the checked Linux C harness; physical and production-selected flags must be
  false.
- Each case directory directly under `W29_CAPTURE` must have exactly these six
  evidence roles: `CODE.bin`, `CODE-before.bin`, `CODE-copied.bin` (1,099,244
  bytes each) and `DATA.bin`, `DATA-before.bin`, `DATA-published.bin` (25,728
  bytes each). The verifier reads each entire file and checks all six lengths
  and SHA-256 digests against its observation case, with eight distinct run IDs.
- Each `row.json` contains only the ten typed counters, and must agree with the
  observation. Both outcomes have `requests=2`. The accept row has `result=0`,
  `copies=2`, `io_reads=19`, `io_writes=14`, `module_pins=1`, `random_calls=1`,
  and true `checked_pair`, `published`, and `exposed`. Refusals have `result=-22`,
  zero for those actions, and false for those flags.

| Capture directory | Input CODE | Input raw DATA | Expected |
| --- | --- | --- | --- |
| `candidate` | W29 | W29 | accept |
| `corrupt-data-payload` | W29 | damaged W29 | refuse |
| `mixed-code` | W29 | stock | refuse |
| `mixed-data` | stock | W29 | refuse |
| `new-code-parent-data` | W29 | W28 | refuse |
| `parent-code-new-data` | W28 | W29 | refuse |
| `previous` | W28 | W28 | accept |
| `repeated` | W29 | W29 | accept |

In the inherited PAIR layout `loader.rows.parent` is the **old production
comparator**, not W28. `previous` is checked against W28's `loader.rows.candidate`.
The direct W29/W28 mixes are counter-only in `PAIR.mixed`, but still require all
six byte files and byte-backed observation links. The other cases match the
relevant PAIR projection of counters, input hashes, and final hashes.

All eight runs must start with the same destination bytes. On acceptance the
changed CODE destination must equal the input CODE byte-for-byte. Initialized
DATA must match the `runtime_data` hash and differ from both raw input and the
initial destination. On refusal, both destination snapshots must be identical
to their respective before snapshots, with zero copies or publication activity
reported. `DATA-published.bin` is just the final snapshot on a refusal, not a
publication. Candidate and repeated must have all six snapshots identical.
The damaged input must differ from clean W29 raw DATA by one bit in total, below
the descriptor at byte 25,600. The report gives the measured byte offset and XOR
mask, and separates initialized DATA digests from raw input digests. Success
reports two W29 accepts, one W28 accept, five refusals, 48 checked byte files,
and eight sidecars.

Optional `pointers=` / `--pointers` takes a local JSON object with a `checks`
list. Each entry names a `case`, an `image` (`input_data` or `published_data`),
a four-byte-aligned file `offset`, a `base`, and a `target_offset`. It checks
that the file's unsigned little-endian word equals `base + target_offset`
without overflow. Without an independent plan, word checks are `not-checked`;
this is not a pointer inventory or an address mapping.

## Provenance and limits

The direct parent and local inputs come from the W29 interface (`s1`, lines 3,
14–16). The verification contract is adapted from the prior W28 verifier
(`s2`); W28's observation (`s3`) supplies the measured layout, counters and raw
PAIR pin. W28's PAIR (`s4`, especially lines 175–305) distinguishes its candidate
from the historical stock row and shows the separate counter-only mix rows.
The W29 layout is an application of that contract, not an observation of a W29
run here. An incompatible layout is not resolved by trying alternate pins or
cohort assignments. Without an independent W29 observation pin, the checks
establish consistency with the supplied local W29 receipts, not their origin.

The tests construct full-size synthetic captures in temporary directories and
exercise rejection even when changed bytes are rehashed into the fixtures. They
are supplied for local execution; neither the suite nor a W29 capture audit was
run here. These snapshots and harness counters do not prove hardware behavior,
DMA, physical binding, live host/guest interaction, or device retirement.
