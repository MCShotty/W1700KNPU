# W29: offline validation of the six wrapper observations

`wrappers.py` reads the existing provider capture and local CODE files. It does not
run a CPU, send a request, write guest state, or operate a resource setter. Use
Python 3.8 or later; the verifier and tests use only the standard library.

## Run locally

```sh
python wrappers.py "$W29_HERE/DELIVERY.json" "$W29_HERE/PAIR.json" \
  "$W29_PARENT_CODE" "$W29_CHILD_CODE" \
  --registers /local/private/callback-registers.json

python -m unittest -v test_wrappers
```

`callback-registers.json` is the private export described by `provider_run.py`
(s7, lines 153–157); use its existing local path. A single saved `W29_PROVIDER `
line from that producer, with its inline `samples`, is also accepted in place of
`DELIVERY.json` and the sidecar. If only `DELIVERY.json` is available, omit
`--registers` and supply `--delivery-sha256 "$TRUSTED_DELIVERY_SHA256"` to check
pinned projections. Use a digest obtained independently for the exact file, not
one calculated from an otherwise untrusted report under review.

The CLI pins the **direct W28 parent CODE** from s1. Do not substitute shipping
CODE or an ELF for a CODE input. The report's `pair` digest binds the exact local
`PAIR.json`, from which only `build.symbols[*].pc` is used. Use matching child CODE
from the same experiment. `--child-sha256` optionally checks an independent pin
for that whole image; without it this verifier checks only the named instruction
sites and the captured dispatch words, not whole-image identity. The report's
`source_lock` is checked for format, not compared to a source-lock file. A hash
join is not an attestation that a run occurred.

## Assertions

The table and nominal order come from `INTERFACES.md` (s1). These are firmware-
generation-specific constants, not a discovery or dispatch API.

| API / case | Public entry | Native load | Native implementation | Inner RA |
|---|---:|---|---:|---:|
| 18 / band0 | `8400ff88` | unsigned byte | `8400dcc0` | `8400ff94` |
| 32 / txcheck | `8400fb84` | compressed word via `s0` after diagnostic | `8400e30e` | `8400fbaa` |
| 8 / pkt | `8400febe` | compressed word | `8400dbbe` | `8400fec8` |
| 23 / txpkt | `8400fb2e` | compressed word | `8400e2bc` | `8400fb38` |
| 7 / ba | `8400feac` | compressed word | `8400dc0e` | `8400feb6` |
| 12 / force | `8400ff0c` | unsigned byte | `8400dace` | `8400ff18` |

- **Code sites (`check_code`).** Check native loads, prologues, true call sites and
  epilogues. The byte template is derived from s2, the TXcheck sequence from s3,
  and the plain compressed-word template from s4; applying the plain templates
  to force, TXpkt and BA is an inference checked against the supplied CODE. For
  plain W29 wrappers, check the initial `jal x0` route and unchanged native call.
  The replaced four bytes include the stack decrement only in the compressed-word
  cases. For TXcheck, check the original `s0` save, move from entry `a0`, and
  diagnostic JAL, then `c.mv a0,s0` at `8400fba4` and **JAL to the route** at
  `8400fba6`, not a direct JAL to the old target. Check the route-to-reader JAL at
  the site implied by the recorded C-reader link and the selected load at reader
  entry. These checks do not disassemble the entire island or certify the exact
  final rejoin/tail opcode; the trace must separately show the original inner RA
  and the native target. The resumed stack delta is checked at that target.
- **Observation chain (`check_observations`).** Join each of six ordered host
  frames to its 12-byte wrapper snapshot, reply, and ordered submit/reply tags.
  Check the recorded linking dispatch instruction, public entry, exactly one
  load at offset 8 with the correct width and PC, native target and `call+4` RA,
  observed implementation resume, real wrapper return site, and binding resume
  with result `1`. Parent reads must be at their native load site; child reads
  must follow one visit to the appropriate C reader. Only TXcheck has the two
  diagnostic markers, before its read, and the captured resident-store marker
  after implementation entry. That marker describes a guest-software observation,
  not a physical setting. The read count covers the hook interval in s6 (wrapper
  entry through implementation entry) and its snapshot range, not all guest or
  observer reads. An indirect dispatch target is producer-attested if its source
  operand is not recoverable from the saved wrapper-entry vector.
- **Per-image public ABI (`check_public_abi`).** Check link and stack at all five
  cuts, including the 16-byte frame at implementation entry/resume and the
  original caller link and stack at both return cuts. In vector mode also check
  `a0`, the stable entry snapshot pointer, callee-saved registers, and TXcheck's
  `s0` at native entry and restoration at return. Tie the native `a0` to the load
  digest (including byte zero-extension); for words, tie it to the whole snapshot
  digest using the captured header. For bytes the other three payload bytes are
  not available from this schema; do not assume they are zero.
- **Paired register comparison (`compare_registers`).** In vector mode compare all
  32 RV32 GPRs at each of five cuts, for every wrapper; recompute each cut's
  SHA-256 over `<32I` and bind the sidecar to `register_capture` using the
  producer's sorted, compact JSON. In projection mode compare the externally
  pinned cuts (`gpr` digest, `ra`, `sp`), not individual GPR values. The ABI
  verdict in that mode covers recorded links, stack and handled result only;
  it does not independently recover `a0`, `s0`, or other saved-register values.
  Equality across images alone cannot establish ABI correctness, and an ABI
  match does not establish equality of caller-saved registers.

The Python API `verify` composes these checks on local bytes; CLI CODE-role pins
are a separate input check. `test_wrappers.py` uses invented records and disjoint
instruction snippets, not execution, to exercise the assertions and rejection
paths. Neither the tests nor a capture run were executed as part of this proposal.

## What this capture cannot establish

The schema records the TXcheck diagnostic **call site and resume**, not entry
into or execution of the diagnostic body. The unchanged JAL encoding and those
markers cannot distinguish native execution from an emulated printf. The
`observer_writes: false` field is a producer declaration, not a write audit or a
printf classification. An emulation that changes guest registers, memory, or PC
is an intervention even if it produces the expected markers; do not count it as
a read-only observation. This proposal has no diagnostic stub and reports the
two evidence limits separately.

s7 describes a compiled AArch64 provider in a kernel-service model, with the
actual `init_memory` call and caller resume observed by that producer, and six
synchronous checked RV32 deliveries. This verifier reads its export; it does not
re-execute or independently certify the AArch64 call path. The older Python
six-step helper used at the TX5P1/W28 bootstrap boundaries was a reference
fixture, not the source of real Linux calls; the older compiled cold probe is
separate. A replay is not continuous host/guest execution. The W28 phase record
(s5) is not a W29 provider or register capture. None of these checks establishes
physical binding, interrupt behavior on hardware, DMA, or device retirement.
