# Primary RX raw delta checker

Requires Python 3.10+ and `pyelftools`. The checker uses raw `CODE.bin` and
`DATA.bin` files, not live DATA from `stage_views.inputs` and not loader receipts.

```sh
python3 verify_primary_delta.py \
  --stage /path/to/pinned-stage-raw \
  --primary /path/to/proposed-primary-raw \
  --primary-elf /path/to/independent/primary.elf \
  --selected-manifest /path/to/trusted/selected/manifest.json
```

Exit 0 prints a raw-only JSON audit. Exit 1 prints a refusal to stderr. An
optional `--elf-sha256` checks a reference pin obtained outside the proposal.
Supply the ELF and selected reservation map independently of the candidate;
the checker cannot establish their provenance. The manifest uses the selected
layout schema: `memory_layout.occupied` is required and `sections` is optional.
Each is a list of `{ "start": absolute_integer, "end": absolute_integer }`
half-open intervals. Endpoint contact is allowed, overlap with the actual ELF
body is not, even if the parent bytes are zero there. A trusted, complete map
is required; zeros in CODE do not establish an available reservation.

Import interface: `verify(stage_raw, primary_raw, primary_elf, selected_manifest,
expected_elf_sha256=...)` takes pairs of immutable `(CODE, DATA)` bytes, an ELF
as bytes or a path, and a parsed manifest dict. It returns the audit dict or
raises `Refused`. There is no CLI or API parameter to override the stage pin.

The allowed CODE differences are one `JAL x0` at `0x8400a3f6` and the exact
`.rx_primary` ELF bytes at `0x84055200`, ending at or below `0x84056000`. The
rest of CODE is compared byte for byte, including the callers, reader, stage,
scheduler, and both core-3 gates. DATA is compared byte for byte outside
`[0x6440,0x6460)`, which must contain the SHA-256 of the proposed CODE as bytes.

The reference format is a fixed-address RV32 soft-float executable with one
nonempty allocated RX section, a public `rxp_consume` function at the start,
and absolute `rxp_publish` and `rxp_free` bindings. The static edge check
accepts direct transfers, adjacent `AUIPC`/`JALR` pairs, and ordinary returns;
computed dispatch, unresolved relocations and dynamic linkage are not in
scope. Both helpers must have a syntactically reachable linked call. This is
not a semantic disassembler or ABI test: call argument widths, runtime
scheduler return behavior, and effects on device state are not established.

```sh
python3 -m unittest -v test_primary_delta
```

The tests construct synthetic raw/ELF fixtures in memory and exercise the CLI
with temporary fixture files. The synthetic acceptance test substitutes the
parent pin only in the test process; the real pin must refuse the same fixture.
No real primary pair or loader publication is established, and no compile,
test run, deployment or device contact was performed for this proposal.
