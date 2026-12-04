# Cold-prefix raw overlay audit

Read-only Python 3.10+ tool; requires `pyelftools`. Keep the three Python files together. The checker does not import either builder, regenerate the overlay, trust a cold receipt, or run an ELF. No file is installed or updated.

```sh
python verify_cold_delta.py \
  --primary "$PRIMARY_RAW" --candidate "$COLD_RAW" --cold-elf "$COLD_ELF" \
  --selected-manifest "$SELECTED_MANIFEST" \
  --selected-manifest-sha256 "$TRUSTED_SELECTED_MANIFEST_SHA256"
```

Each raw directory contains `CODE.bin` and `DATA.bin`. Use raw DATA, not published/loader-populated DATA. Use the selected RAW reservation manifest referenced by `primary_build.py` (`parent.i['RAW']/manifest.json`); the SHA-256 must come from an independent trusted copy of that manifest, not from the proposed cold build. The catalogue does not include that manifest or a pin for it. The pin binds the supplied map bytes, not the provenance of an arbitrarily supplied map. `--elf-sha256` optionally pins an independent ELF reference. In memory, use `verify(primary_raw, candidate_raw, cold_elf, selected_manifest, expected_manifest_sha256=...)`; pairs are tuples of bytes and the ELF/map arguments are bytes or paths. A refusal is fatal (`Refused` / nonzero CLI status).

## Assertions

- Bind exact primary `build.code` and `build.data` (s5:2–8), **not** its predecessor or the loader's selected row. The original RV32 prologue is checked at `8400e330..e335`. The displaced `e336` instruction must be the original linked call to `8400d1a0`; the candidate must have exactly `JAL x0` from `8400e336` to `84055600` there. Both images must retain the **selected** `JAL ra` at `8400e37a` to `84047000` and the post-gate branch, restores, and start-word store at `8400e38a` to `3e904708`. The anchor encodings are derived from s2 and the selected link described in s7:19,152–155. Every CODE byte outside the four-byte hook and actual section window is compared, including the epilogue and prior overlays.
- Only the nonempty executable `.cold_prefix` section may be allocated in the ELF. Its exact bytes must be in the raw CODE window starting at `84055600` and ending no later than `84056000`. Require zero-fill in the *used* parent window and no intersection with **either** `memory_layout.occupied` or `sections` (s4:53–57), including reserved zero-fill, plus all recorded inherited extents (s6:41–44; primary entry and 460 bytes in s4:17/s5:3). Section and reservation bounds are half-open. The CLI reports the checked extent and the map identity. It does not infer that the unused part of the slot is free.
- The parent tag, slots and descriptor are checked against the raw format from s7:49–59,130–135. In candidate DATA, only file offsets `[0x6440,0x6460)` may differ. That field must hold SHA-256 of candidate CODE; header, DATA-payload digest, startup bytes and loader slots cannot drift.
- Require unique intra-section `w17_enter` / `w17_setup_prefix` function symbols with actual instruction boundaries and exact absolute helper and `w17_rejoin` bindings from s1:5. No unresolved helpers or relocation/dynamic binding. The bridge's **last decoded instruction** must be the no-link four-byte JAL to `8400e37a`, and the abstract walk must reach it via the setup call with restored SP, stock `s0`, and `a0` carrying the opaque `w17_rx_init` result. The walk checks actual helper transfer destinations, including compressed and resolvable JALR forms, and does not exempt an arbitrary instruction just because it looks like `ret`. There is no direct edge from the new text to either `8400f832` or `84047000`. The only external nonhelper edge accepted is the checked rejoin; the pinned parent executes its selected gate call separately if it reaches that instruction.
- The walk explores both branch arms. Only proven stores to private stack below the incoming native frame and aligned word stores from the prefix to `3e9021ec` / `3e90459c` are allowed. In particular it cannot approve an unknown-address store, a store into the incoming saved RA/s0 frame, or an explicit generated store to the start word or gate ring-cache/installed cells (s2:56–75; s3:83–95). The only direct non-stack load allowed is the prefix word at `3e9030fc`. CSR, trap/system, AMO, unknown instruction forms, unproved indirect control and incomplete coverage are refusals. This is a deliberately restricted emitted-code checker, not a general RV32 validator.

## Tests and evidence boundary

```sh
python -m unittest -v test_verify_cold_delta
# To also run the exact-primary baseline and in-memory mutations on local files:
python test_verify_cold_delta.py --local \
  --primary "$PRIMARY_RAW" --candidate "$COLD_RAW" --cold-elf "$COLD_ELF" \
  --selected-manifest "$SELECTED_MANIFEST" \
  --selected-manifest-sha256 "$TRUSTED_SELECTED_MANIFEST_SHA256"
```

Synthetic fixtures exercise acceptance (including a compressed bridge call and tail call), both mixed directions, same-length byte drift, reserved zero-fill collisions, wrong helper bindings and terminal transfers, forbidden direct/computed calls, and critical/unknown/frame stores. CODE mutations recompute the embedded CODE hash; generated-text mutations alter both the ELF bytes and the raw overlay, so they test the static policy rather than only hash/equality. The synthetic primary pin is scoped to the test process, not a CLI override. The local-artifact test uses the real hard-coded pins and does not write the input files.

The abstract walk assumes normal little-endian RV32 execution, a valid aligned stack that does not alias CODE or protected data, and native helpers that return using their ABI, preserve the modeled callee state and do not overwrite the caller's stack. They are opaque; effects *inside* those helpers are not established. The checks do not establish argument values, exact helper/diagnostic sequencing, path feasibility or termination, the value of `s0` seen by each native helper (including the second helper), physical address aliasing, eventual start/READY publication, loader/production selection, or native/source semantic equivalence. Instruction coverage is for the raw section, not a proof of ELF loading via program headers. Refusal may mean the instruction shape or model is unsupported.

Only the catalogue sources were read when authoring this proposal. The candidate ELF/pairs and selected reservation map were not observed here. Neither the synthetic nor local-artifact tests were run; there is no compiler, loader or hardware result from this work.
