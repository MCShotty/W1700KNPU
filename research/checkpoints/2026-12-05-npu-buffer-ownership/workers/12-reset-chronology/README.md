# W20 → W22 reset receipt reader

This is a standalone Python 3 reader, not an emulator or a firmware patcher. The parent is **W20 final `BOOT.views.startup` and `PAIR.loader.rows.candidate`**, not W20 `prior` or the loader row named `parent` (TX7).

## Run against the published receipts

```sh
export W20_PROOF_DIR=/path/to/w20-rx-startup-integration
export W22_NEW_PROOF_DIR=/path/to/w22-buffer-ownership
python3 reset_proof.py
python3 -m unittest -v test_reset_proof
```

Each directory must contain the original `BOOT.json` and `PAIR.json`; do not reserialize them. The reader checks receipt SHA-256 links and independently pins the build/loader identities (raw CODE and DATA, copied CODE and runtime DATA, ELF, route and W22 144-byte body). `--w20-proof-dir` and `--w22-proof-dir` override the environment. A mismatch produces a field-specific refusal and nonzero exit. If a test directory variable is absent its test class skips; a supplied but invalid path is an error.

Both W22 reset views must match W20's complete startup fingerprint except for the child loaded-image pins. That includes the exact ordered role and getter records (PC/RA/SP, arguments, values and checked/fallback decisions), stats mode and gate arrival, the 8192 descriptor effects and ID table/return fingerprints, all four ordered MMIO stores for the two ring publications, post-clear PC and five closed eight-hart CPU samples. W20's ordered ID fingerprint is independently computed as 2048 little-endian u32 values. The descriptor and full L2 digests are compared to pins, not reconstructed from final addresses.

## Pop evidence and synthetic schema

`W22.BOOT.pops.parent` and `.child` are compact pop capture summaries. Both bind `call=0x84055c32`, `link=0x84055c34` (the unchanged compressed call's return address), counts for call/entry/return (each 2048), first/last ID records, and the port PC sets and total access count. The child entry is `0x84057000`; `0x84056000` overlaps headers and is refused. On the child the retired status access at `0x84057030` is `lw zero,0(a0)`: first/last status values are `null`, `status_values` is empty and `status_discarded` is 2048. The parent entry is `0x84004c16`, with recorded architectural status value 65536 and no discards. Neither is evidence of a physical grant.

The normalized digest is SHA-256 of compact JSON for the list of `[id,["request",76,64],["status",76],["release",76,0]]` for `id=0..2047`. Omitting the value in this reference encoding does **not** relax the separate endpoint and architectural status checks. It is not an observed instruction list and is never zipped with the descriptor receipt.

Separately, `--synthetic-capture FILE` reads the `w22-reset-fixture/synthetic-v2` test envelope: `synthetic: true`, `w20_boot` and `w20_pair` (original receipt byte hashes), `child_view` with synthetic image label hashes, `child_view_sha256` (sort-key compact JSON), and `pop` with the child summary shape above. `fixture_for()` in the tests constructs a labeled fixture from the real W20 view. This mode cannot yield an actual W22 match; actual mode never falls back to synthetic input.

## Evidence limits

The tests exercise local published receipts and field mutations (including re-bound PAIR edits) when supplied. They were authored here, **not run here**. Only the provided offline receipts are compared: no image decoding, replay, original byte diff, physical arbitration or grants, engine retirement, or normal traffic admission is verified. The pop and reset receipts are separate aggregates, not one jointly observed per-instruction trace.
