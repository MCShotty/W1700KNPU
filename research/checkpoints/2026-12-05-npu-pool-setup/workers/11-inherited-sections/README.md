# Preserved sections: offline W28 verifier

`preserved.py` checks saved byte snapshots. It does not boot, emulate, load, patch or communicate with firmware or a device. Keep the inputs on the local machine.

## Checks

- **Cohort identity.** For selected production, W27 and W28 separately, the actual copied RX must byte-match the requested CODE. Its SHA-256, the packaged DATA SHA-256 and the actual runtime DATA SHA-256 must match the pins for that *same* cohort. A valid digest from another role is not a substitute. The supplied source-lock bytes must hash to the common W25/W26/W27 lock pin; a ledger containing only its hex digest is not the lock.
- **RX ordering.** Read the instructions at `0x8405402e`, `0x84054032`, `0x84054034` from each copied RX. Check FENCE / compressed integer word store / FENCE shape and require exact equality with those bytes in the independently pinned production RX, including fence masks and store operands. The catalogue does not specify the extent of `fence_body`; the verifier does not assume that hash covers just these ten bytes.
- **Inherited source-built code.** In both W27 and W28 copied RX, verify the three W26 fill hook words and their direct destinations (`4ed2 → 59000`, `4ef6 → 590a0`, `4f1e → 59140`, offsets from `0x84000000`). Pin all of `.pool_routes` and `.pool_text`, the W27 public secondary producer's `.put_hook`/`.put_select`/`.put_text`, and the W25 regular producer's `.return_hook`/`.return_select`/`.return_text`. Do not expect those candidate hooks in selected production.
- **W28 deltas.** Against authenticated W27, allow only the six exact four-byte hook slots and the pinned emitted sections inside `[0x8405b000,0x8405b800)`. Each slot must change to `JAL x0` to its own named adapter. Compare every other byte: the remainder of the standalone leaf, the cold builder outside its five new slots, the entire intervening gap, and even unused bytes of the new window. This preserves the native producer contexts, getters, fill joins, wait and returns without masking whole skipped sequences. The standalone range is `[0x84004ccc,0x84004d0e)` and the builder is `[0x84004e76,0x84004f4a)`.

## API and synthetic controls

Python 3.9+, standard library only:

```sh
python3 -m unittest -v
```

`verify(selected, w27, w28, source_lock, pin)` takes three immutable `Loaded(code, data, rx, runtime_data)` records, raw source-lock bytes, and a `W28Trust` (`parse_w28_trust` reads its JSON encoding). It returns a `Report` counting differing bytes in the standalone slot, five builder slots and emitted spans, or raises `VerificationError`; there is no partial pass. `verify_w26_sources` optionally fingerprints the raw `routes.S`, `fill.c`, `pool.ld` files. Limits: nonempty byte blobs, 8 MiB per image blob, 1 MiB for the lock or each optional source, 16 KiB for W28 trust JSON and at most 32 emitted spans.

The tests use fictional images and independently frozen synthetic pins. They exercise mixed CODE, copied RX, packaged DATA and runtime DATA in both directions, altered lock bytes, RX shape and exactness, corrupted inherited sections even with refreshed whole-image hashes, and W28 routing, forbidden deltas and input bounds. The local-file entry point is also covered with synthetic files.

## Local actual-input entry point

Where saved artifacts are available locally, each role takes four **regular read-only file inputs** in this order: `CODE DATA COPIED_RX RUNTIME_DATA`. CODE and copied RX must cover the exact same byte extent with no headers or padding added, based at `0x84000000`. Use the raw byte extent underlying the checkpoint's runtime DATA hash, not the packaged DATA file, a JSON digest, or an inferred reconstruction. The copied slots have no fallback to the requested files.

```sh
python3 preserved.py \
  --selected "$W28_SELECTED_CODE" "$SELECTED_DATA" "$SELECTED_RX" "$SELECTED_RUNTIME_DATA" \
  --w27 "$W28_PARENT_CODE" "$W27_DATA" "$W27_RX" "$W27_RUNTIME_DATA" \
  --w28 "$W28_CHILD_CODE" "$W28_DATA" "$W28_RX" "$W28_RUNTIME_DATA" \
  --source-lock "$SOURCE_LOCK_FILE" --w28-trust "$APPROVED_W28_JSON"
```

The CODE variable names are from s1; the other variables are placeholders for local artifacts, not assumed checkpoint filenames. Optionally append `--w26-sources ROUTES.S FILL.C POOL.LD` with local paths. Exit 0 prints only status and byte counts; verification or input failure exits 1; command usage errors exit 2.

The W28 trust file must come from independently approved build/capture evidence, **not from rehashing the specimen under test**. Use a JSON object with exactly these fields:

| Field | Value |
|---|---|
| `code`, `data`, `runtime_data` | Three lowercase 64-character SHA-256 strings for their respective extents. |
| `routes` | Object with exactly `w28_stand_route`, `w28_boot_route`, `w28_small_ptr_route`, `w28_small_clear_route`, `w28_regular_ptr_route`, `w28_finish_route`. Each value is its absolute PC as a JSON integer (decimal). |
| `sections` | Nonempty array of `{ "pc": <absolute integer>, "bytes": <length integer>, "sha256": <digest string> }` objects. Give the emitted extents only, including the adapters and compiled text. Spans must be within the W28 window, nonoverlapping, and contain the named entries. |

## Evidence and limits

- s1:3–5,11 establishes the load base, stationary ranges, W26 destinations, W28 hook slots/window/symbol names and local CODE inputs. It does not provide the W28 hashes, concrete emitted extents or route PCs.
- s2:3–24 and s3:64–79,129–143 establish the RX PCs and selected/W27 byte identities. `loader.rows.parent` in s3 is selected production; it is **not** `build.parent_code` (W26).
- s4:62–124 pins the W26 compiled spans and the three optional source files; s3:33–58 and s5:35–58 pin the respective producer sections. The common lock digest is recorded in s3:58, s4:99 and s5:58. Lock verification fingerprints bytes, not a replay of the source-tree lock procedure.

This is a static byte-integrity check, not proof of capture origin, instruction execution, dynamic memory ordering, or ABI/rejoin behavior. Local provenance of the snapshots and W28 trust anchors is the caller's responsibility; identical bytes from different origins cannot be distinguished. No real-image verification or test execution is claimed by this proposal.
