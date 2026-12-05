# Offline checked-loader verification

```sh
python3 -m unittest -v test_loader_check
python3 loader_check.py --generation 26 --here /local/w26-receipts --images images.json
python3 loader_check.py --generation 27 --w27-pins trusted-w27.json \
    --ordering /local/w26-receipts/ORDERING.json --images images.json
```

Both modes use existing `LOADER_OBS.json` and `LOADER.json`. W27 `--here` defaults to `W27_HERE`. Verification checks the exact eight-row public matrix, full typed counters, pin identities, and distinct before/after bytes for each success. Denials require `-22`, two requests, no copy/device-I/O/random/pin activity, no publication/exposure, and unchanged pinned destination digests.

**W27 input contract.** No W27 loader capture or child pin is in the catalogue. The mode accepts the same receipt shape, mock-harness counters and historical mixed cohort. The independent W27 JSON pin object has exactly `schema`, `pair`, `observer`, `source`, `before_code`, `before_data`, `damaged_data`, `child`, and `run_ids`. `child` has `code`, `raw_data`, and `runtime_data` lowercase SHA-256s. `run_ids` maps the eight case names to exact capture IDs. The W27 previous pair and all three parent image pins are fixed to the W26 candidate (s1/s2). Do not derive expected pins from the receipts being checked.

**Images.** Paths are relative to their manifest or absolute. Example `images.json`:

```json
{"child.code":"child.code", "child.raw_data":"child.raw", "child.runtime_data":"child.runtime",
 "parent.code":"parent.code", "parent.raw_data":"parent.raw", "parent.runtime_data":"parent.runtime"}
```

W27 can take missing CODE paths from `W27_CHILD_CODE` and `W27_PARENT_CODE`. Optional roles are `selected.code`, `selected.raw_data`, `selected.runtime_data`, and `damaged_data`. Actual checks use whole-image lengths and SHA-256s. Missing optional images remain pinned receipt identities, not byte observations. No descriptor parser or raw-to-runtime transformation is assumed.

**Independent checks.** Geometry fixes CODE size `1099244`, DATA size `25728`, and raw descriptor offset `25600`. The original W26 RX receipt (s4) is checked separately, including its previous link. The supplied CODE images are compared over the three-site window. If the full original body bounds are independently known, `--rx-span START END` (absolute addresses, end exclusive) also recomputes its pinned SHA-256.

**Optional snapshots.** `--snapshots snapshots.json` accepts a nonempty subset of exact run IDs, each with four separate whole files. Guards are expected fixture bytes, not inferred from the snapshots. Each file is exactly `prefix || buffer || suffix`.

```json
{"guards":{"code":["aabb","cc"],"data":["11","2233"]},
 "runs":{"w26-loader-01-candidate":{"before_code":"code.pre","copied":"code.post",
                                    "before_data":"data.pre","published_data":"data.post"}}}
```

The checker validates both guards and full payload pins, compares successful outputs to the pinned CODE/runtime DATA bytes, and compares whole guarded buffers on denial. `images_checked` and `snapshots_checked` record byte coverage. Snapshot equality cannot rule out transient writes; pre-copy/pre-I/O denial is supported by the public mock counters. No loader execution, device access, or claim of capture authenticity or physical ordering is involved. Unit tests use synthetic bytes only.
