# W28 checked-loader capture audit

This is a read-only verifier of existing captures from the mocked checked Linux C harness. It does not run the loader or firmware, touch a device, or make a hardware, production-selection, or gate claim. Nothing is uploaded.

## Run locally (Python 3.8+, standard library)

```sh
python3 -m unittest -v
python3 loader.py --capture /local/capture-root --w28 "$W28_HERE" --w27 "$W27_HERE"
```

`--capture` names the directory containing the eight case directories below. `W28_CAPTURE` is an equivalent verifier option via the environment. `--w28` needs `PAIR.json` and `LOADER_OBS.json`; `--w27` needs the original W27 `PAIR.json` (raw SHA-256 pinned, no reformatting). The entry point targets a W28 continuation of the evidenced W27 receipt layout and checked Linux source pin; the W28 observer binary may have been rebuilt. The Python API is `loader.verify(capture, w28_here, w27_here, ...)`. Missing or inconsistent evidence fails; there is no digest-only mode.

If already present locally, `W28_CHILD_CODE`, `W28_PARENT_CODE` and `W28_SELECTED_CODE` (or `--child-code`, `--parent-code`, `--selected-code`) are compared **byte for byte** against their capture input cohorts. `--obs-sha256` can pin the raw W28 observation receipt to an independently recorded SHA-256; this does not replace any file read.

## Case matrix

| Directory | CODE input | Raw DATA input | Expected result |
|---|---|---|---|
| `candidate` | W28 | W28 | 0 |
| `corrupt-data-payload` | W28 | one-bit-damaged W28 | -22 |
| `mixed-code` | W28 | stock | -22 |
| `mixed-data` | stock | W28 | -22 |
| `new-code-parent-data` | W28 | W27 | -22 |
| `parent-code-new-data` | W27 | W28 | -22 |
| `previous` | W27 | W27 | 0 |
| `repeated` | W28 | W28 | 0 |

W27 is the **direct parent**, anchored by W27 `build` and its `loader.rows.candidate`. The **stock comparator** is the legacy selected pair in historical `loader.rows.parent`, not `previous`. No stock/stock run is counted in these eight.

Each directory contributes six measured files: `CODE.bin`, `DATA.bin`, `CODE-before.bin`, `DATA-before.bin`, `CODE-copied.bin`, `DATA-published.bin`. CODE files are 1,099,244 bytes; DATA files are 25,728 bytes. The audit checks all 48 lengths and hashes against `LOADER_OBS.json` and checks the applicable PAIR rows. The separate `row.json` is **only** ten typed counters, with no run ID, lengths, or digests. Both outcomes have two requests. Accepted runs report `checked_pair`, `exposed`, `published` true, two copies, one module pin, one random call, 19 I/O reads and 14 writes. Rejects report those flags false and all those side-effect counts zero. Run IDs are distinct and belong to the observation receipt.

By direct comparison, rejects leave both destinations unchanged; accepts copy exactly the input CODE and publish DATA different from the initial destination **and** from raw `DATA.bin`. The published DATA hashes are runtime pins, not raw pair pins. The six candidate and repeat snapshots must be byte-identical. The audit scans the raw clean and damaged DATA and reports the zero-based byte offset and XOR mask of the sole differing bit. That bit must precede the recorded `0x6400` descriptor boundary, so the 128-byte tail is unchanged; the descriptor format itself is not interpreted.

## Pointer offsets

The catalogue supplies no initialized-loader DATA pointer word map for W28. To verify independently known expectations against the actual files, use `--pointers /local/words.json`. Example **synthetic** plan:

```json
{"checks":[{"case":"candidate","image":"published_data","offset":16,"base":512,"target_offset":144}]}
```

`image` selects `input_data` (raw) or `published_data` (destination snapshot). At the specified aligned, zero-based file offset the verifier reads a little-endian u32 and checks `word - base == target_offset`. `base` and the expected offset must come from independent local evidence, not the word being checked. An absent plan gives `pointer_offsets.status: not-checked`; a supplied plan that fails any assertion fails the audit. The later ordinary-cold slots (`gp+0x7e0`, `gp+0x7dc`, `0x3e901bc0` in s1) are CPU addresses, **not** offsets into the loader's DATA file. This audit does not claim those cold stores happened.

## Evidence and limits

- **Observed:** s1:3,7,9,11 identifies the W27 direct CODE parent, separate cold CPU stores, and the read-only local interface. s2:18–42,89–124,172–214 and s3 document the W27 capture file/counter protocol, case ordering, outcomes and descriptor offset. s4:2–11,60–80,129–144 distinguish W27's raw and runtime pins from the stock row.
- **Adapted, not observed:** the W28-to-W27 case matrix applies that historical layout to the requested W28 continuation. The catalogue contains neither the W28 receipts/snapshots nor a W28 pointer plan. The audit checks consistency with trusted local evidence; distinct IDs and matching files alone cannot prove separate invocations or establish the origin of unpinned W28 receipts.
- The unit tests generate only synthetic byte files (including negative controls with internally consistent synthetic receipts). No tests or actual W28 runs were executed here.
