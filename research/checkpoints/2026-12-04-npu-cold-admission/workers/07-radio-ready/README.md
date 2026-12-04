# TX7 r7 START and normal post-WA poll

This offline tool reads local artifacts and emits JSON to stdout. It never writes a receipt, loads a kernel module, or contacts a device. There are three distinct evidence scopes:

- **Prior receipt (`receipt`, s5/s7):** TX6P2 r4 is not TX7 r7. The modeled TX6P2 chain retained state 1, with 101 reads and 101 sleeps, no ready pass, and `-EIO`; the stationary control failed with `-ENOMEM` before the poll. The September same-boot evidence supports an inferred ready pass, not a sampled ready-register value. Receipt-only mode checks those pinned fields, not raw logs, and leaves `host_observation` null.
- **Fresh host comparison (`host_observation`):** re-hash the real r7 module triplet, extract allowlisted September members to memory, and recheck the four generic image bytes across the local view, pinned archive and pinned September filesystem. Derive typed START inputs from source and firmware metadata. Execute both cohorts' real connac START packers through their original send boundary, checking CID, reply-wait flag, and eight payload bytes (`LE32 option` then `LE32 address`). Also execute the two r7 poll argument blocks described below. Neither START send, WA loader, poll helper, nor post-poll branch executes. The September `.text+0xffac` operands are statically resolved from the pinned WA xref and all direct paths to that call, specializing a recognized part test for the 0x7996 comparison. A linear read across a shared-tail join is not proof; unresolved/ambiguous arguments are refused.
- **Physical boundary (`boundary`):** no radio-issued completion, ready sample, DMA retirement, running radio, or current physical FIT/boot is observed. A host START override argument is not an observed firmware PC. The source excerpts about TX/RX routing and sequence matching are neither device replies nor a prediction of their contents.

## Correct r7 site

The host's separate s10/s11 witness established the following paths on `mt7996e.ko` (`257f54d1…`). This proposal independently checks and runs the bounded block; it does not read s11 as a result or import the coordinator's harness.

- Static WA anchors: generic name via `ADRP x2` at `.text+0x131b4` and paired `ADD` at `.text+0x131bc`, variant `CSEL` at `.text+0x131cc`, branch at `.text+0x131d0` to `.text+0x12d08`. `w3=1` at `.text+0x12d10`; `.text+0x12d18` calls `__mt7996_load_ram`. The `CBNZ` at `.text+0x12d20` is the nonzero return branch. The observer starts at its zero-return successor `.text+0x12d24`, not by supplying a success result to it.
- Two separate emulators supply only a synthetic part ID to the original chip check. `0x7996` runs the `w3=7` arm at `.text+0x12d34`; `0x7993` runs the `w3=3` arm at `.text+0x12f2c`. Both reach the common argument setup at `.text+0x12f30` and stop **before** `____mt76_poll_msec` at `.text+0x12f48`. Arguments are `(0xe00f0, 7, target, 1000, 10)` (register argument, mask, target, timeout ms, cadence ms). The `TBZ w0,#0` at `.text+0x12f4c` is the static failure gate. Targets 7 and 3 are operands, not reads.
- `.text+0x13288` is the separate poll after the restart command. It is excluded even if its arguments look similar; neither it nor `w21` supplies the normal post-WA target. Only the 0x7996 case is compared to September; the r7 0x7993 case is reported separately.

## Run from the canonical checkout

Keep `compare_start.py`, `start_cfg.py`, `start_native.py`, `start_source.py` and `test_radio_start.py` together. Use Python 3 with `-B` for read-only imports. Receipt-only needs only Python. Full mode uses `pyelftools`, Unicorn with ARM64, GNU `tar`, `unsquashfs`, the staged `zstd` and `/proc/self/fd`. The full run uses the retained September SquashFS and source archive (paths/pins in `compare_start.py`) and the local mt76 source/firmware view (`--selected-source` overrides the documented scratch default). This view is for derivation, not proof of a full source/binary match. No other firmware variants, external tools from the network, or producer runs are needed.

```sh
python3 -B "$proposal/compare_start.py" --repo "$PWD" --receipt-only
python3 -B "$proposal/compare_start.py" --repo "$PWD" --module-map "$r7_map"
python3 -B -m unittest discover -s "$proposal" -p test_radio_start.py -v
RADIO_START_REPO="$PWD" RADIO_START_MODULE_MAP="$r7_map" \
  python3 -B -m unittest discover -s "$proposal" -p test_radio_start.py -v
```

`--current-modules DIR` / `RADIO_START_MODULES=DIR` can replace the map. A map has exactly `mt7996e.ko`, `mt76.ko`, `mt76-connac-lib.ko`; values are paths (relative to the map) or `{ "path": "…", "sha256": "…" }`. The supplied paths or claimed pins cannot override the hard-coded artifact checks. The r7 pin prefixes are `257f54d1`, `8a040f3b`, `d3150552`, respectively. If using a nondefault local source view, pass `--selected-source` and set `RADIO_START_SOURCE` for the artifact test. Without a module input the actual-artifact test is skipped; without Unicorn the two synthetic execution controls are skipped. No writes or temporary extraction are needed in either case.

The tests challenge a restart-site decoy, swapped WA relocations even with identical literal bytes, altered loader/chip/failure edges, altered live reads and operands, an unresolvable September shared tail, wrong cohort pins, and wrong START byte order/wait behavior. The artifact test checks both real native packers, both r7 arms and the historical comparison. The revised files and tests have not been run by the proposal author; s10/s11 are evidence for the independent host run, not a test report for this revision.
