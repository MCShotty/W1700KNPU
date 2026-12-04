# Read-only TX7 r7 START/poll observation

Run from the private proposal or use its path explicitly. `repo` is the canonical local checkout and `modules` is the coordinator's JSON module map.

```sh
python3 -B "$proposal/compare_start.py" --repo "$repo" --receipt-only
python3 -B "$proposal/compare_start.py" --repo "$repo" --module-map "$modules"
```

The map must have exactly `mt7996e.ko`, `mt76.ko`, and `mt76-connac-lib.ko` as keys. Each value can be a path or an object containing `path` and optionally `sha256`; relative paths are relative to the map file. Claimed digests cannot override the baked-in r7 pins. `--current-modules DIR` is an alternative for an existing directory containing the three files. `--selected-source DIR` optionally selects the local mt76 source/firmware view used for argument derivation; a relative source path is relative to `--repo`. Without that option the existing s1 scratch view is used. The September SquashFS and zstd package archive are whole-file pinned; only named local module, generic firmware, and source members are read.

For an existing Python coordinator, call `full(repo_path, {name: (path, digest), ...}, result)` with `Path` inputs. It fills the in-memory result and needs neither a directory of symlinks nor a global module-map patch. The CLI writes only its JSON report to stdout and returns 2 on refusal.

## Tests

```sh
cd "$proposal"
python3 -B -m unittest -v test_radio_start
RADIO_START_REPO="$repo" RADIO_START_MODULE_MAP="$modules" \
  python3 -B -m unittest -v test_radio_start.ActualArtifactTests
```

Use absolute paths in the integration command, or set `RADIO_START_MODULES` to the existing module directory instead of `RADIO_START_MODULE_MAP`. `RADIO_START_SOURCE` is the optional source-tree override. The integration test is skipped unless its module inputs are set. It checks both genuine packers against the s6 typed START expectations as well as the bound SHA-256s and native poll anchors. Synthetic tests distinguish alternate or joined definitions, call-clobbered registers, unknown writes/transfers, mismatched literal relocations, and changed poll gates from a merely unresolved value.

## Reading the result

- `receipt` is the earlier TX6p2/September evidence projection. The TX6p2 match operand 7 is not a ready read. A receipt-only run has `host_observation: null`.
- `host_observation` is produced only after both real packer-prefix observations finish. WM/DSP/WA arguments come from the checked generic assets and their source recipes. The radio send BL is never executed. The separately inspected poll and its two control-flow successors are not executed either.
- r7 reports `target_expression: "w21"`. If static analysis cannot establish a unique value, `target` remains `"w21"` and target equality is null, not true. A request-conditioned proof, if present, is limited to the explicitly recognized generic WA request edge.
- No new device response, register sample, physical readiness, or drain is attributed to either the receipt projection or this host-only run.
