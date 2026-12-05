# W25 cold-reset evidence check

`w25_cold.py` checks two fresh **normal, closed** cold-reset observations: W25's `parent` runs the W24 loader publication, and W25's `child` runs the approved W25 publication. The historical W24 `BOOT.json` is pinned to the contents in **s2**. Its `child` is W24; its `parent` is W23 and is not the before image for this check.

## What must match

- **Loader publication:** `parent.pre` must equal W24's `child.pre`. In `child.pre` only the CODE and initialized runtime DATA SHA-256 leaves may take independently approved values. The region bases and sizes cannot change. The receipts also bind to the raw W24 `BOOT.json` and the approved raw W25 `PAIR.json` by SHA-256. These links and the publication digests are identity checks, not execution exceptions.
- **Cold execution evidence:** both fresh rows must retain the exact gate and initializer records (including order and register/argument values), five closed parked samples, and the terminal PCs of harts 0–7. The 2,048 startup ID allocations, 8,192 descriptor effects, descriptor-event digest, normalized `pop_port_trace` lock fingerprint, and L2 digest are pinned. **s4:27–31** reports 6,144 inherited lock-port accesses; **s2** exposes their fingerprint, not a separate event-count field. This checker compares that fingerprint, not a count inferred from the allocation count.
- **Original probes:** addresses, totals and ordered first entries must project exactly to W24. The only positive legacy totals are one each for hart 2's `hart2_entry`, `worker`, `gate_core2_startup_site`, and `gate_core2_startup`, in that order. The totals and first-entry records together fix the legacy counts by hart. The outer service, selector and C body remain unentered as recorded in **s2:7–28,120–136,461–477**.
- **Added probes:** historical W24 did **not** measure them. The fresh W24 parent and W25 child must both measure them. Compare all per-hart counts and the entire ordered first-entry list, including where new observations occur among original ones. A missing value is not zero. Matching positive hits at an unchanged entry are reported, not erased. An entry at the patched instruction or anywhere in the W25 code window fails the unchanged-cold check, even if both receipts report it. An instruction-entry hook cannot establish that a changed instruction did not retire.

The added probes come from **s1:3–5**:

| Probe | Entry PC or range | Meaning |
| --- | --- | --- |
| `id_return_public` | `0x84004b96` | Native public return entry |
| `id_return_patch` | `0x84004baa` | Post-acquire word that differs |
| `id_return_epilogue` | `0x84004c04` | Original epilogue |
| `native_acquire` | `0x840064b4` | Shared acquire entry |
| `native_release` | `0x8400651c` | Shared release entry |
| `hart_id_leaf` | `0x84004212` | Shared hart-ID leaf |
| `id_return_window` | `0x84058c00` through `0x84058fff` | Whole reserved window, including selector/body; no guessed C symbol address |

Hits at shared helpers need not be calls from the ID return routine. Even a public entry is not evidence of a completed return. The window probe catches entries that do not pass its first PC.

## Receipt contract

`w25-id-return-cold/v1` is the proposed W25 `BOOT.json` format, not a claim about an already published W25 file. Use the W24 top-level and per-cohort layouts with these changes:

1. Set `schema` to `w25-id-return-cold/v1`, `previous` to the lowercase SHA-256 of the **raw** input W24 `BOOT.json`, and `pair` to the lowercase SHA-256 of the approved W25 `PAIR.json`. Keep W24's `scope` and the three boolean-false fields `forced_ready`, `observer_writes`, and `physical`. Exactly `parent` and `child` are required.
2. Set `sites` to `probe_sites()`, covering both cohorts. Point values are integer PCs; the window is a `{"base": 2214956032, "bytes": 1024}` range, with `base` denoting `0x84058c00`.
3. Populate all observations freshly, in the original cold-reset observation lifetime. Expand `observed_sites` to one integer total for every probe. Add `site_counts_per_hart`, an object with exactly the string keys `"0"`–`"7"`; each row has every probe with a nonnegative integer count, including zero. Each total must be the sum across harts. `first_site_per_hart` lists `[hart_number, probe_name, pc]` once per positive pair, at its first entry, in observation order. No zero-count pair can occur in that list.

Do not pad a historical W24 row with zeros or copy its execution fields into the fresh observations. The comparison rejects unexpected fields, duplicate receipt JSON keys, type substitutions such as `0` for `false`, and inconsistent visit records.

## Local inputs and passive collection

In the verified offline sandbox, with the two local BOOT receipts available in the documented formats:

```sh
python3 -B w25_cold.py "$W24_HERE/BOOT.json" "$W25_HERE/BOOT.json" \
  --pair "$W25_HERE/PAIR.json" --approval "$APPROVAL"
```

`$APPROVAL` is a separate file from a trusted review of the W25 pair and its checked-loader publications, not an identity taken from the proposed BOOT receipt. Its format (replace all placeholders) is:

```json
{
  "schema": "w25-cold-approval/v1",
  "pair": "<SHA-256 of actual W25 PAIR.json bytes>",
  "child": {
    "code": "<SHA-256 of checked-loader CODE>",
    "runtime_data": "<SHA-256 of checked-loader initialized runtime DATA>"
  }
}
```

Digests use 64 lowercase hex characters. `runtime_data` refers to the loader's published runtime region, not the raw DATA input. The checker binds PAIR by its raw bytes; it does not interpret its unpublished W25 schema or verify a binary patch. `check_files(w24_boot, w25_boot, w25_pair, approval)` is the read-only path helper; `compare` takes the same arguments as bytes. The CLI prints separate publication identities and matched added-probe observations on success, or a field-specific rejection and nonzero exit. It neither enters nor establishes the sandbox.

For a qualified collector, `install_passive_probes(add, UC_HOOK_CODE, current_hart)` implements the hook registration convention in **s3:30–45**. Install it once per fresh observation in the existing hook context for the correct monitored CPU, in place of the old *probe counting loop* only, not any original reset or observer logic. The hart accessor should read the existing observer's current hart (`live["h"].hart` in s3). All point and range hooks must be active throughout that normal observation. After it completes, merge the returned snapshot function's result into that cohort row. The hooks only count host-side entry notifications. They do not start or resume a guest, alter registers, or emulate any device or lock response.

Only the W24 harness contract and W25 interface are available here. There is no W25 checked-loader replay or sandbox wiring in this proposal; the collector hook and file checker do not fabricate either. Trust in the independently approved publication and in complete observations from the qualified harness is required. A match is equality of recorded evidence, not a whole instruction trace, a proof of how the receipt was produced, or evidence of physical arbitration, DMA retirement, or pending TX reuse.

## Unit tests

From the directory containing the three files:

```sh
python3 -B -m unittest -v test_w25_cold
```

The standard-library tests use synthetic receipts, local temporary files and callback notifications only. They cover drift in both cohorts, swapped or rehashed publications, missing zeros, hart migration with unchanged totals, order drift, incoherent hits, and entries into changed code. No board, loader executable, emulator, downloads, artificial device start, broker, READY override, failed-lock execution, forced grants, or buffer reclaim is involved. The tests and actual-input checks were not run as part of this proposal.
