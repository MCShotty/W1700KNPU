# Cold-effect verifier

Python 3.8+, standard library only. From this directory:

```sh
python3 -m unittest -v test_effects
python3 effects.py w26 /local/w26/BOOT.json
python3 effects.py w28 /local/w28/normalized-report.json
```

`python3 effects.py w26` uses `$W26_HERE/BOOT.json`; setting `W26_HERE` also enables the actual-input unit test. The W28 path is explicit: no W28 observer export or filename was supplied. `verify_w26`, `verify_w28`, and `read_report` are also importable. The CLI reads only the supplied local JSON (limit 1 MiB, no duplicate keys), prints a checked summary, and exits nonzero on rejection.

## Contract

Both modes check a fixed grammar, not just agreement between reports. The 24 markers are: eight descriptor stores; getter `0x8a`, pointer, small fill, small consumer then producer clears; getter `0x12`, pointer, regular fill; resident false, wait, resident true, zero fill; getter `0x1d`, pointer, regular consumer then producer clears. Getter return links are `0x84004eca`, `0x84004eee`, and `0x84004f2c`. The two resident samples are at `0x84004f0a` and `0x84004f16`; the sole wait entry has argument `100` and link `0x84004f16`.

The summary projects either input to the same W26-style `sequence`. It counts 15 fixed stores and 73,728 table stores (16,384 / 28,672 / 28,672 halfwords). W26 checks both `initializer` cohorts independently, including their getter RA/SP records, observed public return, resident samples, wait count, and cohort-specific loop PC/rejoin/source records. It does not audit the unrelated top-level startup sections.

### Normalized W28 input

This is a local exchange format, not an assertion about the native W28 export schema. The object has `schema: "w28-cold-effects/v1"`, `gp` (observed builder GP), `sequence` (one complete cold run), and `forced_ready`, `observer_writes`, and `physical`, each `false`. The only optional member is `fixed_ordered_sha256`. Use JSON integers for addresses, arguments, sizes, and values (hex below is explanatory).

| Sequence row | Required observation |
| --- | --- |
| `["store", role, bytes, address, value]` | Executed fixed-field store: effective address, actual width, and actual written value. Roles are the W26 `sequence` labels. Relative GP cells are checked against `gp`; absolute cells and all literal values are checked against s1. |
| `["getter", selector, entry_ra, return_pc, a0_u32]` | Selector and RA at getter entry, plus PC and actual `a0` sampled on return before the store. Do not populate `a0` from the store, selector, or expected value. |
| `["fill", table, halfwords, ordered, contents, bytes, store_pc]` | `small`, `regular`, or `zero`; observed loop count, W26-compatible ordered address-relative and contents SHA-256, executed width `2`, and redirected store PC. Do not substitute baseline hashes for measurements. |
| `["resident", pc, ready]` | At the actual read; `ready` must be a JSON boolean. |
| `["wait", argument, link]` | Observed wait entry with its argument and return link, not inferred from the reads. |

Keep the observed order. Do not sort, collapse fixed stores by address, or insert expected rows to replace missing observations. The separately measured standalone eight-word setup does not belong to this cold sequence. W28 getter-to-store checks use the three sampled return values, not the hex selector tokens used by W26.

**Hashes.** Both modes pin each legacy loop `ordered` and `contents` hash; matching a digest-shaped string is not enough. Neither the legacy hash preimages nor the encoding of the ordered records are in s1–s3, so the verifier does not regenerate those digests. Separately, W28 recomputes its fixed-store `fixed_ordered_sha256` from the validated rows and compares it if supplied. It is SHA-256 over `b"w28-fixed-relative/v1\x00"` followed by the fifteen records in observation order. Each record is an ASCII region byte (`S`: base `0x3e901000`; `G`: observed GP), a little-endian u32 byte offset, a u8 width in bytes, and a little-endian u32 actual value (zero-extended for u16). Absolute GP and store PCs are not in this hash; actual pointer bits are. It is not a legacy loop hash.

## Evidence and limits

- **s1:3–7** supplies the fixed address/width/value contract and preserved getter links and loops. **s2:957–1436** supplies the two W26 initializer records and role/order observations. **s3:13–79** corroborates the per-loop commitments, width, and totals; its agreement flag is not accepted in lieu of checking BOOT.
- W26 contains symbolic pointer labels and a reported match flag, not raw getter return values or executed fixed-store effective addresses. Only W28's normalized rows allow checking those raw relationships. Neither input proves that its exporter omitted nothing or that its observations are authentic. No legacy per-store trace, full W28 ABI/public-return proof, or standalone-run proof is claimed.
- A matching pointer store does not show external use, ownership, admission, or successful device activity. Both summaries say `external_use: not_established`. The verifier has no device, network, firmware, or target-state access.
- Tests cover synthetic positive profiles and adversarial mutations; the optional actual BOOT check is separate. No tests or actual-input runs were executed for this proposal.
