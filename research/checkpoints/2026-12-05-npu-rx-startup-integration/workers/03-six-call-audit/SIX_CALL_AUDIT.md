# Final RX startup composition audit (private proposal)

This verifies the **final experimental** W18 → RX startup composition. It does not admit the three-section draft or select firmware for production. Standard-library Python; accepts immutable bytes and returns facts and addresses, not firmware bytes. No build, loader invocation, or device access.

## Coordinator API

```python
from six_call_audit import verify_final, VerificationError

report = verify_final(
    parent_code=prior_code, parent_raw_data=prior_raw_data,
    child_code=startup_code, child_raw_data=startup_raw_data,
    elf=final_startup_elf_bytes,
    selected_manifest=selected_manifest_bytes,
    receipt=final_pair_json_bytes,
    previous_receipt=w18_pair_json_bytes,  # optional predecessor receipt
    loader_views=published_views,         # optional, all three or none
)
assert len(report['relocations']) == 5
assert len(report['stationary_calls']) == 2
assert set(report['loader_views']) == {'selected', 'prior', 'startup'}
```

- Use `PAIR.json` from the RX startup integration (s8), verbatim including its terminating newline. `FINAL_RECEIPT_SHA256` is fixed by the reviewed receipt and the canonical writer in s11:201. An optional `receipt_sha256=` adds an agreement check; it cannot re-pin a receipt. If `previous_receipt` is supplied, its whole-file digest must match the W18 identity in s8 `previous` (s3).
- The diff inputs are **W18 raw** and **final startup raw**. Each includes raw DATA with an embedded CODE digest. A DATA export from a loader view is not raw DATA. The optional `loader_views` argument takes the mapping produced by s11 `views()`: `{'selected': (copied_code, runtime_data), 'prior': (...), 'startup': (...)}`. It authenticates all six buffers by role. `selected` is s8 `loader.rows.parent`; `prior` is s3 `loader.rows.candidate`; `startup` is s8 `loader.rows.candidate`. This intentionally does not treat s8 `loader.rows.parent` as the raw composition parent. If omitted, the report makes no loader-memory claim.
- `build.calls` in the final receipt supplies the declarations. An optional `bindings=` can independently supply the same list (or UTF-8 JSON bytes encoding the list); neither input can grant edits. The equivalent object API is `verify(Inputs(...))` with `RawView` for the two raw pairs. Unsupported or inconsistent inputs raise `VerificationError`.

## What is checked

| ELF section | VMA | Bytes | Raw effect |
|---|---:|---:|---|
| `.cold_prefix` | `0x84055600` | 194 | Four 8-byte AUIPC/JALR windows: two lookups, ID init, RX init |
| `.cold_leaf` | `0x84055800` | 536 | One 8-byte tail-clear window, link `x0` |
| `.rx_startup` | `0x84055b00` | 696 | Only new raw extent, ends at `0x84055db8` |
| `.checked_base` | `0x8400b928` | 38 | No raw edit; full linked/parent/child equality |
| `.checked_slots` | `0x8400baae` | 40 | No raw edit; full linked/parent/child equality |

All sections and named function extents are checked in the SHA-256-pinned ELF section/symbol view and compared with raw CODE at the fixed VA mapping. The five AUIPC PCs are `0x8405563e`, `0x84055672`, `0x8405569e`, `0x840556ae`, `0x84055830`. The two table calls (AUIPC at `0x840558d2` and `0x840558fa`) remain byte-identical; their native bodies contain real 32-bit `JAL x1, 0x84005200` at `0x8400b92e` and `0x8400bab4`, producing the required architectural return PCs `0x8400b932` and `0x8400bab8`. The addresses are derived from the decoded instruction and checked against the actual anchor spans, not inferred from a declared symbol name alone.

The verifier compares **all** remaining CODE, including the native helper bodies, selected allocator and stats routes, both original RX fences, bridge, reservation gaps and tail. The original low CODE envelope is a byte comparison, not guessed routine/fence boundaries. It separately decodes the hook and gate JAL at their known sites. The new footprint must be raw-zero in the W18 parent and disjoint from both reservation lists in the whole-file-pinned selected manifest. Raw DATA must agree outside `[25664, 25696)`, and each digest field must match its own complete CODE. Complete CODE, raw DATA, selected manifest and entire ELF are all pinned, including ELF regions that are not copied to raw CODE.

The decoder advances by RV32 instruction parcels inside bounded text, recognizing AUIPC/JALR, JAL, compressed direct jumps and branches, and register transfers. Admitted pairs must preserve their register/link shape, have even pre-mask targets, be locally reachable, and have no decoded alternate entry into the JALR. Unknown register destinations and return shapes remain distinct from known targets. `proved_outgoing` is a local address inventory, not a whole-image control-flow proof. Neither allocator execution nor fence semantics are established from bytes. The final receipt does not declare a separate outgoing-call allowlist.

The old 808-byte draft passed the checked-pair loader row (s9), but the reset observation cut at allocator fallback with a relocated return address, unlike the prior native caller (s10). Loader-valid is not sufficient. The verifier accepts only the final identity and fixed windows above, not the draft even with a supplied digest or wider declarations.

## Hosted tests and scope

Run `python3 -m unittest -v test_six_call_audit` in the proposal directory. Tests use synthetic raw images, a real ELF32 section/symbol encoding, and independently encoded transfers. They refresh fixture pins and embedded digests to exercise structural refusals rather than only the hash gate. Coverage includes anchor getter/return sites, preserved table pairs, wrong target/link/register and misaligned or alternate-entry pairs, gate and protected native/route/fence bytes, reservation boundaries, raw DATA and descriptor, overlapping manifest, malformed or expanded ELF, draft layout, re-pinned declarations, and runtime/raw view mix-ups. The public verifier never accepts those private fixture pins.

Evidence used: s3, s5 and s6 for the predecessor, extents and selected manifest; s8 for final identities and call declarations; s9–s10 for the draft and the RA mismatch; s11–s13 for the composer, the final link map and in-place anchors. Source was inspected; the staged tests and real raw/ELF acceptance were not executed here. No semantic equivalence, complete dynamic control flow, live boot, ingress drain, physical readiness, or promotion verdict is implied.
