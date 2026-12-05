# W29 inherited CODE checks

`inherited.py` is a read-only verifier for the fixed nominal W29 build on local files. It checks net byte preservation and a few fixed instruction sites; it does not boot CODE, send requests, or change production gates. `test_inherited.py` uses fabricated byte arrays only.

## Evidence and provenance

- **s1:3–12:** W29's direct parent is W28 (`7df47b31…`), at CODE base `0x84000000`. The six public functions total 142 bytes, but only five 4-byte entry replacements and the 6-byte TXcheck replacement are authorized outside the route island. The new island is `[0x8405c000, 0x8405c800)`.
- **s2:3–25:** The selected comparison (`3b28d3f2…`), W27 (`6114c8d6…`) and W28 have the same pinned fence-body SHA. The PCs are `0x8405402e`, `0x84054032`, `0x84054034`; the 4+2+4-byte core ends at `0x84054038`. The catalogue does not say where the enclosing 16-byte span starts. The verifier derives it by requiring a unique match to the selected SHA among the four halfword-aligned windows containing that core. It compares **all 16 bytes** on W29, not the ten instruction bytes alone. It checks the two FENCE opcodes and the middle instruction width without guessing the owner-store subtype or claiming memory-order behavior.
- **s3:2–11,72–123,244–258; s4:2–11,33–51,129–143:** The W27 `.put_*` and W28 `.setup_*` section pins are checked at their exact PCs. Build parentage is not `loader.rows.parent`: the earlier loader control uses the selected image. The W28 `.setup_builder` uses the W28 **child** pin; the parent and stock stationary reference ELF bodies have other fingerprints. A rebuilt region is not evidence for byte equality to superseded W26 code.
- **s1:16:** `W29_SHIPPING_CODE` names the production comparator, not the direct parent. `W29_STOCK_ELF` is a previous-form wrapper reference, not a shipping CODE identity. Stock is independently pinned and reported separately; equality against stock is never the W29 preservation criterion.

These are records of expected bytes and roles, not a new measurement of local CODE. The catalogue does not supply the W29 child or shipping SHA, current W29 section/symbol rows, exact W25/W26 inherited bounds, the registration/ACK/logging implementation bounds, full native handler extents, or the complete old reservation layout. The full check requires those from independently reviewed local records and refuses missing required rows. It does not derive expected pins from the images under test.

## Run offline

Use Python 3.8+ and local regular files. Set the existing `W29_PARENT_CODE`, `W29_CHILD_CODE`, and `W29_SHIPPING_CODE` path variables, or use the corresponding `--parent-code`, `--child-code`, and `--shipping-code` flags. Inputs are raw CODE sections, not ELF/container files. No CODE bytes are printed.

```sh
# W28 only: check the catalogue pins and the zero window; no claim about W29.
python3 inherited.py --catalogue-only

# Full check, using the separately authenticated pin book described below.
python3 inherited.py --pins "$LOCAL_REVIEWED_PIN_BOOK" --pins-sha256 "$REVIEWED_PIN_BOOK_SHA256"

python3 -m unittest -v test_inherited
```

A failed check returns nonzero and identifies the role or bound that failed. A successful catalogue-only run explicitly lists unchecked items; it is not a substitute for a full run. Neither the tests nor a real-image run was executed in preparing this proposal.

## Reviewed pin book (JSON schema 1)

Normalize the independently sourced rows into this small input. Keys are exact; duplicate keys are refused. A **bound** is an object with `pc` and `bytes` (integer absolute software PC and positive length, a half-open range). A **pin** is a bound plus `sha256`. All digests are lowercase SHA-256 hex. For example, carry over `pc`, `bytes`, and `sha256` from a reviewed CODE section pin, not from a fresh dump of the candidate. Pin the exact JSON bytes after independent review; a matching JSON digest establishes integrity, not who selected the bounds or whether the layout is complete.

| Top-level key | Required contents |
|---|---|
| `schema` | Integer `1`. |
| `parent_code`, `child_code`, `shipping_code` | Three CODE SHA strings with distinct roles. `parent_code` must match the compiled-in W28 pin. |
| `sections` | W29 section name to pin. Use the current build's wrapper and island section pins; these may include padding. Each section stays within one public wrapper or the island, and their union must cover every allowed edit. |
| `symbols` | Exactly the six `w29_<name>_route` and two `w29_read_<byte-or-word>` bounds in s1. Use the emitted extents from reviewed link/symbol records, not the whole section or guessed space to the next symbol. |
| `inherited` | `W25` and `W26`, each a nonempty name-to-pin object for the surviving source regions on direct W28. Use current inherited bytes at their reviewed bounds, not hashes across regions already superseded by a previous build. The seven W27/W28 pins from s3/s4 are built in. |
| `native` | `registration`, `ack`, `logging`, each a nonempty name-to-pin object for the existing bound checks, plus `handlers`, mapping string IDs `"18"`, `"32"`, `"8"`, `"23"`, `"7"`, `"12"` to pins starting at their original entries from s1. Use the full reviewed extents, not just an entry opcode. The TXcheck diagnostic call has an additional built-in byte comparison. |
| `reservations` | Old CODE allocation name to bound, including allocated padding and blank reservations. The inventory must cover the existing out-of-line W27/W28 sections and account for s2's `packets`. If the reviewed old layout places `packets` outside CODE, its value can instead be `{"outside_code": "local layout evidence locator"}`; no DATA check is implied. Do not use this escape for an unknown CODE location. |

The old allocation inventory is a trust input: zero bytes cannot distinguish unused from reserved space. Every recorded old CODE reservation must be unchanged and disjoint from the W29 edits and new island. The verifier also checks the entire W28 island is zero and compares every byte outside the exact six hooks and eight symbols, including wrapper suffixes, inter-wrapper gaps, padding within hashed sections, and the island tail. A matching section hash alone never grants permission to overwrite its padding.

## Interpretation at the checks

The six original handlers and the reviewed registration, ACK and logging bounds must match W28 at their pinned spans. The five ordinary native JALs must stay byte-for-byte. At TXcheck, the diagnostic call at `0x8400fba0` stays unchanged and its link value remains `0x8400fba4`; the halfword **at** that link PC changes to `c.mv a0,s0` as specified. The candidate `JAL ra` at `0x8400fba6` must target the pinned W29 route and have link `0x8400fbaa`, not be credited as a direct call to `0x8400e30e`. These are static checks; they do not prove route execution, register restoration at native rejoin, or that the no-link tail ran.

This does not measure a traced registration, log event, ACK timing, mailbox completion versus device retirement, WAIT producer identity, or hardware behavior. It does not validate a capture, host/guest interaction, source reproducibility, or bytes outside CODE. No physical binding, speculative branch controls, or senders are part of this work.
