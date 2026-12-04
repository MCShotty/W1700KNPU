# RX reader raw-pair delta audit

## Inputs and invocation

Use Python 3.11+, the checkout's `tools/npu_image.py`, `pyelftools`, and Capstone with RISC-V+C support. The verifier takes two `(CODE: bytes, DATA: bytes)` tuples, the path to an independently retained, newly linked `reader.elf`, and the decoded **selected TX7** manifest. In the s1 interface, use `ingress_raw` and `reader_raw` from `reader_build.build(tmp)`, and `tmp / 'reader.elf'` from the direct build. Do not use a `published()` pair. The manifest is the selected `pair.parent.i['RAW'] / 'manifest.json'` referred to in s5:39, **not** the ingress export manifest or a manifest supplied by the child. Its `memory_layout.occupied` must list integer-address, half-open `start`/`end` intervals. Any `sections` intervals are also honored. The verifier does not invoke the builder.

```python
from verify_reader_delta import Refused, verify

report = verify(ingress_raw, reader_raw, reader_elf_path, selected_manifest)
# Optional keyword: lock_fingerprints=(lock_before_sha256, lock_after_sha256)
# Refused (a ValueError) means no proof was established.
```

For CLI use, `INGRESS_RAW` and `READER_RAW` name the local directories holding those tuples as `CODE.bin` and `DATA.bin`. `LINK` is the reader link directory; `SELECTED_RAW` is the selected raw directory above; `AUDIT` is this proposal directory.

```sh
PYTHONPATH="$REPO/tools" python3 -B "$AUDIT/verify_reader_delta.py" \
  --parent "$INGRESS_RAW" --child "$READER_RAW" \
  --reader-elf "$LINK/reader.elf" --selected-manifest "$SELECTED_RAW/manifest.json"
```

Success writes one JSON audit to stdout and exits 0. Rejection writes a reason to stderr and exits 1 (argument errors exit 2). Optionally append `--lock-fingerprints BEFORE AFTER` with SHA-256 hex digests of `firmware/source-lock.json` captured before and after the experiment. Both must match s7's TX7 pin. These are caller-supplied fingerprints, not observations made by the verifier. Omission is reported as `null`.

## Evidence and acceptance rule

| Item | Scoped evidence and resulting check |
|---|---|
| Parent | s5:33–51 establishes the ingress delta on the scheduler pair. s7:25–28, 168–204 pins the exact ingress **raw** CODE and DATA; require both hashes, even without lock fingerprints. Raw tags, lengths, loader slots and descriptors are checked on both tuples (s7:86–93; s8:10–11, 49–59, 130–135). |
| Link | s1:3–5, s2:21–31, and s3 require the reader entry and three fixed external helpers. Use s8:71–82 for linked ELF32 LE RISC-V `ET_EXEC`. Require just one nonempty allocated section: `.rx_reader`, `PROGBITS`, AX, VMA `0x84054400`, size `1..0x2000`. Require the unique `w1700k_rx_read` function at that same ELF entry and within the section. `rxr_enqueue=0x8400ac30`, `rxr_release=0x84004d0e`, and `rxr_diagnostic=0x840048f4` must each be a unique `SHN_ABS` symbol. |
| Cache op | s4 places the word `0xfc250073` at `rxr_discard`, immediately followed by `ret`. Require those bytes at the bounded `rxr_discard` function symbol, with either the compressed or full-width return. An incidental word elsewhere doesn't qualify. Don't disassemble the whole mixed text/rodata section or ask Capstone to recognize the custom instruction. |
| Hook and placement | s1 names `0x8400c284` and `0x84054400`. The derived displacement is `+0x4817c` and the little-endian `JAL x0` is `6f80c417`. Verify the actual four bytes by decoding opcode, `rd` and signed displacement and comparing with s8:90–96. Check the pinned parent's four displaced bytes end on an instruction boundary (s8:120–123). Check the *actual ELF extent* fits inside CODE, is zero in the parent, and does not intersect selected occupied ranges or the earlier bodies (s5:10–11, 35–46; s6:20–21, 35–39). |
| Exact CODE scope | Child CODE has parent length, exactly the hook at the site and the entire linked section at entry. The prefix, gap, and suffix must equal the parent byte for byte. This preserves the scheduler hook/body at `0x8400f8be`/`0x8405403c` and enqueue hook/body at `0x8400ac30`/`0x84054200`, not just their entry instructions. |
| Exact DATA scope | DATA ends at offset `0x6480`. Both descriptors must match their own CODE and payload; all three ABI provision slots (offsets `0x6300`, `0x6380`, `0x63a0`) must be zero. Only the descriptor CODE digest at `[0x6440,0x6460)` can differ (s7:86–118; s8:49–59, 130–135). Equivalently, child DATA is the unchanged parent prefix `[0,0x6400)` plus `descriptor(child_code, parent_payload)`. Rehashing a mixed or out-of-scope edit does not authorize it. |

The JSON audit records the actual input hashes, ELF section span/hash, original hook bytes and verified jump, and numerical counts of differing bytes, rather than assuming a particular reader build's section size or digest. `npu_image.validate` enumerates production profiles, sections and exact CODE coverage (s8:303–408). It is not applied to either experimental tuple; no production gate or selection flag is changed.

## Tests and limits

```sh
PYTHONPATH="$REPO/tools" python3 -B "$AUDIT/test_verify_reader_delta.py" -v
```

The suite writes only temporary inert ELF/raw fixtures. Its positive controls include interval endpoints that only touch, an odd section tail, both return encodings, and the section-size limit. Rejections include both mixed directions, a counterfeit parent, prior hook rollbacks and body edits, changes adjacent to each permitted region, resized files/sections, nonzero or occupied placement, split original instructions, descriptor/slot changes, and wrong ELF/ABI/cache/jump fields. Out-of-scope CODE and payload mutations are also tested with fresh self-consistent descriptors. Only the tests mock the ingress pin, to exercise structural checks without real raw firmware.

This is a byte audit relative to trusted reference inputs, not source or manifest authentication. Treat the interval map as complete and the ELF as the independent reference: consistent substitutions to both ELF and child within the permitted section are not detected if they still satisfy the structural checks. The ELF is a section source, not an image to load; this does not prove whole-program behavior or linker/source provenance. These files were not executed here; no actual reader hashes, loader runs, production selection results, publication, or physical/device observations are claimed.
