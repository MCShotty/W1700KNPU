# W25: offline ID-put caller and selection evidence

The public ID-put address is **`0x84004b96`**. The original listing verifier and tests are unchanged. `actual_caller_selection.py` adds a read-only check of the real local CODE files and a separate check of existing normal public-call receipts. Neither tool executes code from an image.

## Recovered caller edges

| Scope | Linking PC | Form | Width | True link | Evidence |
|---|---|---|---:|---|---|
| Original outer RX `0x84009da4` | `0x84009f6c` | `jal ra,0x84004b96` | 4 | `0x84009f70` | s2:265–270 |
| Original return consumer `0x8400b0a6`, low field | `0x8400b308` | `jal ra,0x84004b96` | 4 | `0x8400b30c` | s3:373–379, 404–423 |
| Same consumer, high field | `0x8400b342` | `jal ra,0x84004b96` | 4 | `0x8400b346` | s3:382–399 |
| Integrated W24 outer C `0x84058814` | `0x8405893e` | resolved `jalr` to `0x84004b96` | 4 | `0x84058942` | s4:417–439, s5:20–26; host byte check |

The first three are literal `ra`-writing calls in the original assembly, not decompiler references. The W24 PC refers to the **linking instruction**, not its address setup. The receipt alone does not establish the JALR operands; the byte check requires actual `rd=x1`, the target from the decoded contiguous setup, and `PC+4` as the link. `0x8400b342` and `0x8405893e` are halfword aligned. An RV32 `c.jal` instead writes `PC+2`; a no-link jump writes neither.

- **Original RX:** a descriptor must enter the processing arm. The pop at `0x84009e74` must not take the `-1`/empty branch. The forward call at `0x84009eb6` returning `-1` selects the cleanup via `0x84009ebe` to `0x84009f66`, which passes the old ID's low 16 bits. This is forward refusal, not failed ID-put acquire (s2:156–205, 238–270).
- **Original return consumer:** the descriptor/allocation, header/list and packed-word flag checks gate the field processing. Each 15-bit field must differ from `0x7fff` and be below the unsigned configured limit at `gp-0x7e8`. Low field takes `bltu` at `0x8400b390`; high field falls through `bgeu` at `0x8400b336`. The optional statistics-pointer tests do not themselves gate the puts (s3:205–210, 239–244, 349–423). The original listing CFG has paths to these calls and return paths bypassing them; this is not an invocation result.
- **W24 C:** the byte CFG checks a local path from the C entry to the put and a return path bypassing it. It can report a decoded branch after the forward continuation, with the arm reaching put before revisiting that branch or forward call. It names a comparison with `-1` only if the limited reaching-definitions check proves the operands; otherwise the exact predicate is `unknown`. The original RX guard is not substituted for the compiled one.

## CODE routing is separate from slot retention

`actual_inputs()` checks the SHA-256 pins from s12 for `selected` (`W25_SELECTED_CODE`), `w24` (`W25_PARENT_CODE`) and `w25` (`W25_CHILD_CODE`), mapped at the s4 guest base `0x84000000`. It checks the three historical offsets in **each** image. `bytes_match` identifies a matching instruction word at the historical offset, not entry reachability or an observed call. It decodes the genuine initial instructions at `0x84009da4`, **`0x8400b0a6`**, and `0x84004b96`; any supported entry redirect reports its PC, width, `rd`, destination and link. `original-prefix` checks only the listing's initial bytes. `entry-redirects-out-of-scope` says that this initial route leaves the bounded original function; retained body slots are not reported as entered, and later reentry is not ruled out. A selected entry destination is not guessed from the original listing.

W24’s public RX routes without a link to `0x84058800`, then the dispatch has a no-link path to C at `0x84058814`. The byte check also compares those outer extents with W25. The s4/s6 fixtures report selectors 0 and 1 and preserved incoming outer `ra`; s4 records native resume `0x84009da8`. The incoming native RX caller links at `0x8400ed8e` → `0x8400ed92` and `0x8400edd8` → `0x8400eddc` are static incoming edges, not ID-put calls or redirects.

The W25 change is **post-acquire**, not a replacement of public ID-put: the adapter compares the public prefix to W24, checks W24's displaced four-byte halfword load and verifies W25's four-byte `rd=x0` jump at `0x84004baa` to `0x84058c00` (s1, s8, s12). It does not execute or test the selector fallback.

## Actual normal public invocation (existing evidence only)

The s4/s6 public RX fixtures are local calls, not evidence of natural worker selection. They do not establish invocation of the ID-put edge. For ID-put, the **s13 `RETURN.json` receipt** describes 24 paired ordinary local calls on W24/W25. `actual_inputs()` ties it to the s12 pair and verified CODE digests, checks public entry, completed acquisition, the W25 C route, release, and arrival at the local caller continuation `0x46510008`. These fixtures come from the ordinary caller in s9, **not any of the recovered sites**. The receipt is read, not recreated or replayed. Pending stops are not counted. Nothing establishes device arbitration, external token/DMA retirement, or permission to reuse pending buffers.

## Run offline

Python 3.10+, standard library only:

```sh
python3 -m unittest -v test_w25_callers test_actual_caller_selection
# Optional original listing/linked-receipt check with complete local text copies:
python3 w25_callers.py --s2 s2.txt --s3 s3.txt --s4 WORK_CHECKS.json --s5 LINKED.json
# In the host sandbox, with the named local CODE paths and W25_HERE set:
W25_ACTUAL=1 python3 -m unittest -v test_w25_callers test_actual_caller_selection
python3 actual_caller_selection.py
```

The last command prints the compact JSON returned by `actual_caller_selection.actual_inputs()`. It reads only the three supplied CODE files and `PAIR.json`/`RETURN.json` under `W25_HERE`. It does not import the loader or runtime harnesses. The listing CLI parses only bounded `ASSEMBLY` rows; its selected-image unknowns are intentional in listing-only mode. The byte CFG follows both branch arms, assumes ABI-linking calls can return, and never visits a callee. `path` is syntactic; `no-local-path` is local only. Opaque exits and unsupported instructions can leave reachability unknown. Truncated/misaligned instruction evidence and wrong CODE pins are errors, not negative call evidence. Register-indirect destinations are not guessed. Unit tests cover mixed widths, genuine redirects with retained slots, unknowns and invalid framing, skipped address setup and incorrect links. No tests were run here; the real-file results are obtained by the opt-in host check.
