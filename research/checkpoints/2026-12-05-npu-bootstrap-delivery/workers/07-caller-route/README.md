# Passive bootstrap route classifier

`route.py` checks one local, normalized software capture against independently verified route pins. The only requests in scope are the six existing nominal 12-byte SETs, in the normal order `18, 32, 8, 23, 7, 12`. The classifier reads observations; it neither creates requests nor runs targets. It does not infer admission, change registration or branches, handle IRQs, or make physical binding claims.

```sh
python3 -m unittest -v test_route
python3 route.py pins.json capture.json
```

Python 3.9+; standard library only. The CLI reads two local JSON files and prints a JSON report. Exit 0 means a report was produced, **not** that delivery was observed. Invalid schema or chronology is an input error. For in-process use call `route.classify(pins, trace)`. `test_route.py` supplies standalone synthetic fixtures, not real dispatcher or retail pins. The tests are provided for local execution; they were not run for this proposal.

## What the catalogue establishes

- **s1, lines 3–12:** the fixed W29 public wrapper entries/spans and request set/order. The native inner-call links are not the mailbox dispatcher's link. In particular, TXcheck's native inner link `0x8400fbaa` (and diagnostic link `0x8400fba4`) must not be substituted for a dispatcher link. The W29 parent, candidate, and shipping comparator are not interchangeable (s1, lines 3, 16).
- **s2, lines 6–59, 63–117, 237–242:** W28 worker chronology distinguishes a call with a proposed target, block observations, a guest return, and arrival at the inner link. A repeated invocation ends at block evidence; registration was not observed. These are not mailbox route pins or proof of W29 delivery.
- **s3, lines 7–140, 159–197, 389:** other selected-generation caller edges and arrival prefixes stop before executing the public callee. They do not establish mailbox delivery through return or reply. Their `selected` identity must not be reused as a W29 pin.

The catalogue does **not** supply a verified selected dispatcher PC and instruction width, the per-wrapper return PCs, the existing reply witness PC, a selected capture identity, or a verified older retail route. There are no defaults for those values. Use independent, trusted local software references and observations; do not derive pins from the trace being judged. The program compares declared identities with pins. It does not authenticate the capture, decode code, or upgrade a fixture or a replay into a continuous Linux/guest interaction (s1, line 14).

## Input contract

All objects use the exact fields below. PCs are even 32-bit software addresses, written as JSON integers or `"0x…"` hex strings. Sequence numbers and request IDs are JSON integers. Identifier tokens use ASCII letters/digits plus `_.:-`, begin with a letter/digit, and are at most 128 characters. `image_sha256` is 64 lowercase hex digits.

### `pins.json`

- Top level: `schema: "bootstrap-route-pins/v1"`, `selected`, and optionally `retail`.
- Each role has `image_sha256`, `binding` (an opaque **software** binding identifier), `dispatcher: {pc, width}`, `reply_pc`, and `wrappers`.
- Pin the actual mailbox link-writing call site and its verified instruction width (2 or 4 bytes). Its fall-through `pc + width` is the expected real link, not a trace-chosen value. `reply_pc` is a distinct, independently verified instruction-level witness on the existing reply path, not the dispatch site or its link. It can be a checkpoint on an inline path or in an existing helper; no particular reply instruction form is assumed.
- `wrappers` has the six string keys `"18"`, `"32"`, `"8"`, `"23"`, `"7"`, `"12"`, each with `{entry, return_pc}`. Pin the native return instruction for each nominal wrapper. For `selected`, the entries are fixed by s1 and the pinned returns must be inside their respective public spans. The dispatcher and reply witnesses are outside those spans. The span bounds are a consistency check, not evidence of where a return instruction is.
- An optional `retail` entry supplies its own independently verified values in the same shape. The `(image_sha256, binding)` pairs must be distinct. No offsets, returns, or entries are copied from one role to the other.

### `capture.json`

Top level: `schema: "bootstrap-route-trace/v1"`, `image_sha256`, `binding`, `capture` (one capture identifier), `mode` (`"fixture"`, `"replay"`, or `"continuous-software"`), and `events` (ordered array). `mode` is provenance metadata, not something the classifier proves. Do not concatenate captures. `seq` values are nonnegative and strictly increasing in file order; numbers need not be contiguous.

Every event has `kind`, `seq`, and `request` (one of the six integer IDs). Except for `registration`, each has `attempt`, a trusted invocation token, distinct even for repeated observations of the same request in different invocations. `request` must stay the same within that token. The observer, not the classifier, must establish same-invocation and same-strand correlation. Additional fields and meanings:

| `kind` | Fields | Required observation |
| --- | --- | --- |
| `dispatch` | `pc`, `target`, `link`, `op`, `length` | Actual issue at the trusted mailbox call site; record resolved target and outgoing architectural link, not the pre-call `ra`. `op` is `"SET"` and `length` is `12` for this already identified nominal request. This does not prove arrival. |
| `arrive` | `pc`, `ra`, `of` | A positive instruction-boundary successor observation (at wrapper entry or at the dispatcher link). `of` is the earlier transfer's `seq`, independently correlated by the observer; `ra` is live on arrival. A PC found somewhere later, a predicted target, and a block hook do not establish `of`. |
| `return` | `pc`, `target`, `ra` | Actual issue at the native wrapper return; report the resolved destination and the restored `ra`. This does not prove execution resumed at the destination. |
| `reply` | `pc` | Positive instruction-level observation at the verified existing reply checkpoint, in the same dispatcher invocation. A call merely aimed at it, a static reference, or a fetch is not this observation. |
| `block` | `pc`, optional `ra` | Fetch or block-only evidence. Never supplies a delivery witness, even at the exact expected PC. |
| `gap` | none | Known loss of observation for this attempt. For an unfinished prefix, no later row can fill or bridge the gap. |
| `registration` | `entry` | Existing registration observation for `request`, independent of any delivery attempt. |

Project only these route boundaries and annotations from a trusted existing observer; this is not a format for generic instruction dumps, bytecode, or mailbox messages. In particular, do not promote block-only evidence, choose an `of` by looking for a matching address, or discard a contradictory successor to make a chain fit. If continuity is unknown, end the prefix or record an appropriate gap. If the sources lack usable observations, leave the edges uncredited.

## Reading the report

The capture must match both identity fields for `selected` or `retail`; a different identity is `unmatched-binding`, not presumed retail. Its attempts will be `not-evaluated`. Retail can match its own route but never receives selected credit. Registration records report `matches_pinned_entry` (`true`, `false`, or `null` without a matched binding); they neither advance a route nor veto an observed edge. A registration-only trace yields no attempts.

For each attempt, the `phase` and `witnesses` give the longest credited prefix and the observed sequence number of each step:

```text
none
  dispatcher-call-issued
  wrapper-entry-observed
  wrapper-return-issued
  dispatcher-link-observed
  reply-path-observed
```

`wrapper-entry-observed` is evidence of delivery to the wrapper, not merely the dispatch decision. Return credit then requires both the wrapper's issued return and the observed successor at the dispatcher's real link. `complete` means that the existing reply path was then reached. It does not mean a reply was consumed, transport completed, or a device retired. A trace ending early is `prefix-only`; an uncorrelated, wrong or out-of-order boundary gives `unmatched-evidence` with the stop reason and earlier witnesses retained. No searching for a later convenient match or stitching across attempts is done. Missing evidence is not evidence of failure.

`selected_route_observed` requires `complete` on the selected binding. `selected_nominal_sequence_observed` additionally requires exactly six completed, nonoverlapping selected attempts in the s1 request order. This is a capture summary, not a prerequisite for crediting an individual prefix. The synthetic assertions cover each stop, fetch-only evidence, registration independence, wrong targets/links, gaps, attempts that cannot be joined, ordering, and the retail/selected separation.
