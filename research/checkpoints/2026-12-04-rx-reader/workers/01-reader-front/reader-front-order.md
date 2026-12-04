# Reader front ordering assertions (static oracle)

Derive the expected projection from the native instructions in s3, not from
`reader.c`. These are synthetic, already-mapped inputs, not executed trials.
`R1/W1` and `R4/W4` mean reads/writes of one and four bytes; adjacent events
are strictly ordered. Numbers are hex except widths, ordinals and the delay
length. The projection excludes private stack accesses and helper internals.

| Cell | Address | Cell | Address |
|---|---|---|---|
| S: stats pointer | `3e901f18` | I: primary index | `3e901fd4` |
| P: primary base pointer | `3e902aa0` | F: phase | `3e904590` |
| D: special base pointer | `3e90458c` | G: station root array | `3e901fdc` |
| A: ticket ACK pointer | `3e904610` | C: primary credit byte | `3e903908` |
| Q: primary ACK base pointer | `3e902a9c` | | |

## Primary entry

| Condition | Required ordered events |
|---|---|
| Always (`u = P0 + 8*i`) | `R4(S)->X, R4(X+144)->t, R4(I)->i, W4(X+144,t+1), R4(P)->P0, R1(F)->f, R4(u+4)->probe` |
| Miss: e.g. `i=5ff, f=7, probe=c0000005` | Return `1` immediately; no wrap, accepted bump, reread or ACK. |
| Match | `R4(S)->Y, R4(Y+148)->a, W4(Y+148,a+1)`; only for `i=5ff`, `W1(F,(f+1)&7)`; then `R4(u)->w0, R4(u+4)->w1`. Only `probe` supplies phase; only `w1` supplies the ticket count. |
| Wrapped empty primary: `i=5ff, f=7, probe=w1=e0000000, C=7f` | Match sequence writes phase `0` **before both** final header loads. No ticket accesses. Then `W4(I,0), R1(C)->7f, W1(C,80), R4(Q)->q, W4(q+8,5ff), W1(C,0)`; return `0`. |

Native PCs (all `8400`-prefixed): `c290,c29e,c2ba,c2bc,c2c8,c2d2,c2d8`
(s3:357–386), `c2e2,c2ec,c2f2,c934,c30a,c30c` (s3:387–405,935–939).

## Station: group ACK, residual ACK, rollover and retry

Use `i=1f, f=3, probe=w1=60000005, w0=1ffd002d`. Each row below begins with
`R4(D)` (ignored), then `R4(G+14)` returning the indicated station base.
`inv(b)` is `W1(b+7,ff)`. `stale` is `R4(S)->Z, R4(Z+14c)->z,
W4(Z+14c,z+1)`. Each `ack(v)` is a fresh `R4(A)->p, W4(p,v)`.
`delay100` has exactly 100 private countdown stores (99 through 0 decimal),
with no external read or write.

| Ordinal, masked ticket | Address after initial root read | Exact remaining projection |
|---|---|---|
| 1, `ffd` | `a=M+bfe8` | `R4(a+4)->03000050, R4(a)->H0, span(H0,5)->0, inv(a)` |
| 2, `ffe` | `a=M+bff0` | `R4(a+4)->02000020, stale, inv(a)` (no retry or payload load) |
| 3, `fff` | `a=M+bff8` | `R4(a+4)->03000000, R4(a)->H2, inv(a)` (payload load even though no span) |
| 4, `000` | `a=M+a000`; retry at `b=N+a000` | `R4(a+4)->ff000020, delay100, R4(G+14)->N, R4(b+4)->00000020, R4(b)->H3, span(H3,2)->1/H3, inv(b), ack(0000002d), return_block(H3)` |
| 5, `001` | `a=N+a008` | `R4(a+4)->00000060, R4(a)->H4, span(H4,6)->1/T4, inv(a), return_block(T4), ack(0001002d)` |

Each `span` gets the **full** `w0`, the shown raw word/count and the same
packet address. Its fields start zero and any state written by span 1 is
still visible in span 4 and to later helpers unless a span changes it.
`1/T4` denotes result 1 with raw out-parameter `T4` (which can differ from
`H4`); result 0 does not cause a front return. A four-ticket variant
(`probe=w1=60000004`) ends after row 4's `return_block`, with **no** residual
ACK. With `C=7e` either variant finishes `W4(I,20), R1(C)->7e, W1(C,7f)`
then returns `0` without reading Q.

## Special: failed FF retry

Use a matching primary with `w0=14000400` and one ticket. Generation is 1,
row zero. Require `R4(D)->E, R4(E+4)->ff000010, delay100,
R4(E+4)->ff000010, stale, inv(E), ack(04000400)` before the primary epilogue.
No station-root read, second special-base read, third status read, payload
load, span or block return. If the second status instead is `01000010`,
replace `stale, inv(E)` with `R4(E)->H, span(H,1)->1/H, inv(E), return_block(H)`.

Ticket PCs: `c350,c382,c38e,c512` (initial loads), `c3a6–c3ce` (delay and
retry), `c3da–c3ec` (stale/invalidate), `c524,c528,c9ac,c67e` (raw load,
zero-count bypass and invalidate), `c402,c412` (group ACK), `c45e` (short-tail
credit), `c494,c4a0` (residual ACK). The span/return split is from s1:22–23
and s2:8–14; s3:48–89,284–346 also give the decoded fields and paths.

## Primary credit edge cases

After index publication, require `R1(C)->old, W1(C,new)`. Only the gated
rows append `R4(Q)->q, W4(q+8,report), W1(C,0)`; report is `1f` for
`next=20` or `5ff` for `next=0`.

| old | new | Gated? |
|---|---|---|
| `7e` | `7f` | no |
| `7f` | `80` | yes |
| `80` | `81` | yes |
| `fe` | `ff` | yes |
| `ff` | `00` | no |

This is the byte sign-extension test at `c4cc–c4d2` (s3:537–558), not a
threshold on the untruncated sum. The two selected native model traces
(s6:111–209,259–364) corroborate the front projection at both index values
and the port binding via cells A and Q (s5:21–42,53–66); they are not
physical observations or tests of these proposals.
