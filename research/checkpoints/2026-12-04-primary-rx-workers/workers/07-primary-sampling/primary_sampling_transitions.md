# Primary RX hosted sampling oracle — selected TX7

Build with a C11 host compiler from the directory containing `primary.c`, `primary.h`, and the test (or supply their paths and the header's `-I` directory):

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror -DRXP_TEST -DRXP_TEST_DEFER -I. \
    primary.c test_primary_sampling.c -o test_primary_sampling
./test_primary_sampling
```

Link the C translation units separately; no firmware image or RV32 assembly is needed. The test uses only the public ABI in `primary.h`. It defines the six width-specific accessors, nine-word publisher, free hook, and the `rxp_selected_defer0` callback enabled by `RXP_TEST_DEFER` (s1, s2). Each script must be consumed exactly, with the specified termination mode. The defer callback **returns**, so the test also sees any incorrect continuation after it. Only the explicitly scripted unreturned publisher uses `longjmp`.

## Basis and transition table

Use the **instructions** in s8:128–301 for the unmodified portions; s8 alone is not the selected image. At `0x8400a5b2`, lane 1 takes the original branch to `0x8400a5e4`. The lane-0 fallthrough `0x8400a5b6` is a `jal x0,0x840528bc` in selected TX7, **not** the stock `lw a5,0(s10)` printed in s8. The selected tail at `0x840528bc` is `63940c006f70bbc383270d006f703bcf` (s1). With `s9=0` it jumps to the normal epilogue at `0x8400a4fa`; its other arm restores the old load and jumps to `0x8400a5ba` (shape also in s5:59–66 and labels in s6:16–17). Actual lane 1 bypasses that tail altogether.

The proposed C exposes the lane-0 deferred edge at `rxp_selected_defer0()` before any post-status memory access. The production helper is required to enter the **selected** site with `s9=0` and a valid 80-byte frame (s1:5; frame offsets in s8:128–141 and restore in s8:216–230). The hosted callback checks the control edge, not that assembly.

Short PC labels below are suffixes of `0x8400xxxx`; paired PC columns are lane 0 / lane 1. Fixed cell addresses come from the RV32 `auipc` and signed displacement, reduced modulo 2³². `Bcell` is `0x3e90396c` (`a43c/a440`, sampled at `a528`).

| Lane | Cursor cell `C` (`lhu`, later `sh`) | FIFO pointer cell `G` (fresh `lw` per probe) | Stats pointer cell `S` (fresh `lw` per indicated use) | Retirement limit |
|---:|---|---|---|---:|
| 0 | `0x3e902cec` (`a418/a41c`) | `0x3e902aa8` (`a432/a436`) | `0x3e901f04` (`a448/a44c`) | 256 |
| 1 | `0x3e902aac` (`a5ee/a5f2`) | `0x3e901f48` (`a42a/a42e`) | `0x3e901f18` (`a450/a454`) | 1 |

`Rw` and `Ww` denote ordered reads/writes of exactly `w` bits; byte and halfword reads are zero-extended. Arithmetic on addresses and word counters is modulo 2³². `P(...)` is the publisher boundary, `F(k)` the free boundary, and `Q()` the hosted `DEFER0` event. `D` is the saved descriptor address and `h` the local cursor. Stack/register traffic and publisher/free internals are outside this caller projection.

| State / guard | Ordered transactions and state changes | Next | RV32 PCs |
|---|---|---|---|
| Entry | `R16(C) → h`; initialize lane-0 budget to `0x100` | Probe | `a41c` / `a5f2`; `a426` |
| Probe | `R32(G) → g`; `D = g + 12*h`; `R8(D+0xa) → f_own` | If bit 0 is clear: normal return, no more events. Else Seen. | `a45a,a460,a466` / `a4ec,a4f2,a4f8` |
| Seen | `R32(S) → s0`; `R32(D) → id`; `R32(s0+0x24) → x`; `W32(s0+0x24,x+1)` | Negative if bit 31 of `id` is set (signed `blt`), else Length | `a46c,a470,a472,a476,a478` / `a592,a596,a598,a59c,a59e` |
| Negative | `R32(S) → s1`; `R32(s1+0x28) → x`; `W32(s1+0x28,x+1)` | Clear without length, publish, or free | `a5d0` / `a5c0`; common `a5c8,a5cc` |
| Length | `R16(D+6) → len` | Zero-length if `len == 0`, else Offer | `a47c,a480` / `a5a2,a5a6` |
| Zero-length | `R32(S) → s1`; `R32(s1+0x2c) → x`; `W32(s1+0x2c,x+1)` | Clear without publish or free | `a482` / `a5a8`; common `a48a,a48e` |
| Offer | `R32(Bcell) → B`; `R8(D+0xa) → f_pub`; `R32(tag_addr) → tag`; `R16(D+8) → m8`; `R8(D+0xb) → mb`; `R16(D+4) → m4`; `P(payload,len,lane,m4,mb,f_pub>>2,m8,(f_pub>>1)&1,tag)` | Publish boundary | `a528,a53c,a542,a548,a550,a554,a570` |
| Publish does not return | No caller event after `P`, including no `Q()`. The stub checks all arguments, then transfers directly to the harness. | Cut, not normal return | `a570` (no advance to `a574`) |
| Publish returns `r == 0` (either lane) | `R32(S) → s1`; select `A = s1+0x30` | Release | `a574,a576`; sample `a57a` / `a5da` |
| Publish returns `r != 0`, lane 0 | `Q()` in the hosted C. **No** post-status `R32(S)`, `+0x6c`, release-ID read, `F`, clear, head store, `+0x14`, or further probe. | Normal return; retain `D` at `h` | `a574 → a5b2 → a5b6 → 0x840528bc → a4fa..a516` |
| Publish returns `r != 0`, lane 1 | `R32(S) → s1`; select `A = s1+0x6c` | Release and retire, no `Q()` | `a574 → a5b2 → a5e4,a5e8,a5ec` |
| Release | `R32(A) → x`; **`R16(D) → k`**; `W32(A,x+1)`; `F(k)` | Clear | `a582,a584,a58a,a58c` |
| Clear | `W32(D,0xffffffff)`; `W32(D+4,0)`; `W16(D+8,0)`; `W8(D+0xb,0)`; set `t = (h+1) & 0xffff`; `W8(D+0xa,0)`; set `h = 0` if `t == 0x200`, else `h = t` | Complete | `a492,a494,a498,a49c`; `a4a0..a4ae`; `a4b2,a4b6` |
| Complete | `R32(S) → s2`; **`W16(C,h)`**; `R32(s2+0x14) → x`; `W32(s2+0x14,x+1)` | Budget | `a4bc,a4c4` / `a518,a520`; common `a4ca,a4ce` |
| Budget | Lane 1 returns; lane 0 decrements its remaining count and returns if zero | Otherwise Probe with local `h` (no cursor reload) | `a5f6`, `a4d0..a4dc`, `a4e0..a4e8`; return `a4fa..a516` |

In Offer, let `delta = id << 11` using the **original** Seen sample:

```text
tag_addr = ((B & 0x3fffffff) OR 0x40000000) + delta
payload  = (((B + delta) & 0x3fffffff) OR 0x80000000) + 0x80
```

The `lbu` at `a53c` supplies both published flags fields and is **not** a second ownership check. The `lhu` at `a584` supplies the entire zero-extended free ID, not the original ID, a signed halfword, or a fresh word. `D` survives from Probe through release and clear; only the next Probe samples `G` again. The ninth publisher word is placed at outgoing `0(sp)` at `a562`, before `jal` at `a570` (s8). The host checks nine words, not their RV32 register/stack placement.

The supplied original `0x8400f8be` evidence shows `0xffffffff` on a busy lookahead and zero on acceptance for lanes 0/1. The hosted publisher and free hooks do not model real service effects: e.g. the native scheduler's busy pulse and counters still occur on refusal (s1:3,7), and the worker's own `+0x24` is already incremented before `P`. The no-access assertion is for the **caller continuation** on lane-0 returned failure, not the whole invocation or the whole firmware.

## Exact hosted fixtures

For zero-based probe ordinal `n`, `R32(G)` supplies `fifo_bank + 0x2000*n`; `R32(S)` supplies `stats_bank + 0x100*(3*n+phase)`, with phase `0` at Seen, `1` at Negative/Zero-length/outcome, and `2` at Complete. The lane 0 banks are `0x51000000` / `0x53000000`, and lane 1 banks are `0x52000000` / `0x54000000`. Every required stats use within a call gets a different slice, including immediately after a publisher return on the release path. A retained record only has its Seen sample. There is no fallback memory.

| Site | Before → after |
|---|---|
| Seen `+0x24` | `0xffffffff` → `0x00000000` |
| Negative `+0x28`, Zero-length `+0x2c` | `0x7fffffff` → `0x80000000` |
| Release `+0x30` / `+0x6c` | `0x89abffff` → `0x89ac0000` (ID read between word read and write) |
| Complete `+0x14` | `0x1234ffff` → `0x12350000` |

Offer-vector values are hexadecimal except `lane`. Both second flag samples clear bit 0 and change bit 1 and bits 7:2. High bits in fields stress zero extension. The scripted changed `k` is not a claim that the real publisher writes the descriptor.

| Offer vector | `id`, `B` | `f_own → f_pub` | Tag read address | Nine expected publisher words | `k` if releasing |
|---|---|---|---|---|---|
| OK | `3`, `bffff000` | `25 → d6` | `80000800` | `80000880, 8001, lane, 91a2, b7, 35, e4c5, 1, a89bcdef` | `8a5d` |
| Busy | `0`, `d2345000` | `eb → c4` | `52345000` | `92345080, 0123, lane, 0246, 9d, 31, fe19, 0, 10293847` | `f123` |

OK deliberately carries across the tag alias boundary (`0x7ffff000 + 0x1800`), while the payload masks the sum. Busy has a zero source ID and a nonzero length. Status is scripted separately from the offer vector; `0x00010000` is synthetic and catches narrowing of a nonzero 32-bit status. For Negative (`N`), `f_own=0x81`, `id=0x80000003` unless noted. For Zero-length (`Z`), `f_own=0x43`, `id=0`, and the length sample is zero. `U(flags)` is an unowned probe.

| Lane | Initial `h` | Probe path in order | Cursor stores | Terminal | Events |
|---:|---:|---|---|---|---:|
| 0 and 1 (separate) | 17 | `U(0xa6)` at 17 | none | Unowned return | 3 each |
| 0 | 511 | N at 511; Z at 0; `U(0xe4)` at 1 | 0, 1 | Unowned return | 40 |
| 1 | 511 | N at 511 | 0 | Lane 1 limit | 19 |
| 1 | 17 | Z at 17 | 18 | Lane 1 limit | 20 |
| 1 | 511 | OK accepted at 511 | 0 | Lane 1 limit | 29 |
| 1 | 511 | Busy returns `0xffffffff` at 511; release via `+0x6c` | 0 | Lane 1 limit | 29 |
| 1 | 73 | Busy returns `0x00010000` at 73; release via `+0x6c` | 74 | Lane 1 limit | 29 |
| 0 | 511 | Busy returns `0xffffffff` at 511; retain | none | Normal return after `Q()` | 16 |
| 0 | 511 | Scripted retry: same Busy offer now returns zero; `U(0xe4)` at 0 | 0 | Unowned return | 31 |
| 0 | 510 | OK accepted at 510; Busy returns `0x00010000` at 511; retain latter | 511 only | Normal return after `Q()` | 44 |
| 0 and 1 (separate) | 511 | Busy prefix at 511 through `P`; no returned status | none | Cut at publish | 15 each |
| 0 | 511 | 256 N probes with `id=0xffffffff`, at 511 then 0…254 | 0…255 | Lane 0 limit, no 257th probe | 4609 |

The positive lane-1 failure fixtures demand the complete `+0x6c` release/retirement tail. Applying retention to lane 1 would fail: `Q()` mismatches the required `R32(S)`, or a silent return leaves a short trace. In the separate lane-0 refusal fixture the very next event must be `Q()`, and every subsequent transaction is an error. This rejects both a stock-style stats reload/drop and a silent return that skips selected defer. The sibling fixture requires the successful earlier retirement before the refusal, with no write to advance beyond the refused head. The retry explicitly reseeds the same synthetic head, descriptor address and offer; it is a trace check, not a persistent-memory or real retry experiment.

**Limits:** This is s2's offline public-function qualification on synthetic traces for lanes 0/1 and in-ring cursors, not the secondary staging queue. The cut does not establish that the native scheduler stalls. The oracle does not authenticate a firmware pair, execute the selected tail, check the linked frame/ABI, model backing memory or races, or qualify a loader, device, or boot. The build/run commands are for the host integrator; this proposal was not compiled or executed here.
