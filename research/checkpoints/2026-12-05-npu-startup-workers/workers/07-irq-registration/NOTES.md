# IRQ registration proposal

## Observed in the supplied sources

- **ABI (s3:14–24, s6:76–90):** `3254` takes the source in `a0` and raw callback word in `a1`, which reach `3106` unchanged. It saves the source in `s0`, calls `3106`, restores the source into `a0`, restores `s0`, `ra` and `sp`, sets `a1=0`, and jumps to `3200`. No `3106` result is tested. In s6 the source is `0x5f`, the callback is `0x84008f6e`, and `a2=1` is live at the call site. Neither leaf consumes incoming `a2`; it is not a priority argument. `3200` likewise does not consume incoming `a1` as a core selector.
- **Slot (s4:26–51):** For an ordinary nonzero, non-default callback, `3106` reads one word at `gp + 0x4a8 + 4*source`. Old zero or `0x8400309c` permits one word store and leaves the source in `a0`; anything else, even an identical callback, tail-jumps to diagnostics without storing. An incoming zero or `0x8400309c` instead bypasses the load in the native routine. The upper rejection occurs before any slot access. The compare is signed and there is no native lower check.
- **Routing (s5:27–52):** For sources 0–191, `id=source+1`, `word=id>>5`, `bit=1<<(id&31)`. At byte offset `4*word`, the exact instruction-level sequence is read `0x0c003000` bank, write old word with the bit cleared, read `0x0c002000` bank, write old word with the bit set. These are all 32-bit operations, including writes that do not change the word. The latter bank is identified as core 0 in s7:280–282. `a0` at return is the entire last written word. No priority, threshold, pending, claim, completion, hart-ID, CSR or fence access appears in this chain.
- **Diagnostic tails (s4:41–51, s5:46–52):** Both leaves jump to `0x840048f4` for signed source >191. The `auipc`/`addi` pairs resolve to `(0x8401ab08, 0x8401aa30, source, 191)` for `3106` and `(0x8401ab08, 0x8401aa78, source, 191)` for `3200`. Occupied slot uses `(0x8401ab30, source)`. Each tail forwards the logger's raw `a0`. Via `3254`, an occupied slot still routes the original source, and a high source reaches both diagnostics in order, with the second diagnostic's `a0` returned.

## Model choices and unverified checks

The proposal models only normal incoming callbacks and the high-source diagnostic tails. Negative source words, and in-range incoming null/default words, are local no-ops outside that domain; that is **not** how native `3106`/`3200` reject arguments. Native entry depends on the firmware's `gp`; the host passes a synthetic GP explicitly. The callback is an address word, not a callable host pointer. C expresses the tail results and access order, not the machine instruction layout. Diagnostics are opaque. Privileged helpers elsewhere are untouched; s7's broader boot CSR observations do not justify adding anything to these three bodies.

The hosted test checks exact width, addresses, values and event order, plus whole fixture state: zero/default prior slots, word rollover, high legal and first rejected sources, the s6 source, cumulative core-0 state for the s7 `22` then `8` source pair, occupied slots, unchanged writes and distinct opaque diagnostic returns. This is a storage model only; it neither executes the callback nor models an IRQ, bus ordering beyond the observed instruction trace, or hardware arbitration. It does not run s7.

With `SHARED` pointing to the directory containing s2, the proposed hosted check is:

```sh
cc -std=c11 -DW19_HOSTED -Wall -Wextra -Werror -I"$SHARED" routine.c test.c -o /tmp/w19-irq-registration-test
/tmp/w19-irq-registration-test
```

For a freestanding RV32 compile-only check, use an RV32-targeting compiler with `-std=c11 -ffreestanding -Wall -Wextra -Werror -march=rv32i -mabi=ilp32 -I"$SHARED" -c routine.c`. These commands were not run. No production files were changed and no IRQ was generated or delivered.
