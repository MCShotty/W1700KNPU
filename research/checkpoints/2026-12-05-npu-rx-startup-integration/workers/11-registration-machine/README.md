# W19 registration-only qualification

From this private directory on a Linux host with Python 3 and a C compiler:

```sh
python3 -B test_w19_irq.py
# Optional: verify s5/s6 still match the read-only checkout first.
W19_REPO=/path/to/checkout python3 -B test_w19_irq.py
```

`CC` may designate the compiler executable. The test copies the s5 `routine.c` and s6 `w19.h` snapshots and the declaration/bridge shims to a temporary directory. It builds the actual s5 source with `-std=c11 -DW19_HOSTED -Wall -Wextra -Werror` and loads only that locally built host library. No CODE/ELF input, firmware cache, project test helper, or third-party Python module is used. On successful execution the script prints evaluated counts and SHA-256 fingerprints of the transcription, host inputs and ordered observations. The suite and build were **not run during submission**.

## Observed evidence and scope

* **s2:14–24:** `3254` passes original `a0/a1` to `3106` (the single-parameter decompilation isn't the calling contract). It restores source, `sp`, `ra`, and `s0`, then jumps to `3200` with `a1=0`. `3200` does not consume that input `a1`.
* **s3:26–51, s5:15–47:** For `source=0..191`, nonzero/nondefault incoming callbacks load the 4-byte slot at `gp+0x4a8+4*source`; replace zero/default, otherwise retain the occupied slot and diagnose (even for an equal pointer). The wrapper still routes after that diagnostic. A direct successful `3106` leaves `a0=source`. The diagnostic seam counts only arguments actually used by the evidenced format: occupied has two, range has four. The seam returns distinct controlled values and poisons caller-saved temporaries on the native path; no logger body runs.
* **s4:27–52, s5:50–88:** `id=source+1`. Read then write `0x0c003000 + 4*(id>>5)` clearing the selected bit, then read and write `0x0c002000 + 4*(id>>5)` setting it; `a0` is the new core-0 word. Examples `(source, byte offset, mask)` are `(0,0,2)`, `(30,0,0x80000000)`, `(31,4,1)`, `(190,0x14,0x80000000)`, `(191,0x18,1)`. Stores are required even when unchanged. The signed high-source branch emits a logger call instead of slot or route traffic. On `3254` it emits both diagnostics (slot then route) and returns the second result.
* **s3:32–39, s5:15–35,77–78:** In-range incoming null/default can overwrite an occupied slot in the original without a preceding load; the candidate excludes these registrations. Likewise negatives are excluded by s5, not rejected by the native comparison. The tests keep native `-1` pre-table attempts and native `-2` pre-window attempts as explicit sandbox denials (not physical faults). Native direct `3200(-1)` selects bit zero of modeled word zero from `source+1`, not a supported source or evidence about real ID zero.
* **s2–s4 have no CSR instructions.** The harness seeds `mstatus`, `mie`, `mtvec` and checks no CSR events and unchanged snapshots. It does not run the CSR setup in s7. s7:316–339 anchors a fixture with sources `22,8..14`, UART pointer `0x840047a0` and, in place of the imported mailbox ISR constant, an inert word. With fixture core-0 word zero initially `1`, the instruction-derived expected core-0 writes start `0x00800001`, `0x00800201`, and finish `0x0080fe01`. This applies only to the isolated registration sequence.

## Gates and tests

The native side executes each original mnemonic at its PC: RV32 word wrap, signed branches and arithmetic shift, masked shift count, PC-relative immediates, compressed instruction lengths, call/return and private stack traffic. Bounded execution (128 steps), exact instruction starts, aligned 4-byte data accesses, and an external logger-only continuation are enforced. Memory is just 192 slot words, two seven-word route windows, and a private wrapper frame. There is no pending model, dispatch, arbitration, claim, completion, callback fetch, or IRQ delivery. CSR storage is passive (not WARL/trap/interrupt semantics); an unexpected CSR/system opcode is rejected. The hosted side accesses only the same inert model through typed primitives.

The plan contains **1,761 equivalence comparisons**: 1,728 across all three entries, 192 sources and three paired slot/mask seeds; six literal route-field cases; nine boot-shaped sequence/duplicate cases; and eighteen high-source diagnostic cases. Separately it checks four null/default differences, seven negative model faults, and the `3200(-1)` modeled difference. Each equivalence case checks exact ordered reads/writes/calls, complete modeled post-state, `a0`, caller-state restoration on the native side, and a separate expected trace. Guard tests also reject bad widths/addresses/helpers, unknown CSR operations and exhausted budget, and verify that callback faults cannot count as matching results.

This is listing-based instruction evidence plus a hosted C comparison, not byte verification, execution of the candidate's freestanding code, a relink, or whole startup verification. Boot CSR ordering, real logger side effects, peripheral behavior, interrupt handling and hardware readiness are **not qualified**.
