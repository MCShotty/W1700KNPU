# e87a: hart-2 copy-service predecessor

This reader separates the linked worker edges from standalone CPU traces. No fixture runs the worker; `BOOT.json` (s10) is the separate closed-worker receipt. The ordinary `9da4` handoff and `f1ea` publication are a distinct path (s1, s7–s9).

## Static facts

The reader checks the instructions in each whole-file-pinned CODE image against s2–s4 and s7. All addresses below are linked RV32 PCs.

| Band (`a0`) | `ec48` → `e87a`, 2-byte `c.jal` | True link | Conditional `jal ra,84009da4` | True link |
|---|---|---|---|---|
| 1 | `8400ed20` | `8400ed22` | `8400ed8e` | `8400ed92` |
| 0 | `8400ed68` | `8400ed6a` | `8400edd8` | `8400eddc` |

The instruction at each `e87a` link branches to the `9da4` argument setup if `s0 != 5`; the next call takes the same band and `a1 = s0 - 6` (s3:162–207, 229–232). None of these worker edges are executed by this tool. The separate publication edge `84009eb6 → 8400f1ea`, link `84009eba`, is decoded only as a negative control.

The service's own `8400eb32` is a 4-byte `jal ra,840053a6` with resume PC `8400eb36` (s2:432–445). The request is `(1, source_bus, destination_bus, 0x4c)`; both bus addresses use `(p & 0x3fffffff) | 0x80000000`. Hart 2 / channel 1 is **documentary attribution**, not a hart CSR observation (s5:39–69 and s6). Hart-3 channels 0 and 3 are other known routes, not observations or authority for this trace. Retail's `840053d6` polls DONE with mask 2; the later ACK at `840053de` and return at `840053e2` are static facts only (s4:25–44). The checked route's target is decoded from its no-link jump, not inferred from the C source in s6.

## Standalone boundaries

Both bands enter at `8400e87a` with one argument, an aligned RV32 ABI stack, and a neutral return sentinel. Both local ring layouts are initialized; the normal case contains one valid record and two available output slots at the current and next indices, including wrap. The trace lists guest data reads and authorized request stores in order, excluding routine-owned stack traffic.

* **No record:** the service returns to the sentinel with `a0=0`, restoring its stack and saved registers, without reaching GDMA.
* **Normal, TX7/W22:** the service makes its real GDMA call and the GDMA entry takes its no-link detour. Stop at the decoded target **before its first instruction**; no GDMA registers are mapped in these trials. The live link is `8400eb36`, not an observed return.
* **Normal, retail:** the CPU issues source, destination and `0x004c0023` control stores to a write-only synthetic sink at `1fb30010/14/18`. Stop on the first attempted 32-bit read at `1fb30204`, with no read value. No DONE acknowledgement, copy return, or later service edits are executed.

These are proposal test boundaries, not hardware results. No packet copy or publication, interrupt, retirement, or ownership release follows from a request, a link PC, or the attempted DONE load. The post-copy descriptor and cursor updates visible in s2 are outside all normal traces. s5 does not establish a generation/ticket binding or cross-engine retirement.

## Run locally

Set `W23_TX7`, `W23_PARENT` (exact W22 CODE), and `W23_RETAIL` to the existing local full raw CODE files. The s7 aliases `W22_TX7`, `W22_CHILD`, and `W22_RETAIL` are accepted if their corresponding `W23_*` variables are absent. No other image is accepted. Use Python 3 and Unicorn with RV32/C support; `--static-only` needs only the standard library.

```sh
python copy_predecessor.py --image W22 --static-only
python copy_predecessor.py --image TX7 --band 1 --case normal
python -m unittest -v test_copy_predecessor
```

Tests cover link widths and conditional successors, same-role whole-file pins and rejection of mutations and role swaps, both bands' ordered CPU effects, and negative hart/channel and publication attribution. Unconfigured image inputs are reported as skips; a configured file with a wrong digest fails. Source evidence was inspected but the proposed program and tests were not run here.
