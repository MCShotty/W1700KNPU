# RV32 receive-service budget oracle

`rv32_budget.py` models one ordinary invocation of the service at `0x84009da4`. It uses only a budget word and a finite, read-only list or tuple of observations. It does not execute firmware or access device state.

## Recovery from the original instructions

- **Preload (`s1:119–138`):** `0x84009dc2` loads `0x80` and `0x84009dc8` stores it at `sp+0x2c`. `0x84009dec` is `bltu a4,a1,0x84009df2` with `a4=0x7f`: when **unsigned** `a1` is greater than 127 it skips the `0x84009df0` store of `a1`. The stored word is thus the unsigned minimum of `a1` and 128. This includes storing zero on fallthrough; words with bit 31 set keep 128.
- **First probe (`s1:156–159,284–291`):** there is no budget gate before the first descriptor probe. The **signed** `bge s9,zero` at `0x84009e32` is about descriptor status, not budget. A clear sign bit takes the empty path without an attempt or a decrement.
- **Attempt and early stop (`s1:178–180,199–209,238–270`):** `-1` from the replacement pop or from handoff takes a failure path. The attempted descriptor counts and the cursor advances, but `bne s8,zero` at `0x84009ed4` exits before loading or debiting the counter. In particular, a failed first attempt with budget zero leaves the word at zero.
- **Charge and branch (`s1:210–214`):** on success, `0x84009ed8` loads the counter, `0x84009eda` does `c.addi a5,-0x1`, and `0x84009edc` stores it. RV32 retains the low 32 bits of the subtraction. `c.bnez` at `0x84009ede` loops if the **new** word is not zero. Thus a first success with budget zero charges `0 -> 0xffffffff` and the next probe is reached. Budget one charges `1 -> 0` and the next probe is not reached. Zero has no budget stop in an ordinary no-refill trace; arithmetically it takes `2**32` successful decrements to reach zero again.

Expected results with 129 `AVAILABLE` observations followed by one `EMPTY`:

| Raw `a1` | Initial counter | Attempts (all successful here) | Stop | Remaining |
| --- | ---: | ---: | --- | --- |
| 0 | 0 | 129 | empty (probe 130) | `0xffffff7f` |
| 1 | 1 | 1 | budget | 0 |
| 127 | 127 | 127 | budget | 0 |
| 128 | 128 | 128 | budget | 0 |
| 129 | 128 | 128 | budget | 0 |
| `0x7fffffff`, `0x80000000`, `0x80000001`, `0xffffffff` | 128 | 128 | budget | 0 |

## Existing C and fixture

No budget-branch disagreement found in the supplied C for ordinary selectors 0/1. In `s2`, the `uint32_t` argument and unsigned `MAX_BUDGET` in line 119 match the preload above. Lines 128–132 exit on a clear status sign bit before an attempt. Lines 140–162 set `stop` for the two sentinel failures; line 177 (`stop || --remaining == 0u`) short-circuits on those failures. The prefix `--` is at the **end** of the attempt, after the cursor update, not a pre-attempt budget check. On RV32 it subtracts modulo `2**32` from the `uint32_t` word.

The older fixture is not the oracle for zero: `s3:50–54` excludes it, so the `min`-based accepted count in `s3:143–148` must not be extended to it. `s3:73` supplies a positive cap case, not evidence for the behavior of a first iteration at zero.

## Interface and examples

Supply the raw `a1` word as an integer in `[0, 0xffffffff]`, not a signed reinterpretation. `AVAILABLE` means the descriptor is ready **and** both helpers succeed. `EMPTY` means the descriptor is not ready. `NO_ID` and `HANDOFF_FAILED` record the two ready-descriptor early stops, not an empty descriptor. The model reads only the prefix that can be probed before exit. If evidence ends first, it reports `TRACE_EXHAUSTED` without inventing an `EMPTY` or an outer return.

```python
from rv32_budget import Observation as O, model_service

trace = [O.AVAILABLE, O.EMPTY]
zero = model_service(0, trace)
print(zero.reason.value, zero.probes, zero.attempts, hex(zero.remaining))
# Expected: empty 2 1 0xffffffff
one = model_service(1, trace)
print(one.reason.value, one.probes, one.attempts, hex(one.remaining))
# Expected: budget 1 1 0x0
high = model_service(0xffffffff, [O.AVAILABLE] * 129 + [O.EMPTY])
print(high.initial_remaining, high.successes, high.reason.value)
# Expected: 128 128 budget
print(model_service(0, [O.AVAILABLE]).return_flag)
# Expected: None (next probe not supplied)
```

`Outcome.return_flag` reports the logical native `0` or `1` only for a completed trace. A full batch sets the flag, as does any final partial batch, even one including a failed attempt. With no attempts neither path sets it (`s1:149,214–222,255–263,271–283`). The model does not implement index writes or publication.

## Running the tests

From the directory containing these files, with Python 3.8+ and only the standard library:

```sh
python3 -m unittest discover -v
```

The expectations distinguish a signed clamp (`0x80000000` on the long trace would miss the cap), decrement-and-test before the first attempt (`1` with `AVAILABLE, EMPTY` would omit the attempt), and a fixed 128 (`127` on the long trace would make one extra attempt). The zero cases also exclude an entry-time zero guard and treating zero as a request for 128. Tests were not run for this proposal.

## Assumptions and limits

The observations are given in probe order for a normal ring 0 or 1, not generated by a producer. The example and test lists are feasible as static descriptor observations; helpers' results are supplied rather than emulated. The model has no ring-selector input, MMIO, cursor/address mapping, diagnostic effects, or hardware schedule. No network, device, credentials, or generated binary are needed.

W24 layout is design context supplied with the assignment: public entry `0x84009da4`, service at the stated checked page `0x84058800`, existing C forward `0x84057400` and C publisher `0x84057200`, with only normal 0/1 routed to the C service and original caller instructions intact. These files make no admission or image changes and do not verify free-page placement, linking, or the behavior of those callees.
