# W23 ordinary receive service: standalone RV32 comparison

`routine.c`, `routine.h`, and `test.c` are the existing readable service and hosted tests. This follow-up leaves them unchanged. It builds **that C entry**, `w23_rx_service`, and runs it next to the original W22 `0x84009da4` in two fresh emulator instances. Nothing is linked into the W22 image or into an admitted worker. No production layout or manifest changes are proposed.

## Run locally

In the proposal directory, with the host's `W23_PARENT` environment setting, `clang`, `/linker/ld.lld`, `/shared/w19.h`, and Python 3 with Unicorn (RV32 with the C extension) and pyelftools:

```sh
python3 -m unittest -v test_native_rx
python3 native_rx.py --report /tmp/w23-native.json
```

The unittest **requires** the native build and paired comparisons; a missing input or tool is an error, not a skip or hosted fallback. `W23_CLANG` may select a different local Clang executable. `native_image.py` checks the SHA-256 of the **entire** `W23_PARENT` before mapping it at `0x84000000`. It compiles `routine.c` as freestanding RV32IMAC C11/ILP32 (`-I/shared`, without `W19_HOSTED`) and links via `/linker/ld.lld` at synthetic VMA `0x85280000`. It checks the linked function symbol, entry, segment rights and absence of relocations, then loads the ELF's immutable segment separately. Temporary build products are discarded; the receipt records the actual function size and hashes. No helpers, runtime library or host shim are linked at the proposal VMA.

The independent hosted C check remains:

```sh
cc -std=c11 -DW19_HOSTED -I/shared -Wall -Wextra -Werror routine.c test.c -o /tmp/w23-hosted
/tmp/w23-hosted
```

## Qualification criterion

- In each run a small RV32 `lui; jalr ra,...` caller executes the call; there is no seeded or rewritten `ra`. Instrumentation decodes the executed `jal`/`jalr` (including compressed forms) into each helper, checks the actual incoming `ra`, decodes the actual return instruction, and observes execution reach that caller continuation. It checks preservation of `sp`, `gp`, `tp`, and `s0`–`s11` at each boundary. For the proposal, no helper call or return PC is predicted from the source or borrowed from `9da4`.
- The required ordered comparison covers **every CPU data read and write outside private stack scratch**, observed barriers, the helper arguments and results, and the outer `a0` at the real return. PC differences are retained as provenance, not used as equality keys. The forward `a4` has to be a stable byte of the live caller frame. Its address is normalized to `band_out`; the value before and after the call and the ordered callee access to that byte are kept. The only omitted data accesses are live private stack scratch (saved registers, spills and locals, including the caller's own band initialization and loads). Stack accesses outside the declared live frames, or crossing to the caller other than the forwarded byte, are rejected. Instruction fetches are not data reads; any load from mapped code or constants is still compared.
- `native_fixture.py` supplies the same initial bytes for both runs. The 15 schedules cover neither-ring activity on no input (both ring selections), single handoff, both cross-band directions, RX and band wraps, batches and partial flushes on both RX rings, drain vs. budget, cap at 128, and real pool-empty on the first, eighth, or following slot. `native_rx.py` compares the whole final modeled memory outside the stack, including the unselected rings and records. A separate oracle also checks both runs' full ordered stores and call boundaries against expected counters, pop/replace effects, TXWI/descriptor fields, cursors, doorbells, and return. Matching no-ops cannot pass.
- A mismatch fails the suite even if all stores and final bytes happen to agree. The local JSON receipt retains both results, event and state hashes, verified link/return PCs, the first unequal event with surrounding events, and per-region byte deltas as applicable. The CLI exits nonzero for a mismatch. There is no write-only fallback or adjustment of the comparison to make a failing case pass.

## ABI and limits

The entry is an ordinary RV32 little-endian C ABI call with `a0` selecting RX ring `0` or `1` and `a1` holding a positive budget. The fixed W22 addresses and firmware `gp` are part of the experiment: this is not a portable Linux driver, or an ABI for a live image hook. For these schedules, `a0` at return is zero on no input and one after source index publication, including an empty-pop rearm without a TX handoff. The original pop at `0x84004c16` owns the runtime ID decision. The original forward at `0x8400f1ea` receives five arguments: old packet word, low 16-bit length, sign-extended old ID, descriptor metadata address, and the caller-owned band byte address. The original publisher at `0x8400f1b4` reads `a0` (band); the outer call also carries `a1` (success count), which is checked but unused by that body. The hosted interface in `routine.h` is separate: a host token/adapter for the band out local is not a guest pointer a host may dereference. The shared four-word `w19_call` cannot represent the five-argument band interface by itself.

**Modeled inputs, no modeled callees.** The harness handles only the exact `csrrs a2,mhartid,x0` read at pop entry, supplying hart `2` and resuming at the next instruction (without changing its link). The remaining pop, forward and publisher instructions execute from pinned W22 CODE, including the original returns. Pool/lock grant, descriptor availability and port storage are initialized synthetic data. There are no runtime slot offers, forced readbacks, stubbed helper results, made-up completions, IRQs or device transitions. The program stops on unknown execution/register access instead of simulating a downstream routine. Invalid rings, zero budget, logging/diagnostic mode, a handoff failure and recycle, and concurrent ownership/wait schedules are outside this comparison; no such condition is constructed to force publication. CPU instruction execution and writes to modeled storage do not establish a physical bus effect, TX engine retirement, interrupt or packet delivery.

## Evidence status

The host reported the earlier proposal's hosted-test pass and a 522-byte RV32 build. The reference call sites, return behavior and stack byte are from s2; the band and publisher ABI and pop behavior are from s3/s4/s6/s7. s1 and s9 identify the exact W22 input and the non-admission scope; s14 supplies the ordinary synthetic fixture pattern and s12 records prior reference experiments, not this new differential run. No new compile, emulator execution, result, or production integration has been verified here. The commands above are the host verification and a failure there is counterevidence, not qualification.
