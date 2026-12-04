# Isolated auxiliary service differential (W19 worker 11)

`aux_replay.py` directly invokes native `0x84008f6e` and the freestanding `w19_aux_service_8f6e` from **W19 worker 11 `routine.c`** in separate fresh Unicorn RV32 VMs. It uses actual instructions from both files; there is no Python reconstruction of the service. It requires an approved raw CODE view at `0x84000000` and an approved compiled worker ELF/object. No firmware is written or installed. No vector entry, IRQ injection, device interaction or hardware-level action is performed. **This is not evidence of external IRQ delivery.**

## Local use

Requires Python 3, Unicorn with RV32/C support and pyelftools. The CLI reads bounded regular local files, not device nodes or symlinks. The in-memory API takes immutable `bytes`:

```python
from aux_replay import compare
report = compare(approved_code_bytes, approved_worker_elf_bytes,
                 code_pins=(approved_code_sha256,),
                 worker_pins=(approved_worker_sha256,))
```

Or use `python3 aux_replay.py --code "$CODE" --worker "$ELF" --worker-sha256 "$APPROVED_ELF_SHA256"`. The default native pin list contains the s1 W18 and s9 build CODE candidates; `--code-sha256` replaces that list with explicit approved whole-file pin(s) for another raw view. `--case NAME` may be repeated; omission runs all fixtures. Pins are nonempty lists of lowercase SHA-256 strings from trusted review. Both whole-file gates are checked before ELF parsing or emulation. The code layout/runtime checks are still required after a pin match. A refused run exits nonzero and does not print a success report.

The worker may be a static little-endian RV32 ILP32 ET_EXEC with one nonempty allocated `.text` at fixture VMA `0x86000000`, and its named function as ELF entry. This is a fixture VMA, not an integration address. Alternatively pass an approved `.o` (ET_REL) with its **own** whole-file pin in `--worker-sha256`, and `--linker /absolute/path/to/ld.lld`. Keep the invoked name `ld.lld` even if it is a symlink to the generic LLVM linker. The optional link runs the explicitly trusted local linker on the pinned bytes in a temporary directory with the supplied layout; the emitted intermediate digest is reported. No worker artifact is executed on the host. No linker is needed when supplying the approved linked ELF directly.

For a local build from the existing checkout, the compile flags follow s6 and the isolated link follows the pattern in s7:

```sh
workers=research/checkpoints/2026-12-05-npu-startup-workers
role="$workers/workers/11-aux-event-handler"
build=$(mktemp -d)
clang --target=riscv32 -march=rv32imac -mabi=ilp32 \
  -std=c11 -Wall -Wextra -Werror -Os -ffreestanding -fno-builtin \
  -fno-pic -fno-stack-protector -msmall-data-limit=0 -mno-relax \
  -I "$workers" -I "$role" -c "$role/routine.c" -o "$build/worker.o"
ld.lld -m elf32lriscv --no-relax --build-id=none --no-undefined --fatal-warnings \
  -T /path/to/proposal/aux_layout.ld -o "$build/worker.elf" "$build/worker.o"
```

Review and record the chosen worker artifact digest in a trusted local allowlist before comparison. The replay does not self-approve arbitrary input or locate cached images. It emits SHA-256 identifiers, normalized synthetic events, final counters and a0, not artifact bytes.

## Boundaries and exact oracle

Use s2 assembly as authority for memory transactions: exactly one 32-bit count load, one 32-bit status load per attempted item, one 32-bit data load on a dispatch, and exactly one 32-bit store of `0x40000000` to fixture status per **completed** item, before the next read if there is one. The backing page is synthetic RAM. A read consumes the next independent word from the fixture; an acknowledgement store never provides the next scripted status. Top-level helpers `0x84004d0e` and `0x8400b074` execute unmodified native body slices in **both** VMs. Guest call arguments, native caller sites, ordinary return continuations and helper/service ABI are checked. s3 supplies the enqueue order, including its halfword index and halfword queue element, the total and nested stat `+0x18`; s4 supplies the signed-slot descriptor access and six tail arguments. Only the lower boundaries `0x840064b4`, `0x8400651c` and `0x8400ac30` are synthetic return instructions in the VM. They supply scripted a0 and scratch-register clobbers, not actual lock/release or dispatch effects.

`aux_cases.py` specifies all expected read/store addresses, widths, values, call tuples, results and final SRAM/queue patches separately from the emulator. Queue/descriptor memory and the counters start from synthetic seeds with canaries. In addition to differential equality, each side must independently meet the oracle, consume every script item, finish with the expected a0 at the return sentinel, preserve the caller ABI, and match every byte of the seeded regions after expected changes. Stack spills are bounded and omitted from the external trace; fetches and other data accesses are restricted. Traps, unscripted accesses, bad helpers, missing events and failure to return within the instruction budget are refusals.

| Fixture (hex values) | Status cuts and stores | Expected state change and final a0 |
|---|---|---|
| `zero-count` | Count `a5010000`; no status or stores | No change; `5a6b7c8d` |
| `initial-busy` | Count low 3; `8001aa55`; no stores | No change; `5a6b7c8d` |
| `direct-budget` | `20418021`; one store, no data or re-read | Enqueue `8021` at index 7; index 8; total and stat `+04` wrap to zero; stat `+18` increments; `92bc0019` |
| `dispatch-zero-budget` | `2200fffe` / data `6e17cafe`; one store | Signed slot −2, descriptor token `2345`, payload `cafe`, tag `17`; only stat `+08` to `42`; `0` |
| `dispatch-fallback-then-busy` | Same first dispatch, then `05400003` / `ad0bf00d`, then `80010077`; two stores ordered before the next status loads | Second dispatch token `0d1e`, args include `f00d` / `0b`; scripted nonzero dispatch triggers enqueue of 3 and index `3fff` → `0`. Stat `+08` to `43`, `+0c` to `102`, `+18` to `ffffffff`; total to `10203041`; `6fc05431` survives the busy exit |
| `fallback-null-stats` | Slot 3 / data `b21df08a`; one store | Fresh null pointer reads, no counter-cell accesses. Queue index 8 and total `10203041`; fallback overwrites earlier dispatch a0=1 with `0` |

Run `python3 -m unittest -v test_aux_replay`. The tests use independent tiny synthetic instruction sequences, including a ready-tail smoke test and a two-load register-value check. They check rejected widths, order, exhausted/missing observations, identical-but-wrong results, bad continuations, pins and incompatible ELF. The optional ET_REL test requires a local `ld.lld`. No tests or builds were run for this proposal; the toy tests are not substitute evidence for running the approved native/W19 pair. Actual hardware semantics, lower helpers' internal behavior, concurrency, external interrupt delivery, installability and production integration are outside scope.
