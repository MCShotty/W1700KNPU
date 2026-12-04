# Primary RX RV32 differential fixture

This is an offline routine-level ABI check for `void (uint32_t lane)`. It starts exactly at the native public entry `0x8400a3f6`, or at the separately linked public `rxp_consume`. It is not the secondary staging consumer and does not modify or construct a firmware pair.

## Run

Use Python 3.10+ and the Unicorn 2 Python binding with RV32 support. Candidate ELF loading also needs `pyelftools` (0.30+); building from source needs Clang/LLD with `riscv32-unknown-elf`, `rv32imc`, and `ilp32` support. The proposed C source and its `primary.h` are separate inputs. Do **not** define `RXP_TEST` for this harness.

For native runs, put the host checkpoint containing `stage_views.py` (catalogue s4) and its offline dependencies on `PYTHONPATH`. `--stage-cache` is an existing `stage_views` cache with `selected/`, `reader/`, and `consumer/` views, each containing `CODE` and live `DATA`. When omitted for a native run, the host's `stage_views.inputs()` offline builder is used. After that check, the harness independently pins the `consumer` CODE and **runtime** DATA to s3. No raw-DATA fallback or new primary pair is accepted. Runtime DATA is an identity check only and is never mapped.

```sh
python3 primary_rv32.py --list
python3 primary_rv32.py --mode native --stage-cache "$STAGE_CACHE"
python3 primary_rv32.py --mode both --stage-cache "$STAGE_CACHE" --source "$CONSUME_C" -I "$INCLUDE"
python3 primary_rv32.py --mode both --stage-cache "$STAGE_CACHE" --candidate "$CAPSULE_ELF" --case lane0-wrap --json
python3 primary_rv32.py --mode candidate --candidate "$CAPSULE_ELF"
```

No `--case` means all 17 cases; `--case` is repeatable. `both` is the default. `--json` emits one JSON object per verified guest run with timeline, leaf records, outcome, image identity, and initial/final SRAM digests. A mismatch exits nonzero and identifies the case and first divergent event or SRAM byte. Candidate-only mode compares to the instruction-derived oracle, not to an executed native run.

For a prelinked candidate, link an unstripped static RV32 ILP32 ELF with `primary_rv32.ld` (same layout used by `--source`). Example:

```sh
clang --target=riscv32-unknown-elf -march=rv32imc -mabi=ilp32 -O2 \
  -ffreestanding -ffunction-sections -msmall-data-limit=0 -mno-relax \
  -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-stack-protector \
  -fno-jump-tables -fno-pic -fno-pie -nostdlib -fuse-ld=lld \
  -Wl,-T,primary_rv32.ld,--no-relax,--build-id=none \
  -I "$INCLUDE" "$CONSUME_C" -o consume.elf
```

The capsule supports one RX `.text` segment (at most 4 KiB) and no allocated data sections. The global function and ELF entry must both start at synthetic address `0x84100000`; the two leaf symbols must be absolute at the native addresses. This address and linker script are not a firmware detour or an overlay proposal.

## Import interface

```python
from primary_rv32_cases import make_fixture, normal_cases, expected
from primary_rv32_images import load_native, load_candidate
from primary_rv32 import run_guest, verify_case

native = load_native(cache)  # or native_from_pair(checked_code, checked_live_data)
candidate = load_candidate(elf_path)  # or build_candidate(source, includes=[header_dir])
fixture = make_fixture(next(c for c in normal_cases() if c.name == 'lane0-wrap'))
traces = verify_case(fixture, native=native, candidate=candidate)
```

`run_guest(fixture, image, instruction_limit=100_000)` returns one trace without comparing it. `expected(fixture)` returns the golden trace. These are useful for retaining both traces when a differential check fails. To define a new fixture use `Case(name, lane, heads, slots, replies, pool)` with `Slot` placements `(lane, index, descriptor)` and an ordered `Reply` tuple. Only lanes 0/1 and heads 0..511 are supported. A publish reply is a u32; free uses `0` for a void return. `None` on the final reply stops at that leaf's entry.

## What is observed

* Each invocation gets a new machine initialized from the same frozen fixture: root words, both rings and stats banks, metadata alias words, and canary bytes. The private ABI stack is also identically seeded. Equality requires the same non-stack `r`/`w` events (address, width, value, order) and byte-for-byte final SRAM across **all** seeded pages. Stack traffic and instruction PCs are not compared. Calls are part of that same timeline.
* The native pin plus entry/exit/JAL byte anchors identify the original code excerpt without assuming its file offset. Only that body is copied into an RX page. Fetches outside its instruction boundaries, the two recognized leaf entries, or the private landing pad fail. The native leaf stops must come from the two s2 JAL sites and the public return must pass through `0x8400a516`. Both guests must hit an authorized terminal boundary; faults and instruction-limit exhaustion are failures, not pending outcomes. A normal public exit checks SP and preserved registers. The function is void, so its final `a0` is not compared.
* The only services replaced are the two leaf entries, `0x8400f8be` (publish) and `0x84004d0e` (free). `enter` for publish records eight register words plus the word at entry `0(sp)`; free records its `a0`. Returning stubs poison caller-saved temporaries/argument registers, set the scripted publisher result, and execute a guest `ret`. A `return` event is emitted only if execution reaches the saved continuation. For a held call the emulator stops **at entry**, with no return event. `Trace.calls` exposes `returned` separately from the result value.
* The golden order is transcribed from s2 RV32 instructions, not its C rendering: the ownership gate, signed 32-bit ID test before the unsigned halfword length, nine-word call and aliased metadata address, halfword free-ID reload, and five width-specific retirement stores before head and completion count. This is intentionally a strict SRAM access comparison; a C implementation with different volatile access order will show a difference even if final bytes agree.

## Tests and limits

```sh
python3 -m unittest -v test_primary_rv32
# Set PYTHONPATH for stage_views as above before running with RXP_STAGE_CACHE.
RXP_STAGE_CACHE="$STAGE_CACHE" RXP_CANDIDATE_ELF="$CAPSULE_ELF" \
  python3 -m unittest -v test_primary_rv32.SuppliedInputsTests
```

The unit suite includes literal trace assertions, a test-only guest leaf probe, exit/ABI/instruction-budget rejection tests, and a compile-and-execute empty-read probe (when its dependencies are present). The supplied-input test executes the entire configured image suite; use `RXP_CANDIDATE_SOURCE` and optionally `RXP_PRIMARY_INCLUDE` instead of `RXP_CANDIDATE_ELF` to build from source. Without supplied images that integration test skips; it is not counted as native evidence.

Each lane covers unowned/empty, accepted, refused, null length, negative ID with stale nonzero length, pending publish, and pending free. Wrap cases distinguish lane 0 continuing at slot 0 from lane 1 stopping after slot 511; a lane-0 budget case seeds a 257th owned slot and checks it is not visited. The data also distinguishes zero extension, argument 9, metadata alias carry, 32-bit counter wrap, and return-before-retire ordering.

No executions or builds were performed when preparing this proposal. The fixture does not run the real scheduler/free implementations, prove the behavior of a genuinely blocked service, model live producers or coherency/timing, or exercise device IRQs, gates, loader publication, or cold execution. Agreement on these well-formed synthetic inputs is not firmware or hardware qualification.
