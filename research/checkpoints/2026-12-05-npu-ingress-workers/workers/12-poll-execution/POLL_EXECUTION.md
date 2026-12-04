# Offline probes: 990e and 9960

Use Python 3.10+ and a host Unicorn with RV32/RVC support. `poll_execution.py` does not locate firmware, read files, open devices, or use project loaders. With an **already supplied** raw byte buffer whose offset zero corresponds to `0x84000000`:

```python
from poll_execution import check, probe_990e, probe_9960

report = check(raw_code_buffer)                       # built-in suite, JSON-serializable
one = probe_990e(raw_code_buffer, [1, 2], [2, 2])       # custom status/peer samples
pending = probe_9960(raw_code_buffer, [0x8000] * 6)    # busy prefix, then no next sample
```

`bytes`, `bytearray`, and contiguous one-dimensional byte `memoryview`s are accepted. The code snapshots mutable input and verifies its **whole-file SHA-256** against the fixed `COHORTS` map before starting Unicorn. The original worker identified the experimental primary (`9abef96d`); host integration added production TX7 (`3b28d3f2`) and the checked W20 startup experiment (`9c1b02d1`). Each result records the exact input hash and cohort. No DATA, slices-only input, wrapper parsing, or caller-supplied digest override.

## Reviewed behavior

| Loop | Exact half-open original window | External operations and exit |
| --- | --- | --- |
| `990e` (s2) | `[0x8400990e, 0x8400994a)` | Read 4 bytes at `0x1fb5080c`, **then** 4 bytes at firmware SRAM `0x3e9046c0`. Compare **all 32 bits**. Upon mismatch call `0x84003712` with `a0=10` and reload **both** words in that order. Equality takes the native `ret` at `0x84009948`. |
| `9960` (s3) | `[0x84009960, 0x840099b4)` | Wait with `a0=100` before the first read. Each status load at `0x1fb50fe4` is 4 bytes, but only **bits 15:0** participate: nonzero takes the busy path, bits 31:16 are ignored. Outer quiet waits once and takes the tail exit only if the local flag was already set. Busy waits before each inner read, waits again upon inner clear, sets the flag, and rechecks on the outer path. The native exit at `0x84009992` jumps to `0x84004e1c` with the original link and frame restored. |

The context is the NPU datapath register-status path for buffer-ID reset: s4 selector 6 calls both loops before `0x8400a3bc` (`s4:75–80,111–119`). It is distinct from selector 4 / selector 7 and from host admission, STOP/GET idle, READY, or an ownership/release protocol. These comparisons identify the fields used by the code, not undocumented hardware bit names or guarantees of device-wide drain. The real `0x84003712` is timer-dependent (s5); argument values are not evidence of elapsed time or that a real delay will return.

## What is compared

Each case creates a new Unicorn instance and copies **only its one window** at the original VMA; both windows end below `0x84009fc8`. The other code, the mailbox wrapper, the delay and tail bodies, and reinitialization are not run. Landing pages contain no firmware bytes, and only reviewed in-window PCs can be stepped. Memory hooks check actual access direction, address and width. The helper argument, link, and exit PC come from real guest instructions. Each scripted word is seeded into its isolated read-only guest page before the corresponding load; the trace requires an observed load and verifies the loaded word in the guest register. Guest writes are confined to the private stack frame.

The observable trace is checked against a separate behavioral reference:

- `("read", insn_pc, address, bytes, u32_value)`
- `("wait", call_pc, target, a0, observed_link, modeled_return)`
- `("return", insn_pc, actual_caller_pc)` for a real `990e` return
- `("tail", insn_pc, actual_target_pc, restored_caller_link)` for `9960`

A completed wait is **modeled**, not timed: resume at the link set by the executed `jal`, permitting ordinary caller-saved clobber. No helper body or forged helper link. At `9960`'s `tail_boundary`, the restored link is where the tail callee could return; the probe has **not** observed it return. SP and saved registers are checked at both native exit boundaries. Neither loop has an asserted semantic `a0` return value.

Schedules have at most 64 words per address and are consumed one word per load, with no implicit zero or hold-last. Missing the next sample stops **before** that load; it is listed under `pending`, not in the retired read trace. Optional `wait_returns=N` instead withholds completion of the next modeled wait after N returns; the native call is then observed but no resumption is recorded. Both cases report `incomplete`. Continued mismatch or busy values show still-waiting **only over that prefix**. Engine faults, comparison failures and the 4096-step safety limit are errors, not matching incomplete results. `matched` means the tested observations agree, not that a pending case completed.

## Tests on the host

Pure scope, reference, and reject-before-execution tests (no Unicorn or firmware needed):

```sh
python -m unittest -v test_poll_execution
```

For real-instruction integration and mutations of the supplied CODE:

```python
import unittest
from test_poll_execution import host_suite

result = unittest.TextTestRunner(verbosity=2).run(host_suite(raw_code_buffer))
if not result.wasSuccessful():
    raise RuntimeError("offline poll checks failed")
```

The integration tests exercise equal, moving, busy/quiet, upper-half, reasserted and pending schedules. They reject single-bit changes in both windows and outside them, sliced/truncated/prefixed CODE, and invalid samples before native execution. Neither suite was run in the proposal environment. There is no device activity, ingress/READY/release write, live-owner action, or proof of hardware timing, retirement, quiescence, ownership or safe reinit.
