# Native RX empty-input diagnostic (offline)

The call with `a0 = 0x96` reaches **a countdown with a repeated stack-word store, not a statistics update**. The supplied evidence establishes instruction counts and memory widths, not a wall-clock delay or a live flag value.

## Recovery from the supplied evidence

**Helper (`s2`, assembly lines 18–25).** In RV32, `c.beqz a0` tests the entire register. Zero returns at `0x8400bae4` without allocating a frame or accessing data memory. Otherwise `c.addi sp,-16` opens one frame. The body, entered at `0x8400bada`, is:

1. Subtract one from `a0` modulo `2**32`.
2. `c.swsp a0,0xc(sp)` stores the resulting **4-byte word** to the same slot on every iteration, at entry `sp - 4`. The store instruction itself occupies two code bytes.
3. `c.bnez a0` branches back to the decrement if the resulting word is not zero. On zero, add 16 back to `sp` and return at `0x8400bae2`.

For an initial word whose unsigned value is `N > 0`, after `k` decrements the register is `(N - k) mod 2**32`; the first zero is at `k = N`. Thus `0x96` produces **150 decrements and 150 word stores**, with values 149 through 0 and 149 taken backedges. The high bit of `a0` is not a shortcut or rejection. The signed parameter in the pseudocode is not a rule for signed C overflow. `a0` is zero at either return, but there is no result used by the caller. Nothing in the leaf reads or writes RX statistics, a flag, an index, or event state; its data access is to its own stack slot.

**Caller (`s1`, lines 156–159, 284–291).** The native service at `0x84009da4` takes the empty branch on signed `status >= 0` (`lw` of descriptor `+4`, then `bge s9,zero`). A clear bit 31 is enough; the status need not be zero. This branch forms the flag VA as `(0x84009fa4 + 0xba8fa000 + 0x69c) mod 2**32 = 0x3e904640`, reads it with `c.lw` (**4 bytes**) and calls `0x8400bad6(0x96)` only when the **whole flag word equals 1**. A nonzero flag such as `0x101` does not enable the call. A set status bit 31 bypasses the empty branch and its flag read.

Both the skip and the return from the countdown lead to the same common exit (`0x84009ee0`). On an empty *first* probe, the service saves the unchanged cursor with a word store, does not write the RX index or publish a batch, and returns `0`. If an empty probe follows work, ordinary batch rules still apply: with a pending partial batch the exit writes the last processed index as a word, calls the ordinary publisher with the saved byte band only when the handed-off count is nonzero, and indicates index publication with return `1`. A preceding full batch can also have set that result. Those actions are not effects of enabling diagnostics. See `s1` lines 209–222 and 255–283, 292–294. Failure and post-attempt budget exits can reach the epilogue directly without another empty probe (`s1` lines 206–214); a zero budget is not an empty-status test. Statistics increments on ready work are separate (`s1` lines 44–53, 172–174, 238–250).

**Scope of source evidence.** `s3` is an outer-service C proposal: lines 100–107 and 125–132 call the **original** diagnostic under the same flag check, not a source implementation of a statistics helper. The Python reference here models only the semantics supported by `s2` and the read-only predicate for a reached probe. It is not a port of the service. The native entry uses `ring << 2` in initial table-slot calculations and masks to the low byte for some other selections (`s1` lines 109–118, 135–168); sharing a low byte does not establish the same native input or eligibility for the C path. `s3` limits its own proposal to ring 0/1 (lines 109–112).

The W24 addresses and routing are constraints from the request, not findings from a W24 image: public outer ABI `0x84009da4`, service placement `0x84058800`, existing C forward `0x84057400` and publisher `0x84057200`, with only normal ring 0/1 inputs taking the C service and original caller instructions retained. This deliverable does not implement routing, link or place code, or change any caller, gate, or state.

## Use

Requires Python 3.10+. The in-memory decoder and reference use the standard library. Run the proposed tests from this directory with:

```sh
python -m unittest discover -v
```

No ELF, generated binary, device, credentials or network is required for the tests. The inline byte vectors in `test_rx_empty_decode.py` are hand encodings of the listed instructions, **not** bytes extracted from a firmware image. Tests cover the loop and branch dispositions, data vs. instruction widths, wrong offsets/widths, the terminal return alias, word boundaries, narrow-bit aliases, and the exact diagnostic predicate. They were not executed for this proposal.

### Pure reference

```python
from rx_empty_diag import countdown, diagnostic_on_probe, word32

r = countdown(0x96)
s = r.stores
# r.decrements == 150, r.taken_backedges == 149, r.final_sp_delta == 0
# s.width_bytes == 4, s.entry_sp_offset == -4
# s.value_at(0) == 149, s.value_at(149) == 0

countdown(0).stores                 # None: no frame or store
countdown(word32(-1)).decrements    # 4294967295, reported in constant space/time
diagnostic_on_probe(0x7fffffff, 1)  # same countdown as r
diagnostic_on_probe(0, 0x101)       # None: full-word comparison
diagnostic_on_probe(0x80000000)     # None: flag not sampled
```

References accept plain Python `int` inputs that are already RV32 words (`0..0xffffffff`), without implicit clipping. Use `word32` to opt into modulo conversion. `diagnostic_on_probe` takes the already-observed flag word only if the status has bit 31 clear; it does not read memory or model any other service behavior. The store run is descriptive, not a trace replay, delay, or event generator. The model assumes ordinary completion on a valid ABI stack and normal return address and does not model exceptions, interrupts, or timing.

### Static decoder

`decode_helper(read_at)` and `decode_caller_guard(read_at)` take a `(VA, length) -> bytes` reader. They decode instruction fields and then verify the resolved operands, sizes, widths and branch displacements against `s2` and the relevant `s1` slices. `decode_at` is intentionally limited to the required RV32I/C forms. `Instruction.target` and `successors` are immediate static control-flow edges; `end` is the next sequential address (also the link value for the listed `jal ra`). A `ret` has a dynamic target. The first `ret` must be 2 bytes by the next listed PC; the terminal `ret` has no succeeding PC in `s2`, so both `c.jr ra` and `jalr x0,0(ra)` are accepted there.

```python
from rx_empty_diag import HELPER_VA, decode_helper

# Inline hand encoding, as in the tests. No file or ELF parser needed.
code = bytes.fromhex('19 c5 41 11 7d 15 2a c6 75 fd 41 01 82 80 82 80')

def read_at(va, length):
    offset = va - HELPER_VA
    return code[offset:offset + length] if offset >= 0 else b''

instructions = decode_helper(read_at)
# instructions[0].target == 0x8400bae4
# instructions[3].mem_bytes == 4
```

For an existing local ELF, the optional CLI uses `pyelftools` to find readable *file bytes* at these fixed virtual code addresses:

```sh
python rx_empty_diag.py ./local.elf --caller
```

Omit `--caller` to check just the helper. This adapter uses a regular file opened `rb`, expects a little-endian RV32 `ET_EXEC`, and only reads file-backed executable `PT_LOAD` ranges. It does not apply relocations, consult physical addresses, read live data, or infer physical endpoint mappings. Unexpected encodings, short reads and ambiguous file-range lookups are errors, not evidence for a different helper. No actual executable was supplied or validated; the behavioral conclusion comes from the listed instructions.
