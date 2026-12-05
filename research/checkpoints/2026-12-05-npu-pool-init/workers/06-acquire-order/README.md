# W26 native reinitializer history validator

`w26_locks.py` validates a complete retirement history, or one exact passive
prefix, of the native public routine at `0x84004e1c`. It requires the
instruction sequence through **acquire A, acquire B, index fill and cursor
clears, release A, tail-release B**. It does not acquire or release anything.
Use only records concerning initialized, fresh pre-use, CPU-owned fixtures
without clients, in-flight work, or device-owned buffers. This tool cannot
establish those preconditions for a real system.

## Using it

Python 3.10+, standard library only. Import `Fixture`, `Access`, `Mode`,
`Registers`, `Instruction`, `Endpoint`, and `validate_history` from
`w26_locks`. No project-local imports or binary inputs are needed.

- `Fixture` names the initialized secondary table base, both full 32-bit
  descriptor words, the one hart value throughout the invocation, and the
  entry SP, caller continuation PC and entry `s0`. The native GP is
  `0x3e9013a8`. The two words must select distinct low-five-bit slots in the
  CPU-view arithmetic; this is not a claim about physical binding. The
  0x8000-byte halfword table, the 32 bytes below the 16-byte-aligned entry SP,
  the caller continuation, and the named code/data windows must not overlap.
  The byte bound on the hart is required for the native equality test; it
  does not enumerate implemented harts.
- Supply `Instruction(pc, word, accesses, before)` once for each **retired**
  instruction from public entry. `word` is the unsigned instruction encoding
  (zero-extended for 16-bit instructions). `accesses` is a tuple of all data
  accesses for the instruction, including stack saves and loads. Each
  `Access(mode, address, width, value)` has a byte width and an unsigned
  value in that width. Instruction fetch is not a data access.
- `before` is an observed pre-instruction register snapshot. It is required
  at public entry, the four public-body transfers and helper entries, each
  nested CSR call/entry/return and its descriptor-load continuation, the
  status loads and release stores, the acquire/release returns and their
  public-body continuations. Supply `ra`, `sp`, `gp`, `s0`, and `a0` there
  (`a0` is unconstrained at public entry). Also supply `a4` at a status load
  or `a5` at a release store. Elsewhere a snapshot can be omitted.
- Supply a separate `Endpoint(pc, before)` observed at the **next unretired**
  PC after the last row. At a cut, use the pending instruction's pre-state;
  for a completed history use the caller continuation with the restored
  frame. Do not append a row for that PC. The history always starts from
  public entry; an isolated helper or suffix is not a valid input.

```python
from w26_locks import Boundary, Endpoint, validate_history

# fixture and retired_rows come from the caller's offline typed record.
checked = validate_history(
    fixture, retired_rows, Endpoint(next_pc, next_registers),
    expected=Boundary.BEFORE_STATUS_B,  # optional; omit to recognize the boundary
)
```

`HistoryError` (a `ValueError`) reports a mismatch. Validation walks a fixed
normal-path grammar and consumes at most 65,689 retired rows plus one extra
row to detect overrun. It streams the input without retaining it. The
returned `Validation` counts only observed matching retirements, not lock
ownership or external effects.

## Transfers, effects and cuts

The PC/word sequence requires native linked acquires at `0x84004e28` and
`0x84004e34`, with returns to `0x84004e2c` and `0x84004e38`. Each acquire
includes the linked call to the native hart-ID reader, a full descriptor
load (A at `0x3e901ba8`, B at `0x3e901b9c`), the request, and the status
load in that order. The request/status accesses must match the CPU-view
arithmetic in s3. The read must report bit 16 set and bits 15:8 equal to the
**full** hart value; unused status bits are not compared. The acquire must
also take the normal path and really return zero at its own continuation.
No extra data accesses are allowed, so neither the pointer slot nor any
table bytes can be accessed before the second acquire returns. Then the
validator checks the pointer read at `gp+0x7e0`, all `0x4000` increasing
halfword stores, and the two zero halfword cursor stores.

A's release is the linked call at `0x84004e62` and returns to `0x84004e66`.
B's release is the non-linking jump at `0x84004e72`, with the caller's
`ra` and SP restored *before* the transfer. Both release helpers must read
the same descriptors used on acquire and perform the s4 release write. B's
helper returns directly to the original caller, not to `0x84004e76`.

| Boundary | Next PC (unretired) | Retired | What the prefix establishes |
|---|---:|---:|---|
| `BEFORE_STATUS_A` | `0x840064f4` | 30 | A's request; no status read or table access |
| `BEFORE_STATUS_B` | `0x840064f4` | 70 | A returned; B's request but not B's status read; no table access |
| `BEFORE_RELEASE_A` | `0x84006554` | 65,652 | Both acquires returned and the fill/clears retired; no release write |
| `BEFORE_RELEASE_B` | `0x84006554` | 65,685 | A's release returned and B tail-entered; no B release write |
| `CALLER_RETURN` | original caller link | 65,689 | Both release stores and returns retired |

A release cut is before the **store inside the helper**, not before its call.
The preceding history and pending operands identify the occurrence when the
same PC is used twice. A cut says nothing about a pending instruction's
result. It is **not authorization to reset, continue, release, or hand off**
anything. There is no continuation, hardware access, grant injection, or
failed-operation runner.

## Evidence and limits

- **Observed in the catalogue:** s1 separates the boot and reinit paths;
  s2 gives the reinitializer's calls, fill, cursor effects and tail; s3-s5
  give the native acquire/release/CSR disassemblies. `w26_locks_native.S`
  is a reference-only transcription, not an assembled patch or adapter.
  The original SH at `0x84004e42` remains part of the instruction-history
  grammar. That grammar does not accept the linked W26 fill or cold boot
  as native reinitializer instruction histories.
- **Precedents, not validation inputs:** s6 describes the independent table
  fixture, but its runner abstracts helper completion. Its histories are
  insufficient here. s7 illustrates linked native helper and pre-access
  observation in a different operation; it is not a reinitializer trace.
- **Inferred/proposed:** raw instruction words and path lengths are derived
  from the listings, not checked against a binary. The overlapping checks
  concern only CPU-view addresses. Accepted input is consistent with the
  observed native path, not authenticated evidence of execution, physical
  endpoint binding, hardware retirement, quiescence, or safe reuse.

## Optional canonical CPU replay

`actual_locks.actual_inputs()` requires `W26_ACTUAL=1` and `W26_HERE` pointing
at the scoped checkpoint. It uses the host's canonical runtime and published
loader cache, not a new runner. `pool_pair.views()` (s9) verifies the loader
images. If `W26_PARENT_CODE` and `W26_CHILD_CODE` designate `parent/CODE` and
`child/CODE` under the same canonical exported cache, that cache is passed to
`views()` instead. No firmware files are changed, and no raw inputs are
returned.

For h0 and h7 it calls `pool_reset.compare` (s11) for normal public return and
four fresh invocations stopping before the selected status load or release
store, with `chain=False`. Every case compares the ordinary native parent
and the linked W26 child with the same seeded pre-use fixture. The canonical
runner checks real helper arguments, links, zero acquire returns, ordered
accesses and mutable fixture state. h0 uses the native CSR instruction; for
h7 only the hart-ID read is modeled. The helpers themselves are not modeled.

The adapter derives each boundary from the observed access stream, verifies
the code marks and stop PC, and checks that the cut's access and mark lists
are exact prefixes of the same fixture's separate normal capture. It learns
both full descriptor words and the table pointer from the initial snapshot;
it checks descriptor identity on acquire and release, owner/valid status
bits, and both loads before even the table-pointer read. Acquisition
completion additionally needs the corresponding zero-result continuation
mark. With the checked native tail instruction, entry to release B with
the real caller's link establishes that release A returned. The B store
alone does not establish return: a separate caller mark is required. A
request or release store makes no claim about a device grant or retirement.

| Observed boundary | Fixture accesses | Requests | Matching status reads | Table stores | Release stores | Caller returned |
|---|---:|---|---|---:|---|---|
| Before A status | 2 | A | — | 0 | — | No |
| Before B status | 5 | A, B | A | 0 | — | No |
| Before A release store | 16,394 | A, B | A, B | 16,384 | — | No |
| Before B release store | 16,396 | A, B | A, B | 16,384 | A | No |
| Caller return | 16,397 | A, B | A, B | 16,384 | A, B | Yes |

Events and code marks from s11 are separate logs, and the events omit stack
accesses. These counts are not retired-instruction counts. The adapter checks
this projection using the pinned native control path and canonical runtime;
it does not invent retired rows to feed `validate_history`. Its JSON-ready
summary contains the PAIR binding and per-case counts/tags, not the event
lists or memory. Each prefix is a terminal observation in a fresh VM, not
a checkpoint to resume or permission to touch a real pool.

The adapter binds the separate `BOOT.json` context to the current `PAIR.json`
and the same loader image digests. Following the producer in s10, it verifies
the real core0 boot entry/return marks, three getters/fill counts and zero
reinitializer entries. If the expanded sequence is present on both sides,
it also checks the 15 named fixed-field stores, pointer-publication attestation
and sequence counts. Older BOOT records without a sequence report `null` for
that store count. There is no pinned BOOT file digest, and no cold boot is run
or used as a reinitializer trace by this adapter.

## Tests

Without `W26_ACTUAL=1`:

```sh
python -m unittest -v test_w26_locks test_actual_locks
```

These standard-library tests use typed records. Negative cases edit records
(including swapped acquires, LIFO releases and a linking B transfer); they
never exercise bad device states. No network, hardware or binary files are
needed. The replay tests are skipped by default. In the scoped host sandbox
with its canonical inputs:

```sh
W26_ACTUAL=1 python -m unittest -v test_actual_locks
W26_ACTUAL=1 python actual_locks.py  # compact JSON summary
```

Neither test mode has been run for this proposal.
