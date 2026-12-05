# Ordinary native TXcheck chain

`txcheck.py` checks a **single trusted offline observation** of the original handler for request 32. It does not construct or send requests, run guest instructions, or change any branch or logging state. All addresses below are in the software observation's address space.

## What the catalogue establishes

**Two source links, not two guessed return PCs.** `s2:13–30` shows the original 48-byte wrapper at `0x8400fb84`; `s1:5–7` identifies it as TXcheck. The two `jal ra` instructions are each four bytes, even though the second is only halfword-aligned:

| Call instruction PC | Direct target | Link written by that instruction | First instruction at the link |
|---|---|---|---|
| `0x8400fba0` | `0x840048f4` (diagnostic) | `0x8400fba4` | `c.lw a0,8(s0)` |
| `0x8400fba6` | `0x8400e30e` (native setter) | `0x8400fbaa` | `c.lwsp ra,12(sp)` |

The wrapper subtracts 16 from `sp`, saves the incoming `s0` at frame offset 8 and the **incoming caller link** at offset 12, and puts the snapshot pointer in `s0`. At the first **pre-JAL** sample, `ra` still holds the incoming link. The pre-log arguments are `a0=0x8401d244` (format data `%s:%d !!!!! \n`, including the space before the newline), `a1=0x8401d0b4` (`wifi_mail_set_wait_tx_buf_check_addr`), and `a2=0xbe` (190). The two data addresses come from the PC-relative pairs at `fb96`/`fb9a` and `fb8e`/`fb92`, respectively (`s2:7,18–22`). Neither data address is a formatter PC.

The first return is observed **before** the load at `fba4`. The completed word load at `snapshot+8` sets the setter argument. At the second pre-JAL sample `ra` is still `0x8400fba4`; it only becomes `0x8400fbaa` on entry to the setter. After rejoining at `fbaa`, the wrapper restores the saved `ra` and `s0`, sets `a0=1`, restores `sp`, and returns from `fbb2`. The source of the wrapper's own incoming call is not in `s2`; the verifier requires both the actual incoming `ra` and arrival at that address, not a fabricated caller site or a check of `a0` alone.

`s1:12` distinguishes a different W29 route that can carry the same `fbaa` link into the setter. The checker requires the original `c.lw` and direct JAL instruction words (derived from `s2`), plus the setter entry on the very next instruction. The same target and RA after an intermediate route do not count.

**The store and the recheck.** `s3:15–43,47–52` associates setter `0x8400e30e` with the guest store at `0x8400e320`. The selected, parent, and child linked words all equal `955719715 = 0x38f72023`. Decoding gives opcode `0x23`, `funct3=2`, `rs1=x14/a4`, `rs2=x15/a5`, and S-immediate `0x380`: **`sw a5,0x380(a4)`**. The watched cell is `1049642652 = 0x3e90469c` (`s3:3`). The verifier requires an observed four-byte write to that cell, with the address derived from the sampled `a4` and the resulting nonzero word equal to the sampled `a5`. It separately checks the snapshot-load-to-`a0` edge; the catalogue does not show how the setter sets `a5` from its inputs.

The `s3` builder observations are `0x84004f0a` (zero read), then the setter store, then the native wait at `0x8400420a` (argument 100), then `0x84004f16` (same-cell re-read). The checkpoint uses the same redacted token for the store and re-read; it supplies neither their raw word nor register snapshots. The earlier published zero and boot store at `0x84000096` (`s3:5–14`) are not the setter write and are outside this projection. `s4` records worker chronology for cohorts 3 and 5, not this wrapper's register or formatter evidence. Neither checkpoint is a complete input to this checker.

## Tail convention and formatter evidence

The wrapper itself has no third log call. The catalogue does **not** supply the setter body around its tail transfer, the tail format pointer/string or other argument constants, or an independently identified formatter execution site. A native tail into the known diagnostic would carry `ra=0x8400fbaa` and the wrapper frame into that entry without assigning a new link. The strict profile checks this **as an observed edge**, after the store and before rejoining `fbaa`: it needs the sampled jump instruction and pre-jump state, a decoded no-link target of `0x840048f4`, and immediate arrival with the same integer registers (including tail arguments). Supported witnesses are `jal x0`, `jalr x0`, `c.j`, and `c.jr`. No tail site or argument values are supplied by the verifier, and a passing witness is not a source listing or proof of unknown original tail string contents. `--core-only` permits that pair of samples to be absent, in which case tail entry is **not established**, not claimed skipped.

**Diagnostic entry is not formatter execution.** Entry at `0x840048f4`, correct arguments, and a return link do not show which instructions ran inside the diagnostic or whether text was emitted. The result reports diagnostic entry and `formatter_execution: not-established` separately. It neither asserts that formatting ran nor that it did not run. A positive formatter claim would need a separate, attributable observation at an independently identified formatter instruction; a new label on the diagnostic entry is not that evidence.

## Observation contract (`txcheck-native/v1`)

The JSON top level has just `schema` (the string above) and `events` (an ordered list). Every event has `kind`, `seq`, `ctx`, `step`, and `pc`:

- `seq` is the global observation ordinal, strictly increasing in supplied order. `ctx` is a trusted execution-context/episode tag. `step` counts retired instructions before the sampled instruction in that context, not observation records; one compressed instruction counts as one. Context steps must advance. These are nonnegative integers; gaps in a projected observation stream are allowed.
- `pc`, `insn`, addresses, argument/word values, and registers are unsigned integers (use JSON numbers, not hex strings). `insn` is the actually observed instruction bits, zero-extended for a compressed instruction. `x` is the 32 integer registers in `x0..x31` order sampled **before** the instruction at `pc`.
- `frame` is two measured words `[word(sp+8), word(sp+12)]` using that sample's `sp`. `format` and `name` are strings sampled from the memory addressed by `a0/a1` at the pre-log call, not printed output.
- A memory record asserts an observed **completed access**: `addr`, `width` in bytes (4), and `value` read or written; `before` is the measured pre-store cell value. At `prelog-return` the register sample is before the load and the memory fields describe that instruction's completed load. At `setter-store` the registers are before the store and the memory fields describe its observed effect. A hit on the load/store PC alone is not enough. `native-wait` records the actual observed argument, not an elapsed-time claim.

| `kind` | Additional fields |
|---|---|
| `wrapper-entry`, `prelog-entry`, `setter-entry`, `tail-entry`, `caller-resume` | `x` |
| `prelog-call` | `x`, `insn`, `frame`, `format`, `name` |
| `prelog-return` | `x`, `insn`, `addr`, `width`, `value` |
| `setter-call`, `tail-jump`, `wrapper-ret` | `x`, `insn` |
| `setter-store` | `x`, `insn`, `addr`, `width`, `before`, `value` |
| `setter-return` | `x`, `insn`, `frame` |
| `builder-zero`, `builder-recheck` | `addr`, `width`, `value` |
| `native-wait` | `argument` |

There is one occurrence per required kind. The timestamp order must satisfy both chains, joined by the **same** `setter-store`:

```text
wrapper-entry → prelog-call → prelog-entry → prelog-return → setter-call
  → setter-entry → setter-store → [tail-jump → tail-entry]
  → setter-return → wrapper-ret → caller-resume
builder-zero → setter-store → native-wait → builder-recheck
```

The bracketed pair is required by default. Each execution lane must use one consistent `ctx`. The evidence does not require the builder's first read to precede wrapper entry, or the wrapper to finish before the wait. On the wrapper lane, instruction distances and register comparisons check straight-line preparation/restoration, the adjacent call/arrival edges, and the adjacent final return/arrival. The checker does not sort events or match them by value alone. A coherent JSON record is not capture authentication: this contract assumes a trusted projection of one run with the relevant accesses and state measured, not reconstructed from the expected values or assembled from multiple checkpoints.

## Run offline

```sh
python -m unittest -v test_txcheck
python txcheck.py trace.json
python txcheck.py --core-only trace.json
```

Only the standard library is used. `test_txcheck.nominal()` is a complete **synthetic** example, including a synthetic tail witness; its unanchored PCs and register words are not project observations. The tests cover altered call instructions despite matching links, lost pre-call/return state, incorrect tail transfers, missing or reordered observations, and address/value mismatches in the store/recheck chain. No test run or firmware execution is claimed for this proposal. A successful check is limited to the sampled software path; it establishes neither physical correspondence nor hardware ownership, completion, or buffer retirement.
