# W23: native band-cursor writer at `0x8400f1b4`

## Run on the offline host

Use Python 3.10+ and Unicorn with RV32/compressed-instruction support. From this directory, with the host's existing `W23_PARENT` (W22) and `W23_TX7` (production TX7) local CODE inputs:

```sh
python3 verify_cursor.py
python3 -m unittest discover -v
```

The CLI requires **both** inputs. It reads and hashes each whole file against the exact SHA-256 from s1 before interpreting any byte as code; missing, wrong, swapped or truncated inputs do not qualify. The raw load origin is `0x84000000`, checked by decoding the addressed leaf and caller anchors in each image. No ELF conversion, reconstructed instructions, hooks that substitute instructions or results, external dependencies beyond Unicorn, or receipt replay. The native unittest skips only if neither input is configured; a skipped run is **not** paired qualification. The verifier emits a deterministic JSON summary and observation digest on success, not raw code or private paths. Retail is outside this two-image check.

## What the decoded evidence says

| Full RV32 `a0` | First access: load pointer (4 bytes) | Second access: load cursor (2 bytes, unsigned) | Third access |
| --- | --- | --- | --- |
| `0` | `0x3e904700` | `0x3e903978` | Store one 32-bit word at the loaded base + `8` |
| `1` | `0x3e9046fc` | `0x3e9021f4` | Store one 32-bit word at the loaded base + `8` |
| Anything else | None | None | None |

In s2 the selector is `c.bnez a0`, then `beq a0,1` via `a5`. No low-byte mask and no read of `a1` or `a2`–`a7`. The pointer comes from a live `c.lw` each call, not a constant register address or a cached base. `lhu` supplies the whole word to `c.sw` after zero extension; the leaf neither computes nor normalizes a wrap, increments a cursor, nor reads the destination. On valid bands `a4` holds the zero-extended cursor and `a5` holds the loaded base; the unsupported path only sets `a5` to 1. On all paths actual `x10/a0` is left unchanged. This is register residue, not a success code or a change to the decoded void interface.

### Caller boundary (s3)

Both ordinary caller sites load the stack band byte with `lbu a0,0x2b(sp)` and compute `a1 = s7 - s2`. The preceding RX-index store at the batch site is a separate operation. The verifier audits the argument-producing instructions and the `jal ra` target in each raw image:

| Caller `jal` | Link PC |
| --- | --- |
| `0x84009f58` | `0x84009f5c` |
| `0x84009f9e` | `0x84009fa2` |

The standalone harness starts at `0x8400f1b4`, supplying each decoded link as incoming `ra`. It checks native `ret` reaches that exact PC with `ra` intact, stopping before the caller continuation. It does **not** run the caller or synthesize a path to a call site. s3 shows the continuations don't use `a0` as a leaf status; the service forms its own result at `0x84009ef8`. High-bit standalone selector vectors test the full register comparison, not values the `lbu` itself could produce.

## What a passing run requires

- `cursor_oracle.py` is independent of code bytes and Unicorn. Its typed unsigned reads produce an ordered access prediction and a separate expected post-call `a0`. The prediction is taken from a **pre-call** snapshot, not from the observed native accesses.
- Both configured banks are present at once. Each link PC is exercised with both banks, exact wrap-adjacent payloads including `0x03ff → 0` and `0xffff → 0`, `0x0400`, and values with bit 15 set. High bytes beside the halfwords, upper halves of target words, adjacent registers, inactive banks, and stack bytes start dirty.
- There are otherwise-identical cases varying `a1` (zero, small counts, high-bit words) and independently zeroing `a2`–`a7`. Each bank is retargeted between calls on the same VM without changing the selector, count or cursor. The old target is checked by the full memory comparison. An idempotent store must still appear in the trace. Ordinary unsupported byte enums and non-byte aliases of 0 or 1 must have no data accesses at all.
- Instruction and global CPU data hooks check the whole leaf path, exact access PCs, order, address, width and value. The pre-read hook samples inert backing bytes; the actual `a4` and `a5` values, CPU write event and post-call bytes are checked separately. Direct register reads check `a0`, `a1`, `ra`, `sp`, `gp`, `tp`, every `s` register, and the other GPRs, allowing only the verified leaf scratch effects. All mapped writable bytes must match the oracle's single edited word or no edit. Paired observations are compared case by case across the two independently executed images.

## Evidence and limits

s1 supplies the pins and experiment boundaries, s2 the leaf decode, and s3 the caller decode. s4 and s5 illustrate offline RV32 tracing; no imports or results are reused from those experiments. The bytes at the two pins and the proposed tests were **not** run by the author; the raw anchors and execution checks are for the host to verify.

The fixtures are inert SRAM and synthetic register-block storage. There are no descriptors, hardware reads from a device, fabricated READY/IRQ/completion, ID-pop decisions or upstream admission overrides. A CPU store and its verified backing bytes are not evidence of receipt of an indication, external per-engine retirement, a buffer-owner transition, DMA completion, or Linux RX delivery. No production files or device state are changed.
