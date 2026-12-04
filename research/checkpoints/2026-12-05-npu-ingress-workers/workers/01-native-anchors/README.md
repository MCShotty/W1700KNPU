# In-place bootstrap anchors

`anchors.S` reconstructs the two full routines. This is an offline inspection build, not a bootable ELF or a production patch. The linker names the resident lookup entry, diagnostic, format string and state words by absolute symbol; it does not emit substitutes at those addresses.

| Function | Linked span (end exclusive) | Lookup JAL PC | Actual link (`PC+4`) |
|---|---|---|---|
| `w19_b928` | `0x8400b928`–`0x8400b94e` | `0x8400b92e` | `0x8400b932` |
| `w19_baae` | `0x8400baae`–`0x8400bad6` | `0x8400bab4` | `0x8400bab8` |

Both calls go to `0x84005200`, the reviewed entry (s1, s4). `b928` requests ID 1, publishes the word at `0x3e9030fc`, and tail-jumps to `0x840048f4` with `a0 = 0x8401c688` (the resident `PCIE_TOTAL_DESC_BASE=%x\n` format) and `a1 = base`, leaving its caller's link intact (s2, s6). `baae` requests ID `0x19`, publishes the returned base at `0x3e901f3c`, then writes exactly 2,048 words of `0x000000fe` at offsets `0, 0x10, …, 0x7ff0`. The loop uses RV32 address arithmetic and the exclusive end `base+0x8000`, which is also the final `a0` (s3, s6). The relocated wrappers in the prior loader draft (s5) are not used.

## Normal build and check

From this directory, with GNU RISC-V binutils supporting `elf32lriscv` and Python 3.8+ (standard library only):

```sh
export CROSS_COMPILE="${CROSS_COMPILE:-riscv64-unknown-elf-}"
mkdir -p build
"${CROSS_COMPILE}as" -march=rv32imac -mabi=ilp32 -mno-relax -o build/anchors.o anchors.S
"${CROSS_COMPILE}ld" -m elf32lriscv --no-relax -n -T anchors.ld -o build/anchors.elf build/anchors.o
python3 verify_anchors.py build/anchors.o build/anchors.elf
python3 -m unittest -v test_anchors
```

The typed GNU `.insn j JAL, rd, symbol` form selects a four-byte JAL even with RVC enabled; it is not an opcode literal and generates `R_RISCV_JAL`. AUIPC uses `%pcrel_hi(symbol)`; each low relocation names the label of its matching AUIPC. Relaxation is disabled. The verifier checks those object relocations, the ELF section and segment spans, entry and dependency symbols, and the entire final instruction layout, including decoded JAL targets/links, resolved data addresses and loop branch.

`test_reject_misplacement` moves each section independently by two bytes using a temporary linker script and expects the VMA assertion to fail. It then links the same object at the wrong VMA with assertions omitted only in the temporary fixture, and expects the standalone verifier to reject that real ELF too. No firmware instructions are executed and no returns or allocator behavior are mocked.

The native listings are the reference, not original byte dumps. In particular, s3 gives only `ret` at `0x8400bad4`; the source and verifier infer the two-byte RV32C `c.jr ra` form and hence the end at `0x8400bad6`. The structural checks cannot independently prove that final width or compare against ROM bytes, and do not validate resident code or hardware behavior. The build and tests are supplied, not reported run.
