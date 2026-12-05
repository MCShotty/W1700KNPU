# Standalone descriptor leaf

This proposal covers only `[0x84004ccc, 0x84004d0e)` (66 bytes). It has no builder, adapters, patch sites, or hardware runner.

- **s1:** the W27 direct-parent CODE identifier and raw load base `0x84000000`, the leaf bounds, and the eight ordered u32 writes. The raw file window is `[0x4ccc, 0x4d0e)`; the published CODE identifier is used as the parent SHA-256 pin.
- **s2:** the native PCs, operands, and mixed-width instruction order. The `ret` at `0x84004d0c` has two bytes before the end of the range, so the reconstruction uses `c.jr ra`. Each `%pcrel_lo` names its own AUIPC anchor (the second AUIPC is at `0x84004cd6`, not word-aligned). RV32 wrapping gives, for example, `0x84004cd6 + 0xba8fd000 - 0x12e = 0x3e901ba8` modulo 2^32.
- **s3:** precedent for PC-relative relocation pairs and disabling relaxation; no reinitializer code or behavior is used here.

The derived final `a1..a5` are `0x1c, 0x1d, 0x13, 0x14, 0x3e901bc4`. All other registers, including `a0` and `ra`, are preserved. The return target is incoming `ra & ~1`.

## Build and check locally

With GNU RISC-V binutils (the `riscv32-unknown-elf-` prefix also works if installed):

```sh
riscv64-unknown-elf-as -march=rv32imac -mabi=ilp32 -mno-relax -o leaf_reference.o leaf_reference.S
riscv64-unknown-elf-ld -m elf32lriscv --no-relax -T leaf_reference.ld -o leaf_reference.elf leaf_reference.o
```

```sh
# Standard-library tests; no RISC-V tools or actual data needed.
python3 -m unittest -v test_leaf
# If the checkpoint supplies a local, read-only W28_PARENT_CODE:
python3 leaf.py --parent "$W28_PARENT_CODE" --elf leaf_reference.elf
```

`--parent` defaults to `W28_PARENT_CODE`; `--elf` defaults to `W28_ELF` only usefully when it names this standalone reference, not a combined ELF. The verifier hashes the supplied parent and takes the fixed window from the same read. It reads the candidate from its file-backed RX `PT_LOAD`, requiring native entry/VMA/LMA and exactly 66 loaded bytes. After byte equality at the same VMA, it decodes the shared stream and checks every instruction's PC, width and operands, replays the eight stores in order (PC, width, address, value), and checks the register poststate and native return. LMA is checked solely as ELF metadata. No code is run and no address in the store log is dereferenced.

The tests use hand-encoded instructions and a sectionless synthetic ELF. They reject wrong entry/load addresses, and also a displaced, compensated AUIPC whose stores and live-outs are unchanged. Additional cases cover reordered stores, decoy bytes outside the load segment, and incomplete file backing. These are static checks limited to the leaf; build, tests and actual-parent equality were not run in the proposal environment.
