# Normal auxiliary callback dependencies (offline proposal)

`routine.c` reconstructs the two leaves; it does not redirect any existing callsite. `w19.h` is the s6 header copied for a standalone build. `callback_fixture.c` is the s7 callback's active code, hosted only. Its calls to the two reconstructed addresses dispatch to the C functions in `test.c`; the three remaining delegates are opaque scripted calls. All hosted addresses are integers in an ordered trace. There are no host casts from a guest address to a pointer.

## Instruction evidence and boundaries

- **s2:29–67, `0x84004d0e`:** the entry call to `0x840064b4(0x3e901ba8)` precedes all ring accesses; its result is ignored. Read the ring base (`gp+0x7e0`, word), write index (`gp+0x7d8`, unsigned halfword), total (`gp+0x7e4`, word), and stats pointer (`0x3e901f08`, word), in that order. Store the low halfword of input `a0` at `ring+2*index`. Increment the total and, only for a nonnull stats pointer, the word at `stats+0x18`. Store the next index as a halfword: take low 16 bits of `index+1`, replace exactly `0x4000` with zero. The returned `a0` is exactly the result of `0x8400651c(0x3e901ba8)`. There is no ring occupancy check, retry, or refusal branch here.
- **s3:17–34, `0x8400b074`:** read `0x3e90396c` and then the word at `((base & 0x3fffffff) | 0x40000000) + (selector << 11)` with RV32 arithmetic. Bits 16:3 of the second word become `a1`. Dispatch to `0x8400ac30` with `a0..a5 = (selector, field, original_a1, original_a2, 1, 2)` and forward its `a0` unchanged. No selector bounds check or additional masking of these incoming arguments is observed in this leaf. The sign extension is in the caller.
- **s4:30–62:** `0x840064b4` obtains a context value `c` from `0x84004212`, reads the descriptor word and takes `sel = (word & 31) << 2`. Its word request is `((c & 255) << 8) | 0x40` at `0x1ec03180 | sel`; its word reply is at `0x1ec03000 | ((c & 3) << 10) | sel`. It returns zero iff reply bit 16 is set and bits 15:8 match the full `c`, otherwise `0xffffffff`. The proposal delegates that entire operation unchanged; it does not substitute a CSR read, lock emulation, fixed hart value, or inferred behavior for the exit delegate. The CSR implementation is not supplied in the catalogue.
- **s5:55–112 and s7:** empty means the callback's low-halfword count is zero. Status bit 31 refuses an attempt; clear bit 31 permits testing bit 16 to choose the direct ring route versus the indexed route. On the indexed route the selector is sign-extended from status bits 15:0, and the other two inputs come from data bits 15:0 and 20:16. *Any* nonzero tail result selects fallback, without assigning a hardware meaning to the result. The fixture checks the separate caller stats (+4, +8, +0xc) and one word acknowledgement per handled event, not the duplicated acknowledgement suggested by the decompilation.

## Proposed checks (not run)

```sh
cc -std=c11 -DW19_HOSTED -Wall -Wextra -Werror routine.c callback_fixture.c test.c -o aux_test
./aux_test
# Compile-only example; no image linking or device execution:
riscv32-unknown-elf-gcc -std=c11 -ffreestanding -march=rv32imac -mabi=ilp32 -Wall -Wextra -Werror -c routine.c
```

The trace asserts both missing and extra operations, including widths, order, call arguments, and exact `a0` values. Cases cover masked empty count, early status refusal preserving entry `a0`, a pre-wrap store with null stats, indexed zero result (signed selector, alias and extraction), a high-bit nonzero result selecting fallback, an ignored `0x840064b4` failure, `0x3fff -> 0` and 32-bit counter wrap, a subsequent direct event at slot zero, and refusal with count remaining after those events. The signed-slot case uses only a populated synthetic slot; it makes no claim about a production selector range.

The freestanding path uses the current RV32 `gp` and delegates at the evidenced addresses with the indicated argument counts. Returning the delegates' results in C preserves observable `a0`, not a promise of a specific tail-jump instruction or live-register/stack layout. No RV32 build, production placement, CSR or delegated-body equivalence, physical completion, or TXFREE retirement is established by these hosted traces.
