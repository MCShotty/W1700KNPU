# Hosted witness for the W17 cold prefix

## Build against the candidate

From the proposal directory, set `PREFIX_DIR` to the directory containing the coordinator's `prefix.c` and `prefix.h`:

```sh
: "${PREFIX_DIR:?set PREFIX_DIR to the candidate source directory}"
cc -std=c11 -O2 -Wall -Wextra -Werror -DW17_HOSTED -I"$PREFIX_DIR" \
    "$PREFIX_DIR/prefix.c" test_prefix.c -o test_prefix && ./test_prefix
```

The two C files are separate translation units. `test_prefix.c` uses the candidate header for the ABI, but it gets its expected operands and ordering from the listings, not the candidate. It supplies the external word accessors, six `uint32_t`-returning helpers, and the three-argument `void` diagnostic from s1:5. It supplies no prefix implementation, gate, barrier helper, bridge, or wrapper. No ROM or device addresses are mapped or dereferenced by the test.

## Correctness table

The instruction column is the **stock** RV32 listing in s2; `eNNN` denotes `0x8400eNNN`. Effective addresses use `(AUIPC_PC + (imm20 << 12) + signed_offset) mod 2^32`, with the PC of each individual `auipc`, not the function entry. The selected rejoin target is specified by s1:5, not by the stock listing.

| Stock RV32 instructions (s2) | Obligation / hosted check |
|---|---|
| `e330 c.addi sp,-0x10`; `e332 c.swsp ra,0xc(sp)`; `e334 c.swsp s0,0x8(sp)` (45–47) | Original wrapper frame, outside C and untested here. |
| `e336 jal ra,0x8400d1a0`; `e33a auipc s0,0xba8f5`; `e33e addi s0,s0,-0x23e`; `e342 jal ra,0x8400d1d4` (48–51) | `w17_first`, then `w17_second`, ignoring both returns. `e33a + 0xba8f5000 - 0x23e` gives `0x3e9030fc`. The native `s0` change is **between** the calls; its register timing is not a hosted assertion. |
| `e346 c.lw a0,0(s0)`; `e348 c.li a2,3`; `e34a c.li a1,1`; `e34c jal ra,0x8400fab2` (52–55) | After `second` returns, one word read at `0x3e9030fc`; the unmodified loaded word goes to `w17_lookup(base, 1, 3)`. |
| `e350 auipc a5,0xba8f4`; `e354 sw a0,-0x164(a5)`; `e358 c.beqz a0,e3a4` (56–58) | Store all of `a0`, including zero, at `e350 + 0xba8f4000 - 0x164 = 0x3e9021ec` **before** the diagnostic or next read. Branch on exact zero, not the sign bit or the preceding helper status. |
| `e3a4 c.li a2,0`; `e3a6/e3aa auipc/addi a1`; `e3ae/e3b2 auipc/addi a0`; `e3b6 jal ra,0x840048f4` (82–87) | Only on selector 3 miss: `w17_diag(0x8401cd1c, 0x8401c370, 0)`. Derivations: `e3ae + 0xf000 - 0x692` (format), `e3a6 + 0xe000 - 0x36` (function). |
| `e35a/e35c/e35e/e360` if selector 3 hit, or `e3ba/e3bc/e3be/e3c0` after the diagnostic: `c.lw a0,0(s0)`; `c.li a2,4`; `c.li a1,1`; `jal ra,0x8400fab2` (59–62, 88–91) | One **new** word read at the same address, on either path. Pass that sample to `w17_lookup(base, 1, 4)`. On the miss path the read is after `w17_diag` returns. |
| `e364 auipc a5,0xba8f6`; `e368 sw a0,0x238(a5)`; `e36c c.beqz a0,e3ce`, or `e3c4 auipc a5,0xba8f6`; `e3c8 sw a0,0x1d8(a5)`; `e3cc c.bnez a0,e36e` (63–65, 92–94) | Exactly one full-word store to `0x3e90459c` on either route (`e364 + 0xba8f6000 + 0x238`, `e3c4 + 0xba8f6000 + 0x1d8`). The branch polarity differs, but only zero takes the diagnostic at `e3ce`. |
| `e3ce c.li a2,0`; `e3d0/e3d4 auipc/addi a1`; `e3d8/e3dc auipc/addi a0`; `e3e0 jal ra,0x840048f4`; `e3e4 c.j e36e` (95–101) | Only on selector 4 miss: `w17_diag(0x8401cd4c, 0x8401c370, 0)`, then proceed to `primary_init`. Derivations: `e3d8 + 0xf000 - 0x68c` (format), `e3d0 + 0xe000 - 0x60` (same function). |
| `e36e jal ra,0x8400a3bc`; `e372 jal ra,0x8400981c`; `e376 jal ra,0x84009fc8` (66–68) | Unconditional `w17_primary_init`, `w17_aux_init`, `w17_rx_init`, in order. The C result equals the RX helper's exact `a0` bits; no earlier return or miss status substitutes for them. |
| `e37a jal ra,0x8400f832`; `e37e c.bnez a0,e3e6`; `e3e6/e3ea auipc/addi a0`; `e3ee jal ra,0x840048f4`; `e3f2 c.j e380` (69–70, 102–105) | **Not prefix code.** The stock branch tests the return of the call at `e37a`, not `rx_init`. The selected contract keeps the `e37a` JAL to `0x84047000`. Reject the wrapper's error diagnostic (`e3e6 + 0xf000 - 0x66a = 0x8401cd7c`) from the prefix, even when `rx_init` yields nonzero. |
| `e380 c.lwsp s0,0x8(sp)`; `e382 c.lwsp ra,0xc(sp)`; `e384 c.li a5,1`; `e386 auipc a4,0xba8f6`; `e38a sw a5,0x382(a4)`; finish setup/tail `e38e`–`e3a0` (71–81) | **Not prefix code.** Both wrapper continuations in the listing reach the start store at `e386 + 0xba8f6000 + 0x382 = 0x3e904708`. The hosted hooks reject start and the finish diagnostic (`e396 + 0xf000 - 0x5ea = 0x8401cdac`). No inference that an error would bypass this store in the stock wrapper. |

The lookup is a boundary, not reimplemented: s4's `0x8400fabc beq a1,a5,0x8400faca` tests the mode against `1`; `0x8400fade bne a3,a2,0x8400fae8` matches the selector, and `0x8400fae2 c.lw s0,0(a5)` / `0x8400fae6 c.add s0,a0` compute a word using the supplied base. `0x8400fac0 c.mv a0,s0` delivers the result on the normal return path. The witness scripts results; it does not test the lookup table or its own internal diagnostic path.

## Cases and assertions

| Selector 3 | Selector 4 | PC of second load | Allowed prefix diagnostics, in order | Events including RX entry |
|---|---|---|---|---:|
| Nonzero | Nonzero | `e35a` | None | 11 |
| Zero | Nonzero | `e3ba` | `0x8401cd1c` | 12 |
| Nonzero | Zero | `e35a` | `0x8401cd4c` | 12 |
| Zero | Zero | `e3ba` | `0x8401cd1c`, `0x8401cd4c` | 13 |

- **Fresh words and recovery:** Each of the three miss cases is immediately followed by a both-hit call in the same process with no backing-state reset. Each call has different base samples from the preceding call. An early base is replaced by `second`; lookup 3 stages the different second sample on a hit, or a decoy which diagnostic 0 replaces on a miss. The oracle checks both load events, both sampled arguments, and both stores, including overwriting old nonzero descriptors with zero. Helper-induced base changes are test inputs, not observations of native helper behavior.
- **Full-width results, not error forwarding:** High-bit-set lookup bases and descriptor results stay intact. The ignored helpers reply with distinct nonzero words; `rx_init` supplies zero, a sign-bit-only word, all ones, and other patterns across the cases. No lookup miss can short-circuit initialization or leak as the C return status. The two prescribed prefix diagnostics are allowed; wrapper error passing, finish, and extra diagnostics are not. The `void` diagnostic mock changes backing state in the selector 3 miss, not the host calling convention.
- **Unfinished helpers:** The held tests check the exact trace prefix up to and including entry to the chosen helper. The harness unwinds with `longjmp` before that callback returns a value or applies a scripted mutation. It requires the prescribed descriptor cells to have changed and the others to retain their seeds. It covers every helper and both diagnostics on the both-miss path, and RX with both descriptors nonzero. This is a deterministic observation cut, not a threaded stall, a resume, or a gate-entry test.
- **No pre-gate publication through the interface:** Validation runs at each hook entry, not just on final memory contents. The only allowed read is of `0x3e9030fc` at the two prescribed points and the only writes are to the two descriptor cells, in order. Every other write is rejected before any update, even a redundant store; this denies ring caches, feature writes (no specific feature address is evidenced), start, and any gate/barrier state writes through the hooks. Rejection controls attempt forbidden hook calls for the six cache words and installed-byte address in s3:83–95, start, a synthetic off-list word, a ring MMIO sample, and the two wrapper diagnostic formats. No control performs a device access. The descriptor cells are not the selected gate's published caches: s3:119–143 places ring publication in the gate's refresh branch, and a later run branch can return zero.

## Evidence limits

- Observed inputs were s1's interface contract, the stock listings s2/s4, the gate C source s3, and s5 as an example of a separate hosted witness. Numeric operands and path counts above are derived. All model words, callback replies, and holds are synthetic.
- The proposal was **not compiled or run**. The candidate `prefix.c`/`prefix.h` were not in the supplied evidence. No firmware, RV32 bridge, or native helper is executed by these tests. Passing would establish coverage for the listed traces at the contract boundary, not prove absence of effects that bypass the hooks or occur inside the real helpers.
- Separately verify the selected instruction bytes and rejoin, original stack/RA and `a0` transfer, section placement/reservations, and native caller obligations. In particular, stock `e33a/e33e` set `s0` after `first` and before `second`; establishing `s0` only at rejoin does not demonstrate equivalent incoming `s0` at the native helper calls. The C interface also cannot prove what any helper expects in incidental incoming registers.
- No loader pair, live MMIO, shared-memory ownership, barrier progress, READY, release, or start sequence was observed or exercised. The gate source's behavior is not verification of the selected binary or hardware.
