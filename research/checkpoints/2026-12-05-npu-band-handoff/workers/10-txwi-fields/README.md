# W1700K: ordinary f1ea TXWI value codec

This proposal describes only the five numeric words stored by the ordinary `0x8400f1ea` handoff. It does not model ring availability, retries, pointer translation, descriptor stores, producer publication, or downstream completion. In particular, `+0x2c` is not one of the five stores; the output struct is not a sparse TXWI overlay, a byte serialization, or a prescription for store order. No C bitfields or machine-memory accesses are used.

## API and assembly evidence

Include `routine.h`. Call `w1700k_f1ea_txwi_project(a0, a1, a2, meta00, meta08, &fields)` and then `w1700k_f1ea_txwi_encode(&fields, &words)`, or encode already known semantic fields directly. These are local C objects, not guest pointers. The operands are a **value snapshot** for the stores, not a model of the preceding loads or reloads. `a0`, `a1` and `a2` are the original argument bit patterns (s2:189,203–204). `M0` (`meta00`) and `M8` (`meta08`) are the words loaded from `a3+0x00` and `a3+0x08` (s2:186–187,225,257–263).

The layout below is derived only from the RV32 assembly in s2. `K = (M0 >> 14) & 0x7ff`; `G = (M0 >> 26) & 0xf`, from the five-bit extraction at bit 25 followed by shifting off the band bit (s2:190–191,223–224).

| Hex byte offset | Stored numeric value | Assembly in s2 |
|---|---|---|
| `+0x20` | `0x00000180 \| ((a2 & 0xffff) << 16) \| ((M8 >> 31) << 2)` | 316–319,322,327,330 |
| `+0x24` | `0x00210000 \| (G << 8) \| ((M8 >> 24) & 0x7f)` | 317,320–325,328 |
| `+0x28` | `(K << 16) \| 8` for `K <= 0x7fe`; `0x0fff0008` for `K == 0x7ff` | 326,329,331–336,445–447 |
| `+0x30` | `a0` unchanged, including the high bits | 337,341 |
| `+0x34` | `a1 & 0xfff` | 335,338–339,342 |

The special comparison is to the **extracted** 11-bit value. It is not a comparison to the whole input word, the low-16 token-shaped quantity, or the 12-bit length. The address-like `a0` word is not the separate masked pointer derived from `a6` for the output descriptor (s2:340–347).

`w1700k_f1ea_txwi_decode(&words, &fields)` is a strict partial inverse: fixed and zero bits must match, and the high half of `+0x28` must be `0..0x7fe` or `0x0fff`. It recovers `0x7ff` from that special code, never accepts `0x07ff0008` as a canonical word, and leaves the output unchanged on failure. For canonical words, re-encoding the decoded fields gives the same words. In the other direction, decoding an encoding gives the input fields **after width masking** (16, 12, 11, 4, 7 and 1 bits by field; `a0` is unchanged), not the original operands. In particular, the words cannot recover `a1[31:12]`, `a2[31:16]` or its original signedness, `M0[31:30]`, `M0[25]`, `M0[13:0]`, or `M8[23:0]`. No additional meaning is assigned to the opaque metadata fields.

`w1700k_f1ea_txwi_band(M0)` returns bit 25, which s2 consumes for band selection and writes via the separate byte-result pointer (s2:224–226,234,272). It is not in the five words. `w1700k_f1ea_txwi_next_cursor(M0, cursor)` is pure arithmetic for a well-formed current index: 512 slots for band 0, 1024 for band 1. The lookahead masks and successful cursor-wrap branches agree on these domains (s2:276–280,422–455). It neither checks an entry nor implies that a handoff succeeded. These are output-band indices, not the input service cursor.

## Independent comparison with the selected host patch

**Observed ingress path (s3).** At the ordinary `9eb6` call (s1:3; s3:156–199), the service uses a `0x20`-stride slot, reads control at `+0x04` and the old address word at `+0x08`, and passes `slot+0x10` as the metadata pointer. Its initial gate is a sign test of the control word. It forwards the saved old address as `a0`, the low 16 bits of control as `a1`, and forms `a2` by subtracting the saved pool base from the old address, logically shifting right 11, and sign-extending the low 16 bits. The ID pop supplies the **replacement** slot buffer, not this `a2` value. Thus on this call the exact assembly mappings are `+0x30 = old_slot_addr` and `+0x34 = old_slot_ctrl & 0x0fff`. This is not a Linux RX delivery or a completion (s1:3).

**Observed host publication (s4).** The patch validates and caches the original skb streaming DMA address/length (s4:72–96). It copies the TXWI prefix, syncs the TXWI for the device, stores the cached packet address, then does `dma_wmb()` and publishes the new control including `NPU_TX_DMA_DESC_DONE_MASK` with `WRITE_ONCE`; host head advances modulo `q->ndesc` (s4:303–345). The control also includes `FIELD_PREP` of the original packet length and the TXWI copy length using distinct `LEN` and `VEND_LEN` masks.

| Host patch field | Matching role and what can actually be concluded |
|---|---|
| `desc[head].addr` | Payload DMA address role matches the saved address in s3. If this is the address member at the observed `+0x08` input offset and carries the same value, s2 preserves all its bits at `+0x30`. |
| `FIELD_PREP(NPU_TX_DMA_DESC_LEN_MASK, t->npu_dma_len)` | Matches the packet-length role. The observed projection is the low 12 bits of the *whole* control word. Equality to `t->npu_dma_len` needs a matching input control layout where that low slice is the unshifted length and the other fields do not contribute to it. |
| `desc[head].txwi`, `VEND_LEN` | The inline-copy role is compatible with the metadata origin at `slot+0x10`; the two words read there are at relative `+0x00` and `+0x08`. No observed f1ea formula decodes the host copy length or identifies Linux TXD field names for those bits. |
| `DONE` | The host requires its DONE bit clear before using a slot (s4:12–21) and sets it at publication. s3 tests input control bit 31. These are comparable readiness roles, not a proof of the numeric value of the host mask. |

The supplied patch does not define the descriptor member offsets or numeric masks. Its FW-TXP slice lengths and optional address-high packing (s4:211–221,240–276) describe the streaming mapping separately, not the five output words. In particular there is no basis to equate `MT_TXP_BUF_LEN` with `K`, or `mt76_token_consume` (s4:236) with the address-derived `token16`. The slice descriptions do not create additional DMA mappings (s4:252–267,282–288).

**Matching roles or layouts do not prove that the host queue, the s3 ingress ring and either s2 output band share one physical queue or one token namespace.** No concrete runtime binding, ownership transfer, or retirement is established by this comparison; s6:12–15 and 69–72 separately distinguish the runtime pop and open engine-retirement questions.

## Proposed builds and tests

```sh
cc -std=c11 -O2 -DW19_HOSTED -Wall -Wextra -Werror -pedantic \
    routine.c test.c -o test_txwi
./test_txwi

clang --target=riscv32-unknown-elf -march=rv32imac -mabi=ilp32 \
    -std=c11 -O2 -ffreestanding -Wall -Wextra -Werror -pedantic \
    -c routine.c -o routine.rv32.o
```

The codec needs only C11 freestanding headers, not the s5 `w19.h` I/O shim. The hosted main checks independent golden encodings and decodings, including min/first/midpoint/near-max/max ordinary fields, sign-extended `a2` bits, all ordinary `K` values, width-mask aliases, the non-all-ones input carrying `K=0x7ff`, band-only bit changes, and every in-range successor in each band. These are synthetic codec values, not issued tokens or hardware traffic. No live ring is built, no noncanonical device state is injected, and no hardware or production code is touched. Neither build nor tests were run by the proposer.
