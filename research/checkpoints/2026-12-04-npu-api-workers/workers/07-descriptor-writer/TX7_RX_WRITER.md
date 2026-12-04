# TX7 RX descriptor writer — private reconstruction

## Entry contract

`tx7_rx_writer.c` reconstructs `0x8400f528` for little-endian RV32 ILP32. Entry `a0..a7` are `(slot, source, total, info_low, reason, flags, current, last)`; the ninth word, metadata, is at entry `0(sp)` (`0x50(sp)` after the native frame allocation). The caller supplies the selected aligned 24-byte slot, valid copy addresses and the original guarded calling context. The statistics pointer cell at `0x3e901f08` must contain a valid pointer on entry. No change to admission, slot selection or source-ID retirement is proposed.

From s1:50–81, 125–148, lengths are unsigned and independent. If `total <= 0x700`, increment the word at statistics `+0x34` and copy `total`, even when `current` is smaller. Otherwise increment `+0x30` and copy `min(current, 0x700)`. Use full input values for this decision, not the packed lengths. Load four bytes in slot offset order `13,12,14,15`, assembling the full little-endian destination at `+12`. The call at `0x8400f58e` passes `(3, source, destination, copy_length & 0xffff)` in `a0..a3` to the original guarded `0x840053a6`. Publication follows return; there is no status-word protocol at this call site. The six-argument, result-returning `npu_gdma_copy` in s4 is not this ABI.

## Descriptor words and ordered publication

| Slot offset | Content | Comparison policy |
| --- | --- | --- |
| `+0x00` | Owner bit 0 set; current `[14:1]`; total `[28:15]`; last `[29]` | Defined mask `0x3fffffff`; C zeros `[31:30]` |
| `+0x04` | Low info `[15:0]`; reason `[20:16]`; flags `[31:26]` | Defined mask `0xfc1fffff`; C zeros `[25:21]` |
| `+0x08` | Ninth word, unchanged | All 32 bits |
| `+0x0c..+0x17` | Destination word and remaining tail | Untouched |

s1:82–124 shows the packing and that the two excluded bit slices come from native frame scratch, not from the slot or defined arguments. Zero is a deliberate C policy, not a claim about native raw bytes or undocumented consumer behavior.

After GDMA returns, store metadata then info, each as one 32-bit store (`0x8400f5fa`, `0x8400f5fc`). TX7 diverts at `0x8400f5fe` into the s2/s3 island at `0x8405402c`: reload the control word from `8(sp)`, `fence iorw, iorw` at `0x8405402e`, one 32-bit control/owner store at `0x84054032`, then `fence iorw, iorw` at `0x84054034`, and jump back to `0x8400f602`. Compressed `c.sw` encodes a word store, not a halfword store. C implements that publication order with volatile word stores and both full fences with compiler memory clobbers. Then reread the statistics pointer, conditionally increment the word at `+0x38` if non-null, and return. The producer index is the caller's responsibility (s5:127–132; s7:233–249).

## Offline differential qualification

With RV32 Clang/LLD and Python Unicorn with RISC-V support, run `python3 -B -m unittest -v test_tx7_rx_writer` next to the three source/test files. `check_tx7_rx_writer.py` links the s1 listing at its native addresses with the s2 instructions at the s3 address and checks the patched jump, island encodings, continuation and layout. This is a listing-derived fixture, not a comparison against selected-image bytes. The C version runs at a distinct entry. Both call a synthetic GDMA boundary model at the original address and return to a synthetic producer-index caller.

The matrix checks 21 completed pairs (all defined fields match; 7/21 full-slot matches, only with zero stack fill) and three held pairs. It covers equal and split lengths, both sides of the cap, clipped copy, high argument bits in info/flags/last, untouched guards/tail, counters and wrap. `(ACTIVE & 2, DONE & 8, owner, index)` is `(2,8,0,head)` with early DONE and the copy still pending, `(0,8,0,head)` after modeled copy, `(0,8,1,head)` after owner publication, and `(0,8,1,next)` only after the caller advances. Held ACTIVE/DONE must not advance within the budget. The fixture keeps DONE set on success; it does not emulate the original guard's launch/acknowledgment protocol. Negative controls isolate wrong copy length, wrong current field, halfword stores, each missing fence, and a broken DONE-only model.

The historical checkpoints s5–s7 separately report native guard/caller runs with modeled DMA. The private differential does not run that guard, the selected image, or a physical DMA engine. It demonstrates instruction and event order, not cache visibility, physical coherence, IRQ delivery, or a Linux receive. The selected rule is unchanged.
