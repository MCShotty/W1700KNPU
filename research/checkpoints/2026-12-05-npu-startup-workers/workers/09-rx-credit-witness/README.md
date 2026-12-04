# 9fc8 credit ledger (offline)

`rx_9fc8_ledger.py` is a standard-library Python verifier, not a firmware implementation, emulator, or capture hook. It follows the two 1024-slot banks initialized by `0x84009fc8` using selector `0x182` (s3). The assignment calls the credits RX; s4 calls these particular banks TX and distinguishes them from the `0x181` RX descriptors. The verifier does not identify either bank with the RX0/RX1 or TX0/TX1 host geometry in s6, nor change the selected TX7 path (s1).

Run the synthetic tests from this directory with `python3 -B -m unittest -v test_rx_9fc8_ledger`. The tests are provided, not executed here.

## Input

Call `verify(rows, expected_refusals=())` with an ordered list or tuple of dictionaries. Pass an independently selected refusal plan as zero-based ordinals (`0..2047`; bank = ordinal // 1024, slot = ordinal % 1024). For example `(1026,)` means bank 1, slot 2. At each observed allocator return the plan must agree with the exact raw `0xffffffff` sentinel. A prefix need not have reached a planned refusal. A refusal produces no credit and does not write either of that slot's descriptor words; it does not imply their previous contents were empty.

Every row has a contiguous zero-based `seq` and a `kind`. Use unsigned numeric RV32 words; all `read` and `write` observations have `width=4`. The table lists the remaining fields:

| Kind | Fields |
| --- | --- |
| `entry` | `pc=0x84009fc8` |
| `read`, `write` | `pc`, `addr`, `width`, `value` |
| `call` | `pc` (call site), `target`, and `a0` only for the getter (`0x182`) or delay (`100`) |
| `helper_return` | `pc` (caller continuation), `target` (getter or SKB helper), raw `a0` |
| `log` | `pc`, `target`, `format`, `a1=0xffffffff`, `a2` (bank-local index) |
| `return` | `pc=0x8400a158`, `a0=0`; represents an observed completed return, not a pre-instruction breakpoint |
| `stop` | `next_pc`: next tracked site at the cut, not a claim about a live machine PC; `None` only after the observed `return` |
| `model_dispose` | `ordinal`, `helper_return_seq`, `skb_id`, `packet_word` (the exact derived tagged word, or `None` before the fresh pool read) |
| `end` | Booleans `native_complete`, `all_slots_installed`, `unpublished_disposition_complete` |

The suffix is `stop`, zero or more `model_dispose` rows, then `end`; neither EOF nor the claim itself substitutes for missing observations. The capture must include the tracked calls, returns, and memory effects in source order for a single serialized invocation, including unexpected writes in the scoped descriptor/publication addresses (do not whitelist them away). Opaque helper internals, stack traffic, and unrelated events are outside this normalization. Base anchors and counters are assumed to have no other writers in the capture; the descriptor arena is word-aligned and does not wrap. No archived s4/s5 summary is treated as such a capture.

## Result

The report gives sequence references for each credit's raw return, `+8` pointer store, intervening success-counter store, and `+4` control store. It also records refusals, each bank's `0x3ff` then `0` publication writes (`count_write_seq` and `index_write_seq` are labels), and the final `|4` store and return separately. A bank's base/config programming is not used as a publication marker. A successful token whose bank has not reached the first publication store is `pending`, whether helper-only, pointer-only, or installed. From the first publication store it is conservatively `retained`, including at a cut between the two stores. `disposed` means only an explicit, identity-matched terminal bookkeeping closure of an unpublished token. It cannot be followed by more native events or used to return that token to any pool.

`native_complete` requires the actual return observation; `all_slots_installed` counts successful per-slot installations, not returns or bank writes. `unpublished_disposition_complete` means no known unpublished credits are pending and no SKB call is awaiting a return at the cut. It can be true with many retained credits, or vacuously true when no credits were observed. The three claims are checked independently. No accepted input proves that a descriptor was invisible to hardware, that an IRQ happened, that DMA drained, or that any address is free. A self-consistent fabricated trace is outside the verifier's ability to detect.
