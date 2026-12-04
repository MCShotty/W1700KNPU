# Host TXFREE provenance — selected TX7, offline

From the proposal directory (Python 3, standard library only):

```sh
python3 -B txfree_provenance.py txfree_fixtures.json
python3 -B -m unittest -v test_txfree_provenance
```

The CLI takes a JSON object of named cases and emits per-case findings. Its exit status reports input/CLI errors, not completion. `analyze(case)` is the read-only API. The fixtures are source-shaped projections, not exported receipts: sample pointers, digests, cold-slot bytes and lifetime ordinals are illustrative. They contain no device completion packet.

## What is actually observable

| Evidence | Observable in the selected code or report | Does not establish |
|---|---|---|
| s1:52–69,72–126,198–220 | Delivered native setup callback records: SET22 `(22,0)` writes `(value & 0x3fffffff) \| 0x40000000`, SET0 `(0,10)` writes the PCI pointer unchanged, and `(1,10)` initializes the ring. The fixture tests logical 16-byte descriptor extents; READY can be true after a timed-out send actually arrives. | Runtime TXFREE; physical DMA extent/coherence. The matching constructor return sites in s6:27–33 are not packet completions. |
| s2:181–209,241–273,436–459; s3:7–16,33–37 | Cold recipe: four 32-bit descriptor words, with `0x07000100` at `+4`, two zero words, a packet-derived address word, and a separate 16-bit packet-pool ID at `ids_pool + 2*index`. Firmware occupied/SKB queue bookkeeping is also separate. | A Linux TX token or a runtime TXFREE packet layout. |
| s7:45–61,73–89 | Firmware RX source-ID goes to the free list after successful publication; primary RX1 can also return a source ID **without** delivering a destination. RX handoff uses a different 24-byte slot. | Any IDR token attribution. The report does not supply concrete returned source ID values or a TXFREE decode. |
| s4:19–27,70–92; s5:55–72; s6:42–75 | `idr_find(tree,8192) == txwi` and count 1; TX1 queue cookie, head/tail/queued `1/0/1`, compared ARM/RV descriptor bytes and payload digest, descriptor DMA input `row['dma']`, and a TXWI address read equal to the descriptor read at `+4`. Posted provider indices are `1/0`; first-doorbell controls include `0/0` with an owner still queued. `skb` is checked in the separate first-doorbell controls. | Literal pointers or full payload DMA identity in the supplied summaries, all allocation/reuse transitions, radio consumption, or a completion. A ring index register is not a DMA address. |
| s2:71–83; s6:47–51,107–117 | Constructor epoch 1 and STATUS generation 1 are separate from a token lifetime. One NAPI-completion service is modeled. | A hardware token-generation field, a device TX return, or physical quiescence. |

The analyzer checks the actual setup/sidecar shapes and the documented RX return order only in their own scopes. There is **no observed runtime native TXFREE record or verified runtime parser layout in s1–s7**. It would be wrong to use the cold 16-byte descriptor, RX 24-byte slot, API reply, IRQ, or scheduler return as its format.

## Attribution contract

- `setup`, `cold_slot`, `rx_return` and `pending` report scoped facts. `binding` checks a queue/address/software-lifetime link to the reference pending snapshot; it does **not** authenticate a completion. `native_completion` is separate. `txfree` is the requested attribution, not a release decision.
- `observed` means the scoped predicate is supported. `insufficient` means evidence is missing or unsupported. `stale` requires a matching earlier insertion with a witnessed end by the snapshot and a consistent current insertion, even if all pointers and the token were reused. `conflicting` denotes incompatible evidence or a known wrong event domain; it outranks stale in the attribution result. Stale is a rejection of the offered attribution, not evidence of a stale device packet.
- The selected `pending` shape checks one local snapshot. Its `owner` names the run/schedule, IDR instance, token, lane, queue, TXWI, descriptor DMA and observed address word. A binding additionally requires the full `payload_dma` from the same address domain; the address word is not a substitute. Except in the native setup parser, address identity is exact, with no alias masking.
- For a binding, `history.rows` is an independently instrumented, ordered per-`(run, idr, token)` slice with `alloc_seq`, `post_seq`, `end_seq`, and an `owner` at insertion. The ordinals are software trace positions, **not** bits of a token. `post_seq: null` means publication was not witnessed and `end_seq: null` means no closure in the covered slice. `history.through` must cover `pending.seq`. The capture must actually account for insertion, publication, removal/rebinding, and reset boundaries; declaring a coverage extent in a JSON file cannot prove capture completeness.
- `origin` must come from evidence independent of the current `idr_find`: it cites the originating insertion ordinal and queue/address/owner. Copying the latest IDR entry into it would collapse reuse into the wrong lifetime. The matching live attribution requires publication by the reference observation. Equal token, pointers, or digests alone cannot distinguish the two allocations in the ABA control.

**Gate that remains open:** a runtime TXFREE observed at the native producer/selected host receive path, with an independently traceable origin to the same submitted queue, DMA mapping and host allocation lifetime. A token-only return would not supply that association by itself. In the selected material TX1 token 8192 is pending, and this runtime observation and origin chain are missing, so `txfree` is `insufficient`. The tool does not install a decoder guessed from other formats, stamp a hardware generation, inject a completion, or unmap/reclaim anything. This proposal and its tests have not been run here.
