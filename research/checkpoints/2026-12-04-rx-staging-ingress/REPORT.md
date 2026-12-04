# RX indication to segmented Linux packet

Selected TX7, source lock `fcc181b2`, remains unchanged. This checkpoint
reconstructs the 684-byte RX enqueue dispatcher as a 358-byte freestanding
C routine and combines it with the previously qualified C ring scheduler.
The complete experimental pair passes the real Linux loader and parked
eight-hart reset. It is not selected, packaged, flashed, or hardware-qualified.

## Source implementation

[enqueue.c](../../../firmware/npu/rx-staging/enqueue.c) implements the original
`0x8400ac30` routine, including its two different queue layouts:

| Route | FIFO | Record order before producer cursor |
| --- | --- | --- |
| Total equals segment length | 512 entries | total halfword at +6, segment halfword at +8, source word at +0, flow halfword at +4, reason byte at +11, owner byte at +10 |
| Total differs from segment length | 128 entries | total halfword at +4, segment halfword at +6, source word at +0, owner byte at +8 |

Group 2 aliases group 1; other nonzero groups share that queue but use the
other statistics pointer. The original semaphore asymmetry is preserved,
not redesigned: primary enters acquire/release, staged success makes neither
call, and staged busy executes release without a local acquire.
This is an exact-behavior reconstruction for initialized, valid cursors,
not a claim that the original locking is sufficient for physical concurrency.

[ENQUEUE.json](ENQUEUE.json) covers all 6,400 combinations of five group
values, every valid primary/staged cursor, and empty/busy ownership.
Native semaphore code executes with a modeled hart grant. Every observed
non-stack read/write, width, counter rollover, return, and saved register
matches selected TX7. Distinct high-bit argument words check truncation.
Comparing TX7 to itself as the candidate is rejected. The new instruction
stream was also independently inspected through REA/Ghidra.

[PAIR.json](PAIR.json) binds two independent links, six exact-delta negative
controls, original and repeated successful C publication, both selected/new
mixed-pair failures, corrupt-DATA rejection, and both ring-only/new
mixed-pair failures. No failed input reaches copies, register writes,
exposure, or module pinning. The production selector accepts TX7 and
rejects the two experimental pairs.

| Candidate input | SHA-256 |
| --- | --- |
| CODE | `9600bf4891c75af91fadee07ecde6e3163f7cda22b0a8760b9e42a093ed3fc49` |
| Raw DATA | `8ab53f0410b9d96095ffcc26e74193a8f0f875cceb453e1e457f50556f16fcb2` |
| New linked ELF | `03c37647009e86c06b7481d1b4df7fd1ba5f11af50832d3d05167647c5e63ef7` |

The new hook targets `0x84054200`; only four bytes of its original
entry, its checked empty code reservation, and the embedded CODE digest
change relative to the ring-only candidate. No loader validation is relaxed.
The actual host slot writer and its selected TX7 fences still execute.

[BOOT.json](BOOT.json) reproduces the entire compared reset transcript:
six setup messages, pre-discovery version, wrong-address refusal, seven worker
entries, three denied strict requests and eight parked harts. It consumes
the C loader's published memory, discards all observer-loader memory before
the first reset, and performs no post-load ELF, synthetic plan/identity,
READY write, or admission override. Admission is zero. Independent replay
must match the receipt. This is separate from the complete selected-TX7
339-message Linux owner, not a relabeling of that run as the new pair.

## Actual FIFO producer

[rx_native.py](rx_native.py) begins at `0x8400c284`, the original indication
consumer's function entry, not at its enqueue call or the staging reader.
The synthetic radio stimulus is one indication, one address-table entry,
and two 24-byte hardware records with IDs 7/13, distinct segments and
the real fragment-end bit. Both mapped views of the descriptor block
share one backing allocation; the SiFive discard instruction is explicitly
modeled. No software FIFO record is seeded.

Before that stimulus, the selected `0x8400d2d4` initialization executes
the real static resource lookup and clears both primary/staging FIFOs.
The isolated initializer stops at its tail call into the separately checked
statistics allocator. Test counter buffers are not an admitted allocator
session: a full isolated attempt correctly parked in the allocator.
Neither result is permission to set READY. The live setup has a separate
provenance test.

The original decoder calls `0x8400c900` twice and the actual enqueue
routine stores both software records. The same emulated memory then
enters the original staging iteration at `0x8400e51e`. It consumes
the records without editing them between producer and consumer, calls
the real ring publisher, copies the distinct segments into nonadjacent
host destinations, and returns both firmware source IDs exactly once.
The firmware source header, not the fixture's previous META constant,
supplies descriptor metadata.

Tests cross the indication ring's 1536-entry wrap, its three-bit generation,
the staging FIFO's 128-entry wrap, the source-return list's 16384-entry wrap,
and the host ring's 512-entry wrap. A stale indication enqueues nothing;
a stale address-table generation acknowledges the indication without
enqueuing or returning a source. These are modeled device inputs, not
evidence of radio-origin traffic or admission from the parked live owner.

## Nonlinear Linux receive

[RECEIVE.json](RECEIVE.json) compares three actual C-loader outputs:
selected TX7, the ring-only candidate, and both reconstructed functions.
For each, two head positions, two nonrepeating payloads, and splits
984/816 and 1200/600 produce the same bytes, cursor movement and source returns.
There are 24 complete native RV trials, 24 stale-generation trials and
120 native Linux receive trials.

The original two 24-byte slots and both destination pages enter the selected
r7 `mt76_npu_rx_poll`. Linux has two nonadjacent direct-map pages, with a
nonzero offset in page two. Target-compiled helpers derive the page/skb
layout and observe it; they do not create fragments or decoded results.
The matching kernel's original `skb_add_rx_frag_netmem` and `skb_pull`
execute at their original linked addresses, with exact argument, callsite,
entry/return and code-range checks.

| Snapshot/control | Native outcome |
| --- | --- |
| First host slot published; second unowned | Neither DMA sync, skb allocation, posted-entry clearing, nor consumer update occurs |
| Both slots, only one queued entry | Refuses the whole packet before touching either backing page |
| Both slots, second posted buffer absent | Refuses the whole packet before copying or transferring ownership |
| Both slots, operational software PHY | Calls mac80211 with one linear region and one fragment |
| Same two slots, software PHY stopped | Calls the real drop boundary, not mac80211 |

In the successful case the same skb has length 1768, nonzero
`data_len`, one fragment, `RX_FLAG_8023`, and 2412 MHz. Reading through
its **actual** data/fragment addresses reproduces every Ethernet byte.
The 32-byte normal translated RXD is removed by the real kernel helper.
The fragment page address, offset and size agree with the target-compiled
`virt_to_page` and `skb_frag_address`, not just fixture constants.
Both ownership/acquire checks precede either sync; a single consumer update
follows both entry clears and the native fragment-helper return.

The endpoint is the real call to `ieee80211_rx_list(hw, NULL, skb, &list)`,
not a claim that mac80211 accepted the packet, a client received it, or an
IRQ caused the poll. DMA synchronization, allocation and register services
remain models. A firmware RX source return releases no Linux TX token.

## Reproduction and limits

From the canonical WSL checkout with the retained build inputs:

```sh
export PYTHONPATH=tools:tests:tests/npu:.local/npu-reset/python-lib
D=research/checkpoints/2026-12-04-rx-staging-ingress
python3 -B "$D/qualify.py"
python3 -B "$D/boot.py"
python3 -B -m unittest discover -s tests -p 'test_tx7_rx_ingress.py'
```

Qualification and reset have both reproduced independently. The full portable
suite passed 534 tests. A separate bounded, no-swap RAM rebuild reproduced
selected TX7's 23 component ELFs, raw pair and original 60-case/eight-mutant
C loader result. No full target build was started while its storage reserve
was unavailable.

The completed [selected owner capture](OWNER.json) matched all 339 requests
and replies, including the long command 338. The constructor and subsequent
setup matched the earlier selected owner. Eight harts remained parked,
admission stayed zero, and all thirteen drain counters stayed zero.
The capture is from selected TX7, not an experimental full-owner boot.
The [worker qualification](../2026-12-04-npu-api-workers/REPORT.md)
binds the radio ACK and consumer ports and extends the packet test to seven
fragments on both loader publications.
Physical producer-to-IRQ signaling, cross-master visibility and
generation-matched DMA/TXFREE retirement remain open. The board stays disconnected.
