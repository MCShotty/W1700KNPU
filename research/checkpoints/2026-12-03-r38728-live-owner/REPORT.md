# r38728: cold RRO ownership and native ring handoff

Selected OpenWrt `r38728-merged-3e2654d3e6-tx5p1`, Linux 6.18.64, source
lock `68910d19`. No router, flash, private firmware dump or physical DMA
was used. These are three different experiments, not one reset-to-packet run.

## Cold owner

[The terminal result](LIVE.json) and [frozen source hashes](INPUTS.json) are
from `live-a`. The compiled AArch64 Linux control path drove the freshly
Linux-published RV32 image through the 21-frame prefix, six setup callbacks
and eight parked harts. It then replayed all 270 profile-0 initializer
operations (sequences 22 through 291) against that same live broker: one
OPEN, 139 ENROLLs, 129 PUBLISHes and one HW_BEGIN. The caller records, host
allocation metadata and prefill inputs are modeled from the pinned initializer
trace; this is not a PCI probe or proof of the original allocator.

The two live pointer tables contained the exact per-slot addresses for all
128 element blocks and the session table: 8,396,800 published bytes. Two
distinct blocks have the same bytes, so a digest alone cannot prove who
owns a slot. Both a duplicate pointer and a swapped equal-content pair
were rejected. The joint map digest is `df3be28277e4c932a9a29f615b7b360ec123d2d67316fe6f937adbcecb0e6dc7`.
The ARM and RV32 ownership rosters and allocation/exposure records agreed.

Two child processes inherited the stopped owner. Each issued the real Linux
CLOSE twice. Sequence 292 was delivered once per branch: an accepted reply
returned 0 twice; a lost reply returned -5 twice. All 139 extents, all
129 table pointers and all published bytes survived both cases. CPU joined:
0; engine drains: 0/5. No journal was restored into the firmware. The
existing startup harness still supplies the Wi-Fi boot ring registers.

Run `python3 -B launch.py FRESH_NAME` from this directory on the admitted
workstation. The service exited 0 after 29m 2.955s, peak 192 MiB, no swap.
Do not replace that memory/storage admission with an unconstrained run.

## Linux RX0

[RX0 receipt](RX0.json). Starting with an empty RX0 queue, native
`mt76_npu_rx_queue_init` reached the selected provider allocator, queue
getter, ring reset, IRQ/NAPI setup and refill. For each of two different
modeled coherent addresses, Linux installed that address at regmap offset
`0x30d180` and posted 511 of 512 24-byte descriptors. A deliberately wrong
DMA return was rejected at `mt76_dma_sync_idx` (.text+0xc24) before base
publication or refill. The independent repeat reproduced the full receipt
byte-for-byte. Locks, page-pool allocation, regmap and IRQ primitives are
modeled; the endpoint is already bound in this test.

## Ring handoff

[Two publication orders](RINGS.json). Four native ARM queue-register setup
paths fed the published RV32 routine at `0x8400f832`. RX0 used the complete
native installer above. TX0, TX1 and RX1 entered **after** allocation, at
native queue setup/reset. The provider register page started at zero.
Linux and RV32 shared RX0 register, descriptor and page-pool backing.
For both DMA layouts the RV32 cache at `0x3e904710` selected the descriptor
ring actually filled by Linux. Reversible canaries on the unused final
descriptor and the first posted page proved cross-CPU visibility both ways.
These harness reads/writes are not a firmware packet, IRQ or DMA copy.

TX-first: firmware kept polling TX1 at `0x8400f836`, then RX1 at
`0x8400f880`, until both were published. RX-first: even a populated RX1
did not release the TX1 wait. Once both were published the original
routine returned with all four correct aliases and both TX sizes. The
modeled coherent addresses changed between runs; no firmware ring register
was preseeded in this subroutine test.

Reproduce from the checkout root, with `PYTHONPATH=.local/npu-reset/python-lib:tests/npu:tools`:
`python3 -B research/checkpoints/2026-12-03-r38728-live-owner/rx_install.py rx-install-FRESH`
(use a lowercase fresh suffix), then `python3 -B research/checkpoints/2026-12-03-r38728-live-owner/ring_handoff.py`.

## Open boundary

The selected PCI caller tries `mt76_npu_init` before `mt7996_register_device`.
Checked session setup polls for phase PARKED and mask 0xff before normal
queue creation; the endpoint binder also requires that parked snapshot.
The existing cold replay calls `host_publish` while finishing the coordinator
(`tests/npu/test_bootstrap_v2_composition.py`, `finish_coordinator`). Its
success is not evidence that an actual cold probe supplies TX1/RX1 in time.
An earlier publisher or a fallback outside this checked lane has not been
excluded, and the board has not been shown to deadlock. Next: drive that
probe and the cold owner together without initialized register fixtures,
then the real-client packet path, CPU exclusion and all physical drain
witnesses. Do not recycle DMA, rearm, recover or flash based on these tests.
