# RX-event admission on Linux 6.18.64

Source lock `c2a77adf` is based on UBI2 `caf59bcc`. Receipts here are
for that lock, not a later release, a FIT, or a device. [Pins](RESULT.json).

## Failure and correction

On host allocation failure the previous provider could publish an RX event to
the firmware without registering the queue. The next attempt in that session
then got `-EBUSY`. The older linked 6.18.52 consumer/provider run reproduced
nine modeled binds, no retained queue entry and `-ENOMEM`. It also checked 19
scenarios, both ledger limits, and three rejected expectations.
[Joined test and scope](OLDER-JOINED.json).

The queue path now checks its slot/byte limits and allocates the CPU-side ledger
entry before the first bind. One session mutex covers admission through commit;
direct RX-event calls still take the mutex once. An early OOM can retry without
a published event. After a bind error, only the unpublished CPU entry is freed:
device-visible DMA is retained. This does not establish a hardware drain.

## Evidence

- The real provider function bodies with modeled kernel/transport services
  passed both the baseline and corrected oracles under ASan/UBSan. The
  baseline failed the corrected oracle. Cases include OOM/retry, exact fit,
  limits, echo/timeout, DMA failure, direct, ordinary and managed queues.
- The parent kernel linked `vmlinux`, 8,582 exports, Ethernet and NPU modules.
  The corrected provider was rebuilt in a private overlay of those outputs.
  The parent kernel, config, export table, module order and Ethernet bytes
  were rechecked. All 80 corrected provider imports resolved.
- In the linked corrected AArch64 function the CPU entry call at offset 424
  dominates the bind at 468. The null path returns without binding and the
  late failure releases the CPU entry. Both inverted expectations failed.
  [Disassembly-based control-flow check](LINKED-ORDER.json). This check
  inspects the ELF; it does not execute it on the board.
- Reconstructing the corrected lock changed exactly one kernel source among
  97,581 entries. All 349 mt76 and 3,133 backports payload entries matched
  the parent. OpenWrt and LuCI export hashes, package install, and rejection
  of missing DATA were checked independently.
- The first radio attempt stopped before compiling due to a missing host
  `m4`. The next attempt uses pinned OpenWrt Flex, Bison, m4, mkhash and
  Bison data from the matching host staging prefix. Run B completed in
  14m44s with no swap. Its warnings concerned module descriptions and the
  host parser's const qualifier, not unresolved symbols.
- Independent readback of the eight raw modules resolved 1,371 import
  entries, including both mt76-to-provider queue ownership edges. The only
  substituted binary was the corrected provider. [Combined set](LINKED-SET.json).
  The full host suite passed 249 tests.

## Reproduction

Use the project revision that contains this lock, its prepared native sources
and the run names below. Do not substitute newer source or older radio receipts.
`link_provider.py` accepts the parent kernel receipt and a fresh output name;
`verify_set.py` reads the retained outputs without writing them. The linked
products are raw modules, not packaged or stripped image modules.

```sh
python3 -B research/checkpoints/2026-12-02-rx-event-admission/verify_set.py \
  --kernel-receipt 30d992ab3a63a63e4380e78772722c6cb36993e6a8800576689fd38cd640c62b \
  --provider december-rxq-provider-a --provider-receipt 4731c6250c089cd5733d43ba05631afe4062b0968ad9f533dea97db8c6bb84a5 \
  --radio december-radio-b --radio-receipt 08ceb60de8c8612f2ca0d1d43a2e6b6d69bf3e34a4c670a4d81125ef5144ce12
```

A complete three-profile replay bound to its producer, an independent world/FIT
with the checked pair and selected board DTB, physical DMA retirement and
real-client Wi-Fi/offload validation remain separate gates.
