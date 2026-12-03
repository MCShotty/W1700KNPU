# TX6: primary PCI probe owns the first TX ring

On the selected `r38728-merged-3e2654d3e6-tx6` build, the compiled primary
PCI probe constructed TX0 from a fresh emulated firmware reset. This is an
offline driver/firmware result, not a completed PCI probe or a packet test.
No firmware, kernel version or package was changed for this checkpoint.

## What ran

The [four-module linker](native_link.py) checks the hashes of mt7996e,
mt76, mt76-connac-lib and the corrected Airoha provider. It links the
actual exported functions **and data** across the retained, source-matched
module objects, not modules extracted from a new full FIT. It uses binutils for
the AArch64 relocations; 130 cross-module exports resolve natively. This
includes the native NPU platform lookup. PCI configuration, DT discovery,
the PPE lookup, kernel allocators and the IRQ registration service are
modeled on a synthetic single-HIF endpoint, not a physical board.

[The PCI caller](pci_owner.py) starts with zeroed radio-private memory.
It enables and maps BAR0, sets the streaming and coherent masks, creates
the mac80211 device and executes the radio reset writes. The emulated NPU
generates its replies from the selected loader-published RV32 bytes. After all
eight workers park, Linux binds the endpoint, takes the retained PCI
reference, requests one IRQ, and enters `mt7996_register_device` and
`mt7996_dma_init`. Nothing delivers that IRQ. The six legacy messages
advance the hardware doorbell, not the authenticated control sequence.

The normal TX0 path goes through `mt7996_init_tx_queues`,
`mt76_connac_init_tx_queues`, `mt76_init_queue`, `mt76_dma_alloc_queue`
and `airoha_npu_wlan_alloc_queue_mem`. No driver queue method is
substituted. The [allocation witness](tx_queue.py) observed:

| Property | Observation |
| --- | --- |
| Queue | Band 0, WFDMA ring 21, one retained queue object, five TX queue slots reference it |
| Descriptor allocation | 1,024 x 208 bytes; 64 aligned 4-KiB pages in the fixture's 16-MiB coherent pool |
| Host bookkeeping | 1,024 x 40 bytes on a separate CPU-only allocation |
| Register publication | WFDMA BAR offset `0xd4450` and NPU `0x30d0a0` contain `0x83040000`, count 1,024 |
| Firmware view | A write at the last descriptor was visible in each direction; TX1/RX0/RX1 bases remained zero |

Only the mailbox page is reserved at fixture entry; the chosen DMA address
is **not** a prediction of a physical board's allocator. The witness
checks the lifetime entry before register publication. The coordinator
stays parked at `0x840474de`; no drain or readiness bit is injected.
The normal run stops on entry to the *next* queue allocation (WM), after
the TX0 callee returned and published its aliases.

## Controls and reproduction

[Qualification evidence](EVIDENCE.json) distinguishes independently reset
runs from diagnostic reuse of their byte-checked 12-exchange transcript.
Five early PCI/mac80211 refusals return before NPU binding. The three TX0
allocation controls separately deny the queue object, CPU bookkeeping or
coherent descriptors. All returned `-ENOMEM` before any TX register was
published. A third fresh reset reproduced the descriptor refusal: the CPU
bookkeeping was freed, the queue object remained accounted for, and all
six observed register words stayed zero. The check stops at the native
queue constructor's return, before the outer PCI cleanup runs.

From the canonical repository, with its private native scratch mount and
test dependencies available, run the following with **fresh** output labels.
The [launcher](launch.py) checks the mount and host/guest reserves and
runs one isolated non-networked job at a time with 192 MiB, one CPU and
a wall-clock limit. It refuses to reuse a label. Use the test/tool Python
paths described in the preceding [cold probe checkpoint](../2026-12-03-cold-probe/REPORT.md).

```sh
p=research/checkpoints/2026-12-03-tx6-pci-ownership
python3 -B "$p/launch.py" repeat-a tx0-installed
python3 -B "$p/launch.py" repeat-b tx0-installed
python3 -B "$p/launch.py" refuse-desc tx0-failed --fault descriptor
s=.local/npu-build-scratch/native-c2/dec03-tx6-pci-ownership
PYTHONPATH=tools:tests:tests/npu:.local/npu-reset/python-lib python3 -B "$p/qualify.py" "$s/repeat-a" "$s/repeat-b" "$s/refuse-desc" "$s/new-evidence.json"
```

## Next boundary

Continue in the *same invocation* from the WM/WA/download queues through
ordinary RX and TXFREE-event storage and native NPU RX replenishment.
Then cross the real radio MCU command boundary, prepare the provider's TX
buffers, and execute the RRO initializer. Band-1 TX1 registration comes
**after** that initializer; band 2 shares TX1 on this NPU path. Do not
splice the earlier RX-only or 270-operation predecessor results into this
owner. Same-owner TXFREE/CLOSE, physical DMA drains, a current full FIT,
board cold boot and real Wi-Fi clients all remain open.
