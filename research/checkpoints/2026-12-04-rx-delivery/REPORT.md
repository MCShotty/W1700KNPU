# RX scheduler reconstruction and Linux receive handoff

The selected TX7 pair still carries the RX publication fences. This checkpoint
adds an **experimental**, independently built C implementation of its host RX
ring scheduler. The checked C loader accepts the paired candidate and it boots
eight emulated harts. The production source lock correctly refuses it.
There is no new release, FIT, device observation, or permission to flash.

## Which bytes ran

[schedule.c](../../../firmware/npu/rx-ring/schedule.c) covers the stock
500-byte routine at `0x8400f8be`. The candidate replaces just its first four
bytes with a jump to 308 bytes at `0x8405403c`. The remainder of CODE is
unchanged; in DATA only the embedded CODE digest changes. The original
slot writer at `0x8400f528` and both TX7 publication fences still execute.
The 32-byte scheduler frame, out-of-register ninth argument, per-lane stats,
low-30-bit address aliasing, refresh order, and observable rewind/restore on
congestion match. This comparison is for valid 0..511 host producer cursors,
not a guarantee about corrupt indices, reentrancy, or physical coherence.

| Input | SHA-256 |
| --- | --- |
| Candidate raw CODE | `c5ecd5244a7825b8058baa2c0054604440ec96f41ab94e06329871742f1596e0` |
| Candidate raw DATA | `a12d3169a3387dee709cbdcffcd4cbc4db7829b4684d9f7857ec7feb9c58d56a` |
| Linked candidate ELF | `5352a3176b7364bb56ee04ff59cef0430961d48b5e67542a5799ce0fcf8d9d07` |
| Unchanged selected lock | `fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105` |

[Loader and scheduler evidence](SCHEDULER.json): two independent RV32 links,
six exact-delta controls, real instrumented Linux C loader acceptance for
parent/candidate/repeat, rejection of both mixed pairs and a one-bit DATA
payload change before copying, MMIO, exposure or pinning. The 4,100 cases per
implementation trace the actual scheduler, with an ABI stub for its writer.
Eight extra cases distinguish the two lengths and the final bit. The oracle
independently decodes the jump, checks the candidate entry executes, and
rejects comparing the parent to itself. REA/Ghidra independently inspected the
hash-pinned final RV32 ELF; its decompilation is not the behavioral oracle.

[Cold reset](BOOT.json) starts from the candidate's actual C-copied CODE and
runtime-published DATA with no post-load ELF or synthetic plan/identity.
The exact pre-discovery version, six setup messages, invalid-address response,
three denied strict requests and seven worker traces match selected TX7. All
eight harts park; admission remains zero. This is not the full 339-command
joined owner run previously performed on **selected TX7**.

## What a packet does

[Primary FIFO and host](DELIVERY.json): 36 paired transactions at ring heads
37 and 511, across both lanes, zero/nonzero initial stack, immediate completion,
early DONE, persistently held ACTIVE/DONE and congestion. The actual FIFO
function starts at entry and calls the original descriptor writer, guarded
copy and source-ID free-list code. The DMA engine and semaphore grant are
models. On successful return: copy completed, extra/info stored, fence, owner
stored, fence, producer advanced, source ID returned. On held ACTIVE/DONE,
1,800 guest instructions expire with the source still queued and no
destination publication. This is a bounded negative, not device quiescence.

| Congestion origin | What actually happened |
| --- | --- |
| Primary FIFO, RX0 | Input remains owned on the first busy attempt. Freeing the lookahead before a second invocation delivers it once. |
| Primary FIFO, RX1 | The source is returned once with no destination copy. A later empty pass cannot deliver it. |
| Secondary staging FIFO, RX0 | Retry budget and lookahead decide the outcome. An exhausted retry pulses the index twice and returns the source without publishing a packet. |

[Secondary FIFO](STAGED.json): the primary call is at `0x8400a570`; the
staging first attempt and native retry are at `0x8400e6fa` and `0x8400e7da`.
Fourteen paired tests execute one staged-FIFO iteration from the decoded block
`0x8400e51e`, not from hardware ingress. The two caller sites pass different
total/current lengths (96/71) plus metadata from the source header; the
128-entry staging cursor and 512-entry host cursor wrap independently.
Hart 3 is linked to worker entry `0x8400e3fc` by the separate cold trace.
The hart-1 control reaches the actual guarded fault park before DMA launch,
index advance or source return. No READY flag or parked worker is changed.

The **unchanged** RV-produced 24-byte slot and 100-byte destination window then
feed the r7 native AArch64 poller. A valid 96-byte input is 32 bytes of
normal, header-translated MT7996 RXD and 64 bytes of Ethernet. Actual
`mt7996_mac_fill_rx`, the selected kernel's `skb_pull`, `mt76_rx`,
`mt76_rx_poll_complete`, `mt76_rx_complete` and `mt76_rx_convert`
execute. At the direct call to `ieee80211_rx_list(hw, NULL, skb, &list)` the
same skb has the exact 64 Ethernet bytes, `RX_FLAG_8023`, and 2412 MHz.
That is the **call boundary**, not mac80211 acceptance or a client receive.
Allocation, DMA synchronization and the consumer register are modeled
services. No Linux IRQ is injected; the test explicitly starts the poll.

Per implementation: 20 normal handoffs, 20 otherwise-identical stopped-PHY
drops, four bare-Ethernet controls (TXS branch; stop **before** its handler
processes a record), and 12 unowned-slot polls. Four additional paired marked
payloads differ only in their Ethernet payload bytes, with eight further
host trials: the alternative bytes reach mac80211; clearing only the owner
bit prevents every DMA/allocator/radio call.

## What remains open

[Register census](REGISTERS.json): all 16 literal `lui ...,0x1ec0d` encodings
in the original raw image match the 424-function Ghidra listing. TX7 adds a
read-only cold-ring snapshot root; the candidate adds one scheduler root.
Eleven old scheduler roots are still stored behind its replaced entry.
The listing has three external direct calls, all to the entry, not its
interior; 26 linked executable regions reveal no extra direct branch into
the old body. Indirect targets and unlisted original code are not ruled out.
Intraprocedurally resolved writes from these roots touch TX indices
`+0xac/+0xbc` and RX indices `+0x188/+0x198`, not status `+0x30`
or masks `+0x34/+0x38`. Unknown address sites and non-inlined calls are
retained in the receipt. The positive and dropped traces show an index
write does **not** imply a new host-owned packet. They do not identify the
physical producer-to-interrupt circuit or prove no software path can write it.

[Image preflight](FIT_INPUTS.json) reopened both independently produced
selected firmware APKs and extracted the exact CODE, DATA and manifest, then
extracted the selected r7 core APK and checked its installed module digest.
The linked radio module was checked; its archive identity is from the prior
reproducible receipt, not a reopened archive. The target build directory and
current FIT were absent; C: remained below the 40 GiB reserve. No world
build was launched, earlier image repacked, or device data accessed.

Next: trace nonliteral register/address paths and the upstream producer of the
secondary FIFO; separately qualify a real multi-descriptor Linux RX packet.
Require an independent producer-to-IRQ observation and generation-matched
DMA/TXFREE evidence before changing activation or retirement policy.

## Replay

From the canonical WSL checkout with its retained toolchain, private build
inputs and local Python dependencies:

```sh
export PYTHONPATH=tools:tests:tests/npu:.local/npu-reset/python-lib
D=research/checkpoints/2026-12-04-rx-delivery
python3 -B "$D/qualify.py"
python3 -B "$D/boot_candidate.py"
python3 -B -m unittest discover -s tests -p 'test_tx7_rx_delivery.py'
```

`qualify.py` checks five recorded results byte-for-byte by default.
`--export /run/user/$UID/w1700k-rx-ring-NAME` additionally exports only
the verified **unprovisioned**, experimental pair and its qualification into
a fresh private tmpfs directory; it never installs it. The sixth result,
`BOOT.json`, is checked in a separate read-only, network-isolated, no-swap
service. Host APK extractions and candidate ELF/loader runs are temporary.
The selected TX7 RAM rebuild separately matched all 23 ELFs and the original
60-case/eight-mutation C loader result. An earlier selected-a artifact has
matching raw bytes but a different `tools/npu_image.py` input and correctly
fails the repeat-build comparison; it must not stand in for selected-b.
The matching selected-b/ordered-d comparison passed all 25 image groups.
The portable suite passed 525 tests, including nine new RX receipt tests.

Seven completed direct OpenAI Responses API workers used `gpt-6.2-sol` at
`max` for source, register, frame, packaging and independent test reviews.
One other call stopped at its output limit and is not counted as completed.
The evidence and assertions above were built and executed locally.
