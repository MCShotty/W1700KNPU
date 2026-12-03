# Paired PCI Startup And NPU Staging

Selected source: `r38728-merged-3e2654d3e6-tx6p2`, Linux 6.18.64,
mt76 core r4, lock `644bab4d`. No production payload or driver change.
The board stayed disconnected. [Machine-readable evidence](EVIDENCE.json).

## What The September Board Adds

The [flash-matched September modules and four generic radio files](../2026-12-04-radio-ready-unwind/REPORT.md)
are the historical reference. The primary PCI function was `14c3:7990`.
The companion `14c3:7991` negotiated **5.0 GT/s x1**; the capture describes
8.0 GT/s x2 as its capability, not its negotiated link. The companion
driver enabled its device before the primary. The primary logged WM, DSP,
WA and later legacy NPU version `0.1111`. The older PHY registered. No
capture records the companion recognition register, radio command packets,
or numeric ready sample. Enabling the supplier does not prove the primary
matched it. Only allowlisted observations, not the private capture, are published.

## Old Versus Current

The [differential harness](compare_vm.py) links the actual mt7996e, mt76
and connac modules separately for each cohort. Each uses its native PCI
and MMIO probe. For the MCU comparison only, a separate caller runs
the native file selectors, parsers and senders with checked files, a
recording transport and modeled control replies. A second pass runs
each module's actual packet serializer with identical zeroed skb
headroom. No radio file is executed or decrypted. Three topologies
are compared independently for both cohorts:

| PCI condition | Native outcome before upload |
| --- | --- |
| No companion enumerated | One driver-ownership handshake |
| Companion probe succeeds, recognition does not match | One handshake; supplier not selected |
| Companion probe succeeds and recognition matches | Two handshakes; current driver also takes a managed supplier link and rereads recognition |

All six runs produce the same **867 transport records and 867 serialized
packets** in order: 842 scatter packets and 25 control packets. The
controls cover 19 region requests (one ROM, 18 RAM), three starts, patch
finish and semaphore acquire/release. Start `(address, option)` pairs
are WM `(0x916400, 1)`, DSP `(0, 8)`, WA `(0, 4)`. This compares bytes
and packet order, not merely filenames or command counts.

For both drivers, the selected `mt7996_rr` and `mt76_mmio_rr` read the
same primary BAR offset `0xe00f0`. Pairing adds the band-1 ownership
handshake at `0xe0020`; it does not redirect the ready poll to the
companion BAR. No run supplies ready state 7. Each sees one successful
download-state read and then 101 unsuccessful ready reads.

## Current PCI Owner

The [joined run](paired.py) is distinct from that isolated comparison.
It starts the selected NPU from reset, executes the compiled provider
callback installation, probes the companion, then continues the original
primary PCI call through all 16 queue allocations, the full firmware
transfer, ready timeout and cleanup. All 867 actual raw-queue submissions
match the older serializer. All 842 scatter payloads and 21 RAM controls
also agree with the preceding single-function DMA descriptor witness.
Radio replies, recognition mirroring and
consumer progress remain modeled; the NPU exchanges and driver code run.

Band 0 is routed to PCIe1 (`HOST_CONFIG=0x100001`); RX ring 3 selects
the alternate interrupt and the native AXI outstanding setting is 20.
Four requested Wi-Fi queue register offsets differ from the single-function
run: TX0 `0xd4450 -> 0xd8450`, band-2 RX `0xd4550 -> 0xd8550`, band-2
RRO `0xd4560 -> 0xd8560` and band-2 TXFREE `0xd4570 -> 0xd8570`.
These are register windows, not four new coherent allocations. The
published NPU windows and live backing checks still pass. PCI returns
`-EIO`, releases four IRQ handlers and two vector allocations, and
refuses **each** retained PCI identity with `-EBUSY` before enable.
No physical completion or current radio readiness follows from this run.

## Independent NPU Caller

On a **different fresh reset**, [the NPU workload](staging.py) stops the
original paired PCI frame at entry to `mt7996_mcu_init`. The native queue
constructors have already installed 16 queues and issued 23 NPU exchanges.
A separate stack invokes the selected NPU interfaces; it neither returns
success to that PCI frame nor executes a radio command.

* The native prepare call allocated and enrolled six coherent TX buffers:
  two 128 KiB and four 256 KiB. A repeat returned `-EBUSY` without another
  allocation or command.
* The checked V3 RRO OPEN and the first three ENROLL exchanges completed:
  two BA extents and element 0, each 64 KiB. The test caller used the
  selected driver's normal data-initialization loop on the allocated element.
  It invoked the production publication API for ordinal 0.
* On the checked RV32 firmware, the publication stored the table pointer,
  read it back, cleared 16,384 words, wrote 8,192 signature bytes, read
  all 8,192 signatures and 16,384 words back, then reread the table
  pointer. All **49,155** effects were checked in order on the enrolled
  backing. The caller received the correlated reply (36 total mailbox
  exchanges). OPEN's 15 protected mailbox, TX and RX-event spans match the
  actual allocations. The complete 30,356-byte host and firmware journals match:
  phase BUILDING, three allocated, one confirmed. No hardware exposure,
  CPU-join or physical-drain credit.

The emulator runs the actual RV callback, not a fill or an ACK supplied by
Python. Only during that callback, hash-checked executable ranges and bounded
memory observers replace the two boot-oriented instruction observers.
The registers, real caller return, native effects and mailbox completion
are checked. Earlier attempts that stopped in those observers are not
publication evidence. The original PCI PC and stack were unchanged.

The model used 493 of 4,096 coherent pages. The established no-free,
aligned first-fit allocator reproduces the observed addresses; projecting
the remaining 136 V3 extents gives 2,655 pages total, with a 2,656-page
high-water mark. That is an accounting result, not 136 successful future
allocations. The next element is ordinal 1 (allocation slot 3). Completing
the remaining 128 publications, hardware activation, in-flight TX/TXFREE
and CLOSE on the current owner remains work. A real current ready signal,
full FIT, physical boot, DMA retirement and Wi-Fi clients remain unverified.

## Reproduction

Use the canonical WSL checkout, its verified scratch mount and the locally
retained September SquashFS. New labels create new directories. Run these
jobs serially; the two differential runs must be independently produced
and byte-identical. A diagnostic transcript cannot qualify either NPU run.

```sh
p=research/checkpoints/2026-12-04-radio-start-compare
a=.local/maintenance-disk-20261204/radio-start-compare
python3 -B "$p/compare_runs.py" compare-one
python3 -B "$p/compare_runs.py" compare-two
python3 -B "$p/launch_pair.py" check-pair
python3 -B "$p/launch_pair.py" check-stage --stage
python3 -B "$p/qualify.py" "$a/compare-one/proof/records.json" \
  "$a/compare-two/proof/records.json" /tmp/w1700k-paired-proof.json \
  --pair check-pair --stage check-stage
```

The direct API implementation worker supplied the ordered-trace comparator
and independent field, tail, duplicate and malformed-record tests. The
reviewed comparator uses exact built-in data types. It does not decide
hardware readiness or replace the native evidence.

The retained inputs use labels `frozen-one`, `frozen-two`, `paired-b` and
`stage-e`. Both comparison records hash to `80e3ecec`; the two fresh paired
PCI results hash to `524efe27`. The staged Linux/RV journal hashes to
`2e358ce4`. All 452 host regression tests passed.
