# Paired NPU Startup And The TX6p3 RRO Credit Fix

This follows the [hardware-start checkpoint](../2026-12-04-npu-hw-start/REPORT.md)
on the same tx6p2 modules, image pair and source lock. The tx6p3 package
comparison below changes only the radio driver behavior. Neither advances
the original PCI probe through the radio MCU or establishes physical readiness.
All observations here are offline.

## Original RV32 Execution

A fresh run reproduced all 334 prior request/reply exchanges. The original
RV32 interrupt handler acknowledged 335 and 336, setting the two RRO data
indices to 1,535 and 1,023. The next command actually wrote and read back all
five remaining credit words. Its owner reached nine of nine effects with
no fault; the service's 25-minute deadline arrived before its mailbox
response. Completion of those stores is stronger than a predicted recipe
and weaker than a returned host call.

| Ring | BAR offset of CPU index | Before | After |
| --- | ---: | ---: | ---: |
| RRO band 0 | 0xd4588 | 0 | 1535 |
| RRO band 2 | 0xd8568 | 0 | 1023 |
| MSDU page band 0 | 0xd45a8 | 0 | 255 |
| MSDU page band 1 | 0xd45b8 | 0 | 511 |
| MSDU page band 2 | 0xd45c8 | 0 | 1023 |
| RRO indication | 0xa048 | 0 | 1535 |
| TXFREE event | 0xd4598 | 511 | 511 |

Each store came from the selected, relocated firmware store block, under
its active mailbox lease, and was read back by the publication path.
The emulator's MMIO callback can report the translation-block entry,
not the exact store PC. The verifier checks the block's sixteen stack
loads and fence against the matched ELF before attributing its unique
credit store. [Native evidence](NATIVE.json).

The event ring is different: Linux had already posted 511 slots. The
firmware store there did not post another Linux page or return an skb.
The six other CPU indices are initial firmware credit on firmware
descriptor memory; the selected Linux host still retains separate
descriptor buffers for those six queues.

## Scan Cost

Request 334 performed 14 complete table checks; 335 performed 40 and
336 performed 41. The original word reader was called 293,972, 839,934
and 860,933 times respectively. These include individual metadata reads
outside full 20,998-word scans. The native result was not a stuck IRQ.

The optional comparison profile executes the exact inner C comparison
over fresh copies of eleven ordinary guest RAM regions for every scan.
It takes no hardware actions and caches no successful result. The actual
RV32 owner checks both before and after the loop still execute. The first
scan of each command executes the original 20,998 calls; unrecognized
inputs or mismatches fall back to the original RV32 loop. Tests change
each region after a successful comparison and verify that the native
loop rejects the altered contents. The profile is not an all-instruction
RV32 trace. The original mailbox, PCI registers, runtime owner stores,
IRQ state and Linux return are never set by the comparison helper.

For the optional INODE geometry optimization the copied source predicate
operates on the current 116-byte geometry plan and enrolled count. It
reads no readiness register. The first eligible result is checked against
the native predicate; invalid geometry always follows its native path.
The reference sweep retains the native geometry code. An isolated kernel
control also ran the selected IDR allocator with the driver's atomic
allocation flags and range: it allocated three radix nodes, returned
8192 and looked up the original pointer. That control is not packet TX.

## Complete Startup And Pending TX

The [joined comparison run](COMPOSITE.json) reproduced all 336 acknowledged
wire exchanges in the full-instruction reference and all seven original
register effects. With the source-derived RAM and geometry comparisons
enabled, commands 337, 338 and 339 also returned. The original INODE
owner committed and published 1,030 effects, then six more, without
an owner fault. The ARM64 `mt7996_npu_hw_init` returned zero after
38 setup requests, enabled IRQs 70/71 and refused duplicate init with
`-EBUSY` and no additional mailbox request. No radio MCU command ran.
Runtime was 38 minutes, 16 seconds; these are not device timings.

Fresh copy-on-write branches from that programmed state separately
observed the unmodified RRO allocator and submitted one 96-byte
synthetic Ethernet frame on band-1 TX1. The selected Linux IDR allocated
token 8192. Both CPUs could read the same 208-byte submission descriptor
and the firmware alias matched the payload. The TX1 producer reached 1,
the consumer remained 0 and the eight worker acknowledgements remained
parked. This was a host handoff, not a radio or network transmission.
The 512 TXDONE pool IDs initialized earlier did not retire the skb.

The checked provider rejected the original Linux STOP (selector 4, API
24) with `-EINVAL` before sending anything. With that actual token
outstanding, the selected firmware returned true for workers parked and
false for reclaimable, prepare, release and arm. No drain was supplied.
Both descriptor aliases and the Linux IDR owner remained intact.
An isolated provider comparison also separates checked 4 (local error),
checked 2/7 (cold transport entry) and unmarked 4 (legacy transport).

The [linked activation inventory](ACTIVATION.json) disassembles the final
patched stock prefix and 24 added executable regions. It finds 22 statically
resolved branches/calls to barrier poll, 21 to refreshed and three to
reclaimable. None resolves to record-drain, prepare, release or arm. No
installed hook targets those four entries, and neither CODE nor DATA
contains their literal 32-bit addresses. This does not exclude computed
indirect transfers, external firmware, or hardware-side state changes.
There is no qualified producer of the five drain witnesses in this run.
An activation implementation needs those producers, not a change from
false to true in the barrier or a synthetic completion for token 8192.

## Why Linux Had To Change

The existing radio driver unconditionally took its generic refill path for
six V3 RRO queues. A controlled execution of the selected Linux module
replayed the first 23 PCI transactions, then supplied the first observed
firmware base and index as explicit inputs. A single available page was
enough: the original ARM64 code allocated an RX token, wrote a Linux shadow
descriptor, changed the *radio* index from 1,535 to 1, and enabled polling.
The separate unit sentinel for the native table did not change. This
[isolated r4 replay](REFILL.json) is not itself a second NPU startup.

The completed paired trial then reproduced that same 1,535-to-1 index
write with the *actual* programmed ring and the TX token still pending.
The guest NPU descriptor table stayed byte-identical; only the separate
Linux descriptor acquired a page and RX token. On the same owner, the
exact relocated r5 callee returned zero, performed one NPU admission
check, preserved the six credits (1,535/1,023/255/511/1,023/1,535),
and issued no generic refill or BAR write. The parent state was hashed
before and after each branch. This is a comparison of the selected
callee on the tx6p2 parent, not a cold initialization of the whole r5 stack.

In tx6p3, only a checked MT7996 V3 owner with a running, nonclosing,
error-free NPU, a retained RRO owner, and prepared and claimed TX buffers
skips these six shadow refills. Unmarked and other-RRO-mode devices still
enter the old path. A conflicting active WED is rejected in source; a
WED-enabled kernel was not exercised. The [selected r5 module cases](RADIO_FIX.json)
retain both host NPU RX NAPIs, issue no BAR store and allocate no shadow page.
Missing provider, missing leases, IRQ error and closing are separate cases.

Only `mt7996/dma.o` changed amongst the 14 radio module inputs. Two
builds produced the same r5 radio module and unsigned APK. The adjacent
core/connac module contents and kernel dependencies stayed the same.
The [tx6p3 export and package receipt](TX6P3.json) includes 119 OpenWrt
paths, five LuCI paths, 31 component installs, five feeds and the exact
defconfig. No full tx6p3 image was built, installed or tested on hardware.
The NPU CODE/DATA pair and kernel ABI are unchanged.

## Reproduction

Use the verified private scratch mount and the local ELF/Unicorn Python
runtime. `build_scan.py` checks the selected source, compiles in two clean
directories and compares the artifacts. The ordinary `packet` profile in
the preceding checkpoint executes the original RV32 comparisons. Its
`packet-scan` profile accepts only the pinned helper and radio/kernel
inputs. `launch.py run LABEL --single-extended` can admit one such trial
with a one-hour outer limit, one low-priority core, 192 MiB and no swap.
The default remains 25 minutes. All private plans, binaries and traces
remain local. `audit_tail.py` validates the reconstructed wire, native
effects, independent build identities and public receipts.

`refill_control.py` compares the r4 callee to the separately rebuilt r5
module; `link_guard.py` verifies the r5 function bytes used for the
side-by-side branch. `activation_edges.py` audits GNU-resolved transfers,
direct hook targets and embedded literal addresses. The native,
composite and activation receipts regenerated byte-for-byte; all 489
repository host regressions passed. No private firmware, memory dump,
credential, or hardware-specific backup is part of this checkpoint.
