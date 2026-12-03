# Checked RRO CLOSE on tx5

The change is in the Linux provider. The selected revision is
**r38721-merged-e5a5b349ed-tx5**, lock `ded86e7e`, Linux 6.18.64.
Neither the checked RV32 CODE/DATA pair nor the upstream, board, feed or
radio pins changed. [Original/corrected evidence](CLOSE.json).

## What failed

The provider created a retirement ticket before attempting CLOSE. The
journal correctly returned the same ticket on a duplicate, but the
provider treated that local duplicate as success regardless of what
happened on the wire. The real mt76 bridge on tx4 returned:

| Condition | First / second on tx4 | First / second on tx5 | Firmware state |
| --- | --- | --- | --- |
| Matching reply | 0 / 0 | 0 / 0 | Closing, one delivery |
| Error before doorbell | -5 / 0 | -5 / -5 | Still live, no delivery |
| Doorbell delivered, reply lost | -5 / 0 | -5 / -5 | Closing, one delivery |
| Stale reply after delivery | -71 / 0 | -71 / -71 | Closing, one delivery |
| Peer's boot identity changed | -71 / 0 | -71 / -71 | Firmware rejected the stale session; still live |
| Prior owner allocation error | 0 / 0 | -12 / -12 | Still live, no delivery |

Tx5 records the accepted control sequence only after the Linux client
correlates the complete reply. A local ticket without an acknowledgement
is insufficient. A previous error stays latched; nothing retransmits or
frees ownership. No-owner close remains idempotent. An incorrect endpoint,
missing provider or unchecked pair still returns the original guard errno.

## What executed

The [isolated rebuild](rebuild.py) used the retained kernel compiler, flags,
configuration and eight unchanged composite members. Rebuilding the
original provider reproduced the previous current composite byte-for-byte;
its module matched the predecessor after removing debug and build-ID
differences. The corrected module was relinked using the same modpost
inputs. This is a module test, not a new full kernel or flash image.

[The host replay](host_close.py) executed the linked AArch64 mt76, MT7996
and Airoha provider code. It drove four real Linux V2 calls and 17 cold
calls with modeled early replies. The selected MT7996 initializer
[recompiled under sanitizers](inputs.py) and reproduced all 16,668,520
trace bytes. Linux emitted and validated all 270 RRO requests; every host
journal agreed with the initializer. The activation replies are replayed
from a verified predecessor transcript, not newly executed firmware
activation. The [firmware endpoint](checkpoint_peer.py) checks all 270
full broker hashes, restores the final LIVE broker (139 enrolled extents,
129 publications), and executes **new CLOSE instructions** directly in
Linux-published tx4 CODE. The entire RRO component matches the verified
predecessor. The modeled mailbox hands the coherent buffer to the RV32
endpoint on the final sequence write; this does not rerun the outer raw
mailbox dispatcher, cold ring installation or hardware.

There are 23 cases per module: 13 bridge cases, and five each through the
two owned branches of the compiled MT7996 cleanup function. The CPU reset
owner splices pending records onto its held list and joins modeled work/RCU.
That is distinct from a provider journal CPU join or an engine drain.

## Held packet

The [held-device replay](held.py) starts at the real `mt7996_unregister_device`
entry with a pending 4,096-byte packet. The selected Linux IDR owns token
8194; its mapping and SKB come from real mt76/MT7996 transmit code, not a
fabricated token. The submit and teardown ARM machines share the *same*
live device, IDR nodes, cache, SKB, posted pages and rings via shared memory.
The blocked TXFREE worker and RRO broker execute in the **same RV32
machine**, initialized from a verified LIVE broker and explicit warm ring
fixtures.

With DMA held, the radio bypasses token sweeping and DMA cleanup. The
subsequent `mt76_free_device` calls `mt76_npu_deinit`, which closes through
the provider, unlinks it, waits for modeled RCU and releases the consumer
reference. In both the acknowledged and lost-reply runs the firmware
private/host rings were unchanged, the IDR still found the original
cache, the SKB and 4,096-byte mapping remained live, and there were zero
unmaps. IRQ handling, PCI register backing, kernel scheduling, reference
services and DMA hardware are models. No physical retirement, board boot,
recovery, image build or real-client acceptance is inferred.

## Repeat

From the canonical source, use `rebuild.py <fresh-C-backed-directory>`
under the checkpoint's `dec03-tx4-rro-close` scratch root. Then run
`compare_close.py <rebuild-directory> <empty-proof-directory>` inside an
offline bubblewrap namespace with the checkout and inputs read-only, a
writable temporary directory and only the proof directory bound writable.
Use Python 3 with the project tools, NPU tests and pinned Unicorn bindings
on `PYTHONPATH`. [Receipt checks](tx5_receipts.py) distinguish controller
delivery, host acknowledgement and physical retirement; ten altered
receipts must be rejected.

The broader ASan/UBSan host-C fixtures passed all 456 allocation/publication
cases and 6,150 reset transactions over three profiles, including their
four and three compiled negative controls. Local receipts are respectively
`host-matrix-a/candidate/result.json` and `typed-reset-a/candidate/result.json`
under the same scratch root. The two earlier raw profiles, failed tx4
world attempt and unadmitted directed activation B retain their original
identities. A complete cold-to-loaded tx5 world and physical drain
witnesses are still outstanding.

The full offline host suite passed **316 tests**. The independent tx5
source tree was fetched from the pinned local Git objects without network
access. Both cumulative patches replayed; 103 OpenWrt exports, five LuCI
exports, 31 component installations and all five feed heads matched.
`make defconfig` reproduced the locked board configuration byte-for-byte.
The feed index warned about three unavailable dependencies of an unselected
GStreamer package; neither that package nor those dependencies is selected.
The prepare log SHA-256 is
`4309022c3a2a435d11149ad1ecf85cc9ad116ca55d41aa80293e2508852e4b40`.
