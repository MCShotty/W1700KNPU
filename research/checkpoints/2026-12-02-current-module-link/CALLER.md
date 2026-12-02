# Actual MT7996 caller order on the checked W1700K

Lock `aafd8d59`, Linux 6.18.64, official OpenWrt `9fdf81de`.
[Input pins and observed checks](CALLER.json).
[Kernel admission, native firmware APK and RRO enrollment](SYNCED.md).

## Which order the driver uses

The retained batch workload enrolls the whole RRO set before publishing.
The current unmodified `mt7996_wed_rro_init` instead allocates an element,
initializes its 64 KiB descriptor backing on the CPU, and calls PUBLISH
before allocating the next element. It publishes the separate 8 KiB session
table last. These are different intermediate ownership states.

The source-bound C test compiles that initializer and its allocation helper
with the matching mt76 header declarations and the production RRO lifetime
core and wire codec. Its Linux services, allocation addresses, provider
bridge and hardware register calls are modeled. It captures both complete
request/journal records and the descriptor bytes the caller actually wrote.
All 18 injected open, worker, allocation and publication failures returned
before hardware initialization. Profile 2 is WED compatibility coverage,
not evidence that the checked board activated WED.

| Profile | Complete host initialization | First real PUBLISH | Raw prefix independently verified |
| --- | ---: | --- | --- |
| V3 | 270 frames | sequence 26, 3 extents mapped | through sequence 27 and the fourth allocation |
| V3.1 | 270 frames | sequence 24, 1 extent mapped | through sequence 25 and the second allocation |
| V3.1 + WED model | 268 frames | sequence 24, 1 extent mapped | through sequence 25 and the second allocation |

Each raw prefix started from the current provider's published firmware,
parked eight harts and drove 17 cold frames. No future extent was mapped in
advance. The guest performed the table update and 24,576 writes and 24,576
reads on the first CPU-initialized extent. The independent verifier checked
all six sparse-pool snapshots and rejected reordered frames, wrong CPU
prefill, an altered access count and a false memory digest. One boot timed
out before profile 1. Moving the RPC-only block observer after boot retained
the original instruction checks, exact-block RPC checks and wall-time limits.

At activation, the compiled-caller and batch C oracles converge on the
same **entire journal, request and serial** on all three profiles. The
fresh host reference runs both reset generations and CLOSE: 6,421 / 6,421 /
6,419 positive calls. It is not a completed three-profile firmware replay.
`full_caller_replay.py` requires a separately pinned module/Wi-Fi producer
before attempting that positive sequence on the guest; MCU results remain
modeled. A held CLOSE is not a physical retirement witness.

The V3 raw peer subsequently completed all 270 initialization operations:
one OPEN, 139 ENROLLs, 129 PUBLISHes and one modeled hardware gate. An
independent verifier recomputed the C trace and 19 complete pool snapshots
through sequence 291. [Terminal evidence](ACTIVATION.json) is for this
predecessor lock only, not a full reset profile or the newer carrier.

## Interrupted kernel and pilot

WSL changed boot IDs. All three original transient units disappeared.
The batch pilot had no terminal receipt. Fresh C readback verified exactly
77 publications through sequence 238, not all 129. The original kernel
log ended with zero bytes; nine objects were empty and at least one
nonempty ELF was truncated. An inactive missing unit is not a success.

The interrupted kernel output was preserved in a separate directory.
Recovery `sync-9fdf-kernel-recovery-a` rechecked the original four source
inventories. It admitted 973 ARM64 objects only after checking the same
Kbuild command and full section contents against the independently completed
parent, with a narrow exception for reviewed DWARF path strings and their
references. It excluded the latest three minutes, invalid or unverified
objects, and all aggregate archives and final links. Kbuild decides whether
even an admitted object must rebuild. Original input: `228168b7`;
recovery receipt: `f714d436`. The admission alone is not a terminal link.

The recovery subsequently finished. [Terminal kernel receipt](KERNEL-RECOVERED.json)
`a5a0a2aa` verified 8,582 exports and all five output hashes, including the
two in-tree Airoha modules. The canonical checkout did not advance until
that run completed; this remains a kernel built with `aafd8d59`.

## Wi-Fi package

The native `wifi-scripts-1.0-r5.apk` originally carried 31 incorrect
directory/file modes, including 14 group-writable files such as
`/sbin/wifi`. The install rule preserves source modes. Thirty-three
generated checkout inputs were corrected after checking their bytes,
ownership and Git/overlay modes. No tracked upstream source was rewritten.
Normal Make preparation, build and packaging under both 0002 and 0077 now
produce the same APK `cbcd5914`. Its 34 payloads, including 20 project
files, were independently extracted and checked for bytes and mode; archive
metadata also records root ownership. The module producer now requires this
APK rather than counting Wi-Fi configuration selection as installation.
The hostapd binary, full rootfs, selected FIT and real clients are separate.
