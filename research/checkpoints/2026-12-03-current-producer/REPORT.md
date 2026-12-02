# Current kernel and firmware replay checkpoints

For UBI2 `2cca8e91`, [kernel C](KERNEL-START.json) started with a genuinely
empty Kbuild output. It uses the active linked worktree for source and the
registered scratch volume for output. The original checkout stayed pinned
until the three older firmware replays completed. The shared toolchain and support scripts
are hash-checked; the compiler sees its source read-only, with networking
disabled. It does not borrow old object files.

The first two launches stopped before creating an output directory: their
aggregate memory admission failed. Kernel C uses one compiler job, a smaller
1,408 MiB limit, no swap and the original 2 GiB reserve after accounting
for all four workers. Both backing volumes retain their disk margins. Do
not restart a live worker. Check its actual service state, its inputs and
a terminal result or failure. The driver object receipt is not terminal.

Kernel C subsequently finished. Its [terminal receipt](KERNEL-TERMINAL.json)
`c68f9d9e` was independently reproduced, including its build input manifest,
all fresh source inventories, the five output hashes and 8,582 exported symbols.
Both Airoha modules report `6.18.64 SMP mod_unload aarch64`. The matching
radio A was admitted with wireless input `17fa2bb4`; that input is not a
terminal wireless result. The one-time kernel holder was removed after verification.

Radio A subsequently finished (`2efb9ff9`), followed by the native package
producer (`a068d6a4`). The [independent final readback](../2026-12-03-selected-world/PREVIOUS-PRODUCER.json)
checked both and opened all 38 kmod APKs, containing 39 modules.

## What compiled

Kbuild compiled nine NPU translation units and the three selected Ethernet
units, then linked the two AArch64 composite objects. The NPU object contains
the checked queue allocator and RRO reset functions. The Ethernet object
contains the PPE functions. An [independent object comparison](compare_objects.py)
checked the complete sections, symbol relocations and debug-stripped bytes,
not just selected function names:

| Object | Compared ELF sections | Checked debug relocations | Result |
| --- | ---: | ---: | --- |
| `airoha_npu.o` | 42 | 4,211 | All non-debug bytes identical to the pinned predecessor. |
| `airoha-eth.o` | 45 | 13,974 | All non-debug bytes identical to the pinned predecessor. |

Before stripping, only `.debug_line_str` and relocations for debug info and
line tables differ. Build/source directory names and pooled string order
changed. Every resolved debug relocation still names the same source string
after normalizing the two exact directories. OpenWrt's cross-objcopy also
produced byte-identical files. These are freshly built composite objects,
not installed modules or a new `vmlinux`/world/FIT.

The [current radio preflight](RADIO-PREFLIGHT.json) reconstructed the
patched Git tree in a temporary index and checked 456 package inputs.
The [radio build](radio_native.py) refused to start against the partial
kernel and created no output directory. After a verified terminal result,
run it with `--kernel current-2cca-kernel-c`, the published
`--kernel-input`, the actual `--kernel-result` hash, and a new
`--name` under the same bounded worker policy. Do not pass the object
receipt in place of the kernel result.

## Checked firmware package

The [current builder](reassemble_pair.py) selected the same 274 project
source files, two official raw inputs and 21 pinned component ELFs. It
recomputed the layout and 168 hooks, assembled 50 sections, and reproduced
the full 1,099,244-byte CODE and 25,728-byte DATA. The component ELFs were
not freshly compiled. The carrier pair and both mixed pairs were rejected.
The [current native package recipe](firmware_apk.py) consumed these
reassembled files, producing APK `080df967` byte-for-byte. Extraction
verified both payloads, manifest, owner and modes. Removing checked DATA
blocked packaging even with the carrier fallback present in source.
[Pins and independent readback](CHECKED-PAIR.json). This qualifies the
firmware package, not publication by a running device or a complete image.

Separately, [a clean compile](fresh_pair.py) used the current worktree
read-only at stable logical paths in a private mount namespace. The
historical output directory was absent inside the build; its original
files and the older workers' source lock remained untouched outside it.
The newly created 21 component ELFs, two host fixtures, CODE, DATA and
manifest were all byte-identical. A second native APK built directly
from these freshly compiled files again produced `080df967`, with an
independent extraction and a missing-DATA denial. [Clean run and APK evidence](FRESH-RV32.json).

## Wi-Fi support packages

The current native [Wi-Fi scripts](wifi_current.py) APK `cbcd5914` reproduced
byte-for-byte, including all 34 selected files, 20 project paths and their
root ownership and modes. [hostapd-common](hostapd_support.py)
`2026.08.07~831364bf-r10` produced APK `21e1d10a`. Its four actual
support files match the source and the non-OC release rootfs. An absent
ACL file blocked packaging; the on-target post-install hook was checked
as archive data, never executed. The external receipt covers a script-only
install, not a `wpad-openssl` compilation. [Both package receipts](WIFI-READBACK.json).

The [current native userspace build](userspace_current.py) also reproduced
the complete `iw`, `libnl-tiny1`, `wireless-regdb`, `libc` and `libgcc1`
APKs. Independently stripping the newly built AArch64 `iw` and libnl
reproduced their packaged binaries. The compiled regulatory database
matched the archive. A network-disabled APK solver resolved seven packages
and rejected separately omitted libnl and libgcc. It installed nothing.

## Distribution ABI

OpenWrt's real target configure and UAPI install produced package ABI
`5885329a92085617fefd000dd7650e1e`. Independent filtering of the actual
configuration gave the same value. All 1,057 installed public-header entries
match the predecessor inventory, including ownership and mode. The first
attempt exhausted its 48 MiB cap. A lightweight shell let the second finish
the native command, but postflight rejected 1,003 group-writable files and
54 group-writable directories. Setting the native launcher's umask explicitly
to `022` fixed the third build without raising the cap or modifying its
predecessors. [Native receipt and failure accounting](ABI-AUDIT.json).

The [selected input set](NATIVE-INPUTS.json) was [independently re-extracted](PACKAGE-READBACK.json)
by [the packager](seal_current.py). It opened all eight real APKs, checked
the clean RV32 pair and package ABI, and repeated the seven-package solver
test. This qualifies neither a running Wi-Fi stack nor a kernel module.
Its package mode also requires the newly built kernel and radio terminal
receipts. Small packagers serialize on a private scratch lock.

## Earlier raw runs

[All three producer-bound RV32 profiles](RAW-FIRST-RESET.json) passed full
caller initialization and the first 128-session reset checkpoint. An independent
C-oracle reconstruction verified 654, 654 and 652 caller RPCs respectively and
20 full-pool comparisons each. They execute the earlier checked firmware
under emulation; MCU completion is modeled. Do not transfer the results
to the current source lock or treat them as physical retirement evidence.

The later [generation-one frontier](RAW-GENERATION-ONE.json) passed on all
three: all 1,025 session IDs, 3,345/3,345/3,343 caller RPCs including
initialization and 28 complete-pool comparisons per profile. The separate
verification reconstructed all preceding rows and checkpoints, not just
the last digest. Generation two and the final held CLOSE were not complete
at that frontier.

For the terminal postflight, [raw_matrix.py](raw_matrix.py) invokes the
pinned independent verifier in the original worker checkout. Pass
`--profile 0|1|2` and one actual terminal result SHA to qualify just
that profile, or the three terminal SHAs in profile order to qualify
the batch. It refuses a host-only reference, partial marker, duplicate
profile or missing result. It never restarts the guest.

[V3 subsequently finished](RAW-V3-TERMINAL.json): 6,421 independently
verified RPCs and 38 full-pool comparisons through both reset generations
and the final held CLOSE. Its service and one-time Windows holder exited
successfully. This proves one complete emulated profile, not physical DMA
retirement or coverage of another lock.

All three [terminal readbacks](RAW-MATRIX.json) subsequently passed in the
original checkout: 6,421/6,421/6,419 RPCs, 38 complete pool comparisons
per profile, both 1,025-session generations and the final held CLOSE.
This is a completed positive workload for producer `9e0eb8d7` on lock
`82d3f929`. MCU completion remained modeled. To repeat the comparison
after the normal checkout moves, use [historical_readback.py](historical_readback.py)
with the same pins. It exposes three historical Git blobs in a private
read-only filesystem view; its temporary oracle cannot modify existing
evidence. The direct and private V3.1 readbacks were byte-identical.

The current public firmware feature comparison is separate:
[actual UBI2 ECN control and queue behavior](../2026-12-03-rv32-ecn/REPORT.md).
