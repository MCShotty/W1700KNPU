# Current W1700K NPU module producer

Source lock `ebdfa448`, UBI2 `c3f6c66f`, official source through
`5b668056`, Linux 6.18.64. [Initial kernel, firmware and boot receipts](START.json).

## Cold kernel and package ABI

`build_kernel.py` starts from the native OpenWrt config seed in an empty
output directory. The reviewed original inventory plus the exact provider,
clock, version-label and empty-stamp changes determines the expected hashes
of every input. The build compares both before and after, including the
cross-toolchain. Run `refresh-kernel-a` has input pin `b39f2caa`. The
start receipt is not a terminal kernel or radio link. The subsequent
[terminal kernel receipt](KERNEL.json) binds all five rehashed outputs:
vmlinux, 8,582 named exports, modules.order and the NPU and Ethernet
modules. It took 1 h 43 min. No radio link or world is claimed for this lock.

An independent invocation of the current target's actual
`Kernel/Configure/Default` generated the ARM64 UAPI headers and APK kernel
ABI `5885329a92085617fefd000dd7650e1e`. Without that file the native
package metadata incorrectly says `kernel=6.18.64~unknown-r1`.
This is an issue with packaging standalone linked modules; a world build
normally generates its own ABI file. The ABI tag is not the ELF vermagic.

## Checked firmware

OpenWrt's normal unsigned APK target built
`airoha-en7581-mt7996-npu-firmware-20261124-r4.apk` for
`aarch64_cortex-a53` (185,899 bytes; SHA-256 `080df967...`). Three
independent invocations produced the same archive. Extracted CODE, DATA
and manifest matched all three pins. A native pack attempt with missing
DATA failed at that file and produced no archive. No install script ran.

## Raw boot

The refreshed provider's real loader C passed 60 cases under ASan/UBSan
and rejected eight incorrect implementations. The harness now includes the
actual retained-queue definitions from the matching prepared offload header.
Its modeled allocation, OF, RNG and I/O services are not physical hardware.

Using the copied CODE and published DATA without overwriting their plan
or identity slots, the RV32 emulator executed reset, six bootstrap steps
and parked **eight harts**. The native observer retained the original
instruction and wall limits. The Python-only attempt timed out; it is
not a pass. The old synthetic mailbox address was rejected.

The published five fixed spans agree with the current board DTB. A fresh
16 MiB pool starting at the published mailbox address is a *modeled*
legal placement, not a measurement. Eight page-backed mailboxes, the RX
event ring and six TX buffers completed 17 cold frames. RRO OPEN then
matched all 30,356 bytes of the independent C journal and the broker state.
This is not the three-profile full replay, DMA retirement or a router boot.

The legacy RRO fixture's physical 0x88000000 overlaps the board's QDMA0
reservation [0x87000000, 0x89000000). Its protocol checks are not proof
of usable board memory. The DT gate now checks every enabled static
carveout and the FDT reserve map before accepting a candidate. The modeled
0x83000000 pool clears them. Extended ENROLL attempts did not qualify:
one failed to compile its oracle and another hit the boot helper timeout.
The scoped RPC observer now accepts the published mailbox; all 81 native
observer tests passed under UBSan after a 256 MiB run exhausted its limit.
This is an observer test, not a completed enrollment.

## Dependencies

The eight principal NPU/radio modules are not a self-contained install.
`npu_module_closure.py` follows actual non-kernel symbol providers through
the modules.order rosters, checks exports in the ELF and vmlinux, and
compares direct edges with each module's own dependency metadata. Runtime
crypto and wireless firmware are selected by OpenWrt, not necessarily by
ELF imports. The package test also checks the six upstream MT7996 firmware
files, including generic fallback EEPROM blobs; no device-specific
calibration is used. A rehearsal with the *older* raw ELFs exercised 38
kmod packages and the host dry resolver; it does not qualify the new link.

Use `build_radio.py` with the independent kernel input and terminal result
pins; `--verify` re-reads the linked outputs. `kmod_packages.py` uses the
native package rules and actual kernel ABI, with real verified compile
receipts in place of package-build stamps. `verify_deployment.py` extracts
the archives again and runs the host resolver in show-only mode. These
tools do not install or load modules. The world, selected FIT and physical
board/client tests remain separate.
