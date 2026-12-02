# Current kernel and firmware replay checkpoints

For UBI2 `2cca8e91`, [kernel C](KERNEL-START.json) started with a genuinely
empty Kbuild output. It uses the active linked worktree for source and the
registered scratch volume for output. The original checkout remains pinned
for the three older firmware replays. The shared toolchain and support scripts
are hash-checked; the compiler sees its source read-only, with networking
disabled. It does not borrow old object files.

The first two launches stopped before creating an output directory: their
aggregate memory admission failed. Kernel C uses one compiler job, a smaller
1,408 MiB limit, no swap and the original 2 GiB reserve after accounting
for all four workers. Both backing volumes retain their disk margins. Do
not restart a live worker. Check its actual service state, its inputs and
a terminal result or failure. The driver object receipt is not terminal.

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

## Earlier raw runs

[All three producer-bound RV32 profiles](RAW-FIRST-RESET.json) passed full
caller initialization and the first 128-session reset checkpoint. An independent
C-oracle reconstruction verified 654, 654 and 652 caller RPCs respectively and
20 full-pool comparisons each. They execute the earlier checked firmware
under emulation; MCU completion is modeled. Do not transfer the results
to the current source lock or treat them as physical retirement evidence.

The current public firmware feature comparison is separate:
[actual UBI2 ECN control and queue behavior](../2026-12-03-rv32-ecn/REPORT.md).
