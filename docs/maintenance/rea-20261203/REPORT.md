# REA 7 and Ghidra 12.2: verified WSL launcher

> **Host-layout update (2026-12-07):** The C-backed scratch distro (`W1700K-BuildScratch-20261021` / `/mnt/wsl/w1700k-native-c2`) was retired after migrating `host-tools/` (REA 7.0.0, Ghidra 12.2, JDK 25.0.5.1+2, Node 22.23.5) into `Ubuntu` on `D:` at `/home/captain/W1700KNPU/.local/npu-build-scratch/native-c2/host-tools/` and updating `~/.local/bin/rea` + shell `PATH`. See [reconcile-20261207/REPORT.md](../reconcile-20261207/REPORT.md). The historical 2026-12-03 provenance record and proof scripts in this directory remain preserved below.

The workstation's existing `~/.local/bin/rea` entry point now starts
[REA 7.0.0](https://github.com/morluto/rea/releases/tag/rea-agents-7.0.0)
with native Linux [Ghidra 12.2](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build),
Temurin 25.0.5.1+2 and Node 22.23.5. No already-running server or GUI
was restarted. The previous launcher is preserved at
`~/.local/share/rea-agents/6.4.0/rea-launcher`.

[Installed launcher](rea-wsl), [smoke driver](smoke.py),
[independent transcript checker](check_transcript.py), [terminal result](DEFAULT.json).
The Ghidra archive matched the published SHA-256 `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67`.
Standalone headless analysis imported and saved the harmless arithmetic ELF.
Two network-isolated MCP sessions, one through the exact installed default
launcher, decompiled `sum_of_inputs` to `return b + a;`. Both reported
Ghidra 12.2, agreed on the same file/evidence identity, and closed the
binary successfully. The default run took 88.155 seconds. The sampled ELF
was not executed. This demonstrates the toolchain, not NPU compatibility.

The toolchain remains on the C-backed ext4 scratch volume; nothing large
was copied to D:. Use the non-hidden `/mnt/wsl/w1700k-native-c2` mount
and a mode-0700 temp directory. Do not remove the active runtime or its
`rea-wsl-7.0.0-runtime` link as old scratch. A missing mount fails
explicitly instead of silently launching the old tool. The installation
manifest starts `66c860ea`; the installed script starts `f2e9a119`, and
the original launcher starts `da8fbc07`. Local transcripts remain private.
