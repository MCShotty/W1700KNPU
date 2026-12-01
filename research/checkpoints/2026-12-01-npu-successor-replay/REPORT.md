# Successor Replay Recovery

The November successor attempt (`successor-frame-b`, invocation `3073e3e7`)
started in its own namespace. On December 1 its boot ID no longer matched
the guest, the unit was absent, and the registered C-backed scratch distro
was stopped. After verifying the registration, volume, filesystem UUID,
marker and directory identity, the two temporary bind mounts were restored.
No disk was formatted or compacted. The cause of the old shutdown is unknown.

The original first-profile transcript has 89 complete positive operations in
recipe order and 394 trailing bytes without a newline. There is no profile
summary, successful controller or terminal receipt. All 337 retained and
frozen input bindings match. The world verifier still refuses the old run.
Keep it for diagnosis; never concatenate it with another attempt.

## Dispatch

Use a new prepared name and its independently pinned plan. Launch
`tools/npu_successor_replay.py dispatch --name NAME --plan-sha256 PIN`
as the foreground command of a hidden Windows `wsl.exe` process. The Linux
client calls `systemd-run --user --wait`. It checks the mount, fresh paths
and inactive unit; the service verifies the client's boot, PID, start ticks
and command line. The client exits when the bounded service exits and
records whether it observed matching start and terminal evidence.

Microsoft [documents the WSL systemd lifetime](https://devblogs.microsoft.com/commandline/systemd-support-is-now-available-in-wsl/):
a service alone does not keep a WSL instance alive. A waiting WSL client
addresses that case; it neither prevents a host reboot nor qualifies a replay.
The full from-reset recipe, 400 MiB limit, no swap, 2 GiB reserve and independent
terminal verification remain required. [Exact interrupted evidence](EVIDENCE.json).
