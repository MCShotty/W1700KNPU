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

## Fresh replay C

The new capsule starts from commit `a36dae4e`, active lock `e4ac1fd7`,
contract `74879585` and four-module producer `659a9626`. It binds 330
qualified runtime files and seven control inputs. It reused verified input
bytes, not B's output. The [pins and dated observations](EVIDENCE.json)
identify the independent plan, capsule, startup and wait-client receipts.

Windows PID 10828 launched the pinned dispatch. Linux wait PID 3122,
service PID 3126 and unit `w1700k-npu-successor-frame-c.service` matched
invocation `62658812af614424a7bda2b4f3ac4d73` on the new boot. At
17:58 UTC on December 1 the first profile contained 185 newline-terminated
records, including 157 positive operations in recipe order. Cgroup CPU
time advanced between samples with no OOM kills. No independent successful
controller or terminal had appeared. This is a startup and partial progress
receipt, not permission to build, boot or flash.

Observe the existing service and its `.local/npu-successor-replays/successor-frame-c/`
records. After a terminal success, independently verify the entire 19,261-operation
three-profile replay. Only then build a separate successor world and seal its
selected 16 MiB pool DTB, four producer modules and matching world-built Ethernet
module. The previously sealed baseline remains unchanged.

## Linked Wi-Fi allocator

Executed the actual AArch64 `mt76_dma_alloc_queue` and
`mt76_npu_alloc_queue_mem` from the producer's Linux 6.18.52 `mt76.ko`.
The RX caller prefix supplied the device mutex offset (0x828); the harness
modeled it as held. The owner helper acquired a different mutex (0x6968).
Provider, kernel allocation and mutex services were modeled, not invoked.

| Path | Observed at the allocation boundary |
| --- | --- |
| Descriptor geometry | WED indication 8, ordinary 16, NPU RX 24, NPU TX 208 bytes |
| RX-event backing | The matching TXFREE queue and flags requested borrowed backing; wrong queue or flags did not |
| Checked ownership | Closing returned `-ESHUTDOWN`; missing provider `-ENODEV`; a managed fallback request or unexpected positive reply `-EPROTO`; provider exhaustion `-ENOMEM`. No managed allocation on these paths |
| Legacy / busy | A permitted non-held route used managed allocation; descriptor and entry allocation failures returned `-ENOMEM`. An occupied queue returned `-EBUSY` without owner lookup |

All 18 rows reproduced. Wrong TX width, event ownership, held fallback and
aliased-lock expectations each failed their intended guard. Success means the
allocator delivered the expected pointers/count and reached the first page-pool
call; it does not mean full queue setup, real allocation, DMA retirement or a
working radio. [Per-case results and negative controls](QUEUE-ALLOC.json).

Reproduce from the workspace root; the producer path is relative to the authority:

```sh
PYTHONPATH=tools:tests/npu:.local/npu-reset/python-lib python3 -B \
  tests/npu/verify_successor_queue_alloc.py \
  --authority .local/npu-successor-sources-20261118/coherent-ppe-qdma-frame-source-a \
  --contract-sha256 7487958579e1bd7238b16563cb0e61c7a1c49ed2c35457d17706f67c09fcc54a \
  --producer .local/npu-successor-modules/successor-ppe-qdma-frame-link-a/result.json \
  --producer-sha256 659a962652b874dbaa62e711358a5d3442e157d7516e8695f1b759436f4b67bb \
  --check research/checkpoints/2026-12-01-npu-successor-replay/QUEUE-ALLOC.json
```

## Cleanup

Removed one untracked temporary compiled DTB (24,074 bytes) and its empty
directory. It had no open holder or reference in the checked source, replay
and capsule records. The retained staged DTB matched byte for byte before
removal and matched its published `8c12d907` pin afterwards. There was one Git
worktree and nothing to prune. No baseline, rollback, recovery, calibration
or router data was removed.

All 232 top-level host tests passed in two groups (158 NPU and 74 neighboring
firmware builder, input, ownership, saved-wire and FIT tests). The 18 native
allocation cases and their four rejected expectations are separate from that count.
