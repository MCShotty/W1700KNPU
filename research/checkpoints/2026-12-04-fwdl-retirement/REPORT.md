# TX6p2: bound normal FWDL retirement to observed progress

Selected source: `r38728-merged-3e2654d3e6-tx6p2`, lock `644bab4d`,
Linux 6.18.64. [Build, package, layout and replay receipts](EVIDENCE.json).
The RV32 CODE/DATA and kernel ABI are unchanged from tx6p1.

## Driver change

The [mt76 patch](../../../firmware/overlay/openwrt/package/kernel/mt76/patches/904-w1700k-bound-fwdl-retirement.patch)
changes **ordinary MT7996 firmware-download cleanup only**. While holding
the cleanup lock, the driver takes the queue lock to sample its head, tail,
outstanding count and device index together. It accepts only an endpoint
within the published FIFO prefix. An unavailable observation or inconsistent
window leaves the software tail in place. It applies the same rule when
resampling after a batch. Other queues, chip selectors and the explicit
flush path keep their previous behavior. This does not make a teardown
flush evidence of physical quiescence.

The new core reproduces twice from the recorded AArch64 build commands.
The parent r3 core also reproduces; only `dma.o` changes in r4. The native
`kmod-mt76-core` package upgrades from r3 to r4 with the same dependencies
and kernel ABI. Its extracted module matches the stripped selected build.
The OpenWrt and LuCI file checks, 31 component installs, five feeds and
`defconfig` pass in a temporary overlay. This is not a tx6p2 world or FIT.

## Native host behavior

The [replay](replay.py) starts the primary PCI probe with the selected
four modules and the published NPU pair. It follows the original caller
through patch publication and successful **modeled** release to the WM
file request. All ten patch buffers are outstanding at that point. The
test explicitly schedules the normal, installed FWDL cleanup callback on
this same queue while file lookup is paused. It does not set the host
tail or clear queue entries on the driver's behalf.

The test peripheral reads each descriptor and its pinned ROM bytes from
the device-side mapping before advancing the modeled consumer. Compiled
Linux code performs cleanup, clears each retired entry and calls the
connac completion handler. Kernel-service fixtures check DMA ownership,
direction and length, retire the logical mapping and free the correct skb
object. Backing storage is **not reused** and a simulated consumer is not
a physical device witness.

| Modeled consumer sequence | Per-call unmaps and frees | Host entries remaining |
| --- | --- | --- |
| 0, 4, 4, 10 | 0, 4, 0, 6 | 10, 6, 6, 0 |
| 0, 0 | 0, 0 | 10, 10 |

The checked WM file is the exact 2,666,168-byte input identified in the
[preceding checkpoint](../2026-12-03-tx6p1-radio-response/WM-INPUT.json).
The native file check returns zero and the original loader sends the
76-byte first-region request (command 1, sequence 15, length 137,488).
The check stops at the native response wait. **No WM payload or radio
firmware-ready transition is claimed.**

## Independent checks

The [portable C fixture](window_fixture.c) compiles the actual added
selector and checks 2,436,478 cases against enumerated FIFO endpoints with
ASan and UBSan. The [ABI assertions](layout.c) use the selected Kbuild
compiler, including the callback, queue and lock offsets. The independently
authored [receipt checker](retire_witness.py) validates each reported
unmap, free, cleared entry and pending owner. The direct OpenAI API
delivery used `gpt-6.2-sol` at max reasoning and a child test worker; hashes
are in the receipt. It was not the source of the driver patch or native
execution evidence.

Intermediate diagnostic runs used a replayed NPU exchange prefix. They
do not qualify fresh-reset behavior. They exposed two fixture assumptions:
nested bottom-half enables must restore the enclosing count, and the WM
file lookup is outside the command mutex. The completed paths check the
native return, nesting and lock state. Earlier packaging attempts stopped
on a directory-mode mismatch and an inherited staging path respectively;
neither is counted as a passing APK.

All 408 host tests passed. Requalifying the original receipts, including
the sanitizer matrix and cross-compiler checks, produced the same evidence
file byte-for-byte with Python optimizations enabled.

## Reproduction

Use the canonical WSL checkout and the verified ext4 scratch mount.
Persistent outputs are under
`.local/maintenance-disk-20261204/fwdl-retirement` on the primary WSL
volume, with 16 GiB plus a work allowance reserved. The C-backed source
and earlier outputs remain read-only in the build. Do not change a
predecessor or overwrite existing receipts. With a new output area:

```sh
p=research/checkpoints/2026-12-04-fwdl-retirement
python3 -B "$p/build.py" core core-a
python3 -B "$p/build.py" apk apk-c
python3 -B "$p/launch.py" split-a split
python3 -B "$p/launch.py" stationary-a stationary
python3 -B "$p/qualify.py" /tmp/fwdl-retirement-checked.json
```

For existing outputs, run only the last command with an unused output
filename. For new replays use unused labels and pass them to `qualify.py`
with `--split` and `--stationary`. The launcher freezes the reviewed inputs,
uses a single guest with no physical devices or network, and refuses to
reuse a label. The original worker delivery stays local.

Next: exercise the per-chunk sender and normal TX cleanup together across
FWDL wrap on this owner for all 654 WM submissions. Distinguish modeled
consumer progress from actual radio acceptance. DSP/WA, firmware-ready,
post-MCU TX staging/RRO, TX1/TXFREE, in-flight CLOSE, the full selected
image, physical drains and real clients remain open. Do not flash.
