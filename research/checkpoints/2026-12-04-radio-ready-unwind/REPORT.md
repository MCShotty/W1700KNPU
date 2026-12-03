# Radio Readiness And Failed PCI Probe

Selected: `r38728-merged-3e2654d3e6-tx6p2`, Linux 6.18.64, core r4,
source lock `644bab4d`. No production source, payload or package changed.
The [receipt](EVIDENCE.json) separates two fresh offline resets from a
read-only recheck of the September physical boot. The board remained
disconnected; no sysupgrade, register access or settings change was made.

## Current Driver

Both runs start the selected NPU CODE/DATA from reset. Each runs the
compiled platform probe's 28 callback stores before the radio PCI probe,
including the real provider CLOSE callback. Both reproduce their entire
[predecessor transfer trace](../2026-12-04-wm-stream/REPORT.md) and all 23
NPU exchanges. The PCI caller, stack, mappings and queues are not replaced.
The peripheral's radio responses, consumer position, MMIO and Linux kernel
services remain models. Neither run supplies ready state 7.

| Fresh run | Native MCU / PCI result | FWDL buffers held | Next probe, same identity |
| --- | --- | ---: | --- |
| All WM/DSP/WA regions, no ready signal | `-EIO` / `-EIO` | 0 | `-EBUSY` before PCI enable |
| Stationary download consumer | `-ENOMEM` / `-ENOMEM` | 126 | `-EBUSY` before PCI enable |

In the first case, the compiled poll read masked state 1 at `0xe00f0`
101 times against target 7. It requested 101 sleeps of 10,000-20,000 us;
the model serviced the delays and the native loop returned false. The
count includes the last unsuccessful iteration; it is not a measurement
of elapsed time on a physical device. In the second case the ready poll
was never entered. All 126 posted skb objects and their mapped payload
bytes hashed identically before and after cleanup and same-device reprobe.

The native unwind removed the three registered IRQ handlers, disabled
and removed 11 NAPI instances, and detached 12 page pools from direct
recycling. Both provider publications were cleared before the RCU join
and reference release. The descriptor and software-entry bytes of all
16 rings were unchanged. The 7,670 RX count in the receipt is the
original posting count, not a physical page-ownership measurement.
RRO had not been opened: the provider CLOSE returned zero without a wire
exchange. It did not issue STOP or establish a drain. Neither error path
ran TX token release, radio DMA cleanup or NPU queue cleanup.

## September Hardware

The [flashed image readback](../2026-09-23-nonoc-flash/REPORT.md) matched
FIT `132a35c7` on a W1700K running `r36536-merged-288d79449f` and Linux
6.18.52 with the legacy NPU payload. Its retained SquashFS matches the
[published component digest](../2026-09-23-nonoc-merge/image.json).
The four generic MT7996 ROM patch, WM, DSP and WA files read directly
from that filesystem are byte-identical to the pinned September mt76
archive and the current selected inputs. No alternative variants of
those files were packaged in that directory.

The old boot reported both MT7996 PCI IDs and all three matching July
build times. Those lines are printed before transfer. Stronger evidence
is the later read of `phy0/mt76/npu_state`: in the installed, hash-matched
module the MT7996 post-WA poll at `.text+0xffac` checks for 7; failure
returns `-EIO`. Removing either success edge after MCU initialization or
mt76 registration **in the control-flow graph** makes debugfs registration
unreachable. The read therefore supports a **historical ready pass by
inference**. No numeric register sample or on-device radio file hashes
were captured. The two retained dmesg files are duplicates from one boot,
and it had no active wireless interfaces. This is not a tx6p2 hardware test.

## Verification

[The launcher](launch.py) freezes 54 inputs and uses the existing
resource-limited, device-isolated guest with no network. [The qualifier](qualify.py)
checks the two reset receipts, predecessor traces, native errors, held
resources and source hashes. [The historical verifier](historical.py)
reads only generic image members and extracts allowlisted fields from
the historical captures. No raw image, capture, radio bytes or backup
is published. All 443 portable host tests passed, including the
[new poll and provenance regressions](../../../tests/test_tx6p2_radio_ready_unwind.py).
A max-effort direct API worker supplied independent edge cases, not the
verifier implementation; its top-level delivery was incomplete. The
tests and native observations, not worker or semantic judgments, decide acceptance.

```sh
p=research/checkpoints/2026-12-04-radio-ready-unwind
python3 -B "$p/launch.py" check-ready chain
python3 -B "$p/launch.py" check-hold hold
python3 -B "$p/qualify.py" --chain check-ready --hold check-hold /tmp/ready-unwind-check.json
```

Use new labels/output paths, or omit the two launches and use the original
qualifier defaults on the canonical WSL checkout with its verified scratch
mount. A successful current ready transition, post-MCU setup, TX staging,
RRO/TXFREE, physical retirement, a full current FIT and Wi-Fi client
validation remain open. Next compare the September and current start
commands and register access on the positive path; do not feed the old
registration result into the current ready register.
