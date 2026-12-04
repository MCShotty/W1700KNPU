# TX7: selected RV32 RX publication and Linux loader

**Selected:** `r38728-merged-3e2654d3e6-tx7`, Linux 6.18.64, mt76 r7.
Source lock `fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105`.
The source lock, actual Linux loader, and offline APK now consume the
ordering fix that was an [isolated candidate in TX6p5](../2026-12-04-tx6p4-pending-stop/REPORT.md).

## Exact change

| Artifact | SHA-256 |
|---|---|
| CODE (1,099,244 bytes) | `3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b` |
| Raw DATA (25,728 bytes) | `0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf` |
| Build manifest | `52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54` |
| Nominal loader-published DATA | `63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6` |
| Firmware APK `20261124_p4-r3` | `34c3288f0b14b634f4b288221eec197b302ab4adba6212f348fc43afc5a26c49` |

The [builder](../../../tools/build_npu_pair.py) links the [production assembly](../../../firmware/npu/rx-publish.S)
using its [linker script](../../../firmware/npu/rx-publish.ld). At the shared
RX writer site `0x8400f5fe` it redirects two original compressed instructions
to `0x8405402c`, directly after the existing ring-order component. The 16-byte
routine replays the original stack load and owner store, fences before and
after that store, then resumes at `0x8400f602` without changing the link
register. It changes no ring address, queue geometry, or kernel ABI.

The v3 **manifest profile** distinguishes this from the legitimate old pair;
the on-wire **Linux loader ABI stays v2**. The [validator](../../../tools/npu_image.py)
checks the original preimage, hook, symbol, executable extent, both fences and
continuation. A section hash consistent with the wrong instructions does not
pass. Both assembly and qualification require the ELF entry and function to
start at the same address in the unique file-backed executable section; the
25-group image matrix also mutates the section address, flags, symbol section
index and instruction bytes separately. Both raw digests and the requested
startup and RX profiles must match the lock frozen in the default build.
An explicit native-order override under that same lock reproduces the old
raw files but does not qualify them as the selected pair.
Authenticating the selected payload to the build is the separate job of
the source lock, not an inference from an unkeyed firmware digest.

The [pair receipt](PAIR.json) compares the whole image with both the prior
production build and the independently linked prototype. CODE changed only
at the four-byte hook and the previously unused 16-byte span (18 bytes
actually differ). All 22 preceding component ELFs, sections, and 172 hooks
match. The only 32 changed DATA bytes are the embedded CODE digest. Two
explicit builds and a source-lock-default build produced identical CODE,
DATA, and manifest. The independently refreshed parent had identical raw
bytes; one unrelated host-test source pin explained its historical manifest
difference.

## Loader and reset

The actual selected Linux parser and publication C ran under ASan/UBSan with
leak detection. Its unmodified 60 cases and eight rejected code variants
passed. Faults *after* copying are not confused with pre-copy rejection: the
19 readback faults retained the lifetime latch without marking publication
successful. A repeated nominal pass reproduced the memory windows.

Both combinations of valid files from different revisions were rejected
with `-EINVAL` before copying, exposing memory or pinning a module; the
destination sentinel was untouched. On a valid pair the output CODE equals
the input byte-for-byte. The runtime DATA differs only by the harness's
exact six-region plan and eight-byte boot identity. The reserved session
stays zero and the file's **raw** descriptor digest stays unchanged.
The independent [loader checks](loader_check.py) verify these facts before
discarding temporary controls. All three separate builds passed the full
loader matrix with byte-identical receipts and publication windows.

Those exact output windows, not reconstructed metadata or an injected ELF,
started the coordinator and seven other RV32 harts. All eight parked, the
early version reply was `0x457` and the three inappropriate setup commands
were refused. All non-input fields of the raw boot report matched the
preceding complete pair. This is a native-instruction emulation with
modeled external hardware. Both the explicit and default-selected builds
were reset directly from their respective loader outputs.

## Kernel handoff

The published firmware ran 32 RX0/RX1 ring checks with cached and reloaded
bases, including wrap, and eight actual writer/copy continuations. On
early DONE with ENABLE still asserted, the buffer, descriptor and index
remained unchanged. On successful copy, metadata offsets 8 and 4, the first
fence, ownership at offset 0, the second fence and the producer-register
store were observed in order.

The [ARM64 consumer](linux_rx.py) receives the exact RV-produced 24-byte
descriptor, posted page DMA address, payload and cursor. In r7 the dequeue
is inlined; the test runs the real `mt76_npu_rx_poll` at budget 1. On
eight completed snapshots it observes an owner load, `dmb oshld`, info
load, DMA sync, skb length, tail and consumer update, then the actual
indirect MT7996 RX callback entry. In eight additional samples at the first
fence, metadata and payload were already present but the owner remained
clear: the scheduled poll consumed nothing. In eight samples at the second
fence the owner was set but the firmware producer index was still 37 or
511: the poll **did** consume and advanced its consumer to 38 or 0. An
unchanged producer register is therefore not sufficient to exclude a Linux
consumer that has already observed ownership. Together with twelve
posted/early-DONE controls, these are 36 native consumer snapshots.
Page allocation, sync, and register services are modeled; separate phase
snapshots are not a concurrent physical bus.
No IRQ is injected and no real TX token is reclaimed.

## Package and reproduction

All 508 repository regressions passed, in addition to the 25 linked-image
groups. The complete pair/loader/boot/consumer receipt reproduced byte for
byte. The preceding RX producer, copy, fence-model and r6 pending-stop
receipts also reproduced without changes.

The [selection and upgrade receipt](TX7.json) covers all 121 OpenWrt
exports, five LuCI paths, five feeds, 31 installed source components
and exact defconfig. The unsigned firmware APK rebuilt identically. An
offline normal solver upgrade from r2 to r3 installed the exact CODE,
DATA and manifest; absence of DATA prevented archive creation. The
wireless module revision, kernel ABI and rollback material were untouched.

Use native WSL storage with the verified scratch mount and the project Python
dependencies. From this directory, run the following with Python:

1. `run_pair.py build parent-a --profile parent`; build `ordered-c` and
   `ordered-d` with `--profile ordered`, `selected-b` with the lock default,
   and `native-control-a` with `--profile native-control`.
2. Run `loader` on all three ordered builds, `matrix ordered-d --compare ordered-c`,
   and `boot` on both `ordered-c` and `selected-b`.
3. `qualify_pair.py ordered-c ordered-d --selected selected-b` audits the
   evidence. `select_pair.py release-b selected-b` runs the package and solver.

Use fresh labels after each run; generated binaries and provider
receipts stay private. Earlier failed matrix logs are retained locally:
the original test was still expecting the predecessor's 172 hooks; it now
checks the count for each profile and retains the predecessor checks.

Direct `gpt-6.2-sol` API workers at `max` contributed the separate image
profile, loader telemetry and sentinel checks, and native NAPI consumer
fixture. A fourth worker reviewed the implemented path and identified the
lock and ELF-section checks above. The reported behavior comes from local
builds and executions, not the workers' predictions.
No router contact, full FIT build, device-generated radio READY, physical
DMA retirement, or real-client result is claimed. Next is the full r7 PCI
owner on this pair with a pending packet and a delayed publisher.
