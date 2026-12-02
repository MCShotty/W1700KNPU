# Host-adapter TX on r38721

The selected snapshot is **r38721-merged-e5a5b349ed-tx1**, lock
`274a8623522a185e183edc1768920bacf718e8af423c93f9d760696bd15b4df7`.
This is a project driver change, not a new upstream release. Linux stays at
6.18.64. No device was connected, flashed or reconfigured.

## Upstream and GitHub

Live refs matched the [previous source diff](../2026-12-03-upstream-realtek/REPORT.md)
for official OpenWrt `8f4c921a`, non-OC UBI2 `e5a5b349`, build workflow
`b110c93e`, and all five feeds. The published non-OC image was r38718;
it is not this project's image. The non-OC 1.2 GHz limit, checked NPU
firmware, MT7996, MLO and LuCI settings are preserved. No topic tip has
incoming commits. [PR #1](https://github.com/MCShotty/W1700KNPU/pull/1)
and [PR #2](https://github.com/MCShotty/W1700KNPU/pull/2) are merged:
their original 80- and 32-file binary diffs match the corresponding
first-parent diffs, SHA-256 `5cd87bfa` and `05612118`. No open PR, branch
deletion or repeat merge.

## What changed

| Boundary | Observation and decision |
| --- | --- |
| Stock Linux host adapter | Both selector paths read the consumer, inspect owner bit 0 and require more than five free slots. The OEM writer encodes one address, 13 payload-length bits and up to 192 TXWI bytes in a 208-byte entry. Its SKB pointer at +8 is **not** part of the selected port's ownership scheme. |
| Selected Linux producer | Check queue format, admission, software headroom and owner before allocating a TXWI. Linearize and check the final post-padding length before mapping. A span whose end cannot fit in 32 bits is unmapped before token preparation. Ordinary non-NPU DMA keeps its scatter and higher address support. |
| Publication | Copy metadata while the streaming TXWI is CPU-owned, return it to device ownership, then store the checked address and release the coherent descriptor with `dma_wmb()` before `WRITE_ONCE(ctrl)`. The later doorbell alone cannot order against a worker already polling the slot. See the [kernel DMA ordering guidance](https://docs.kernel.org/core-api/dma-api-howto.html). Keep the reserved word and TXFREE ownership unchanged. |
| Topology | Stock programs two 1024-entry host rings; the checked RV32 worker reads both caller-programmed depths. Its two branches actually wrap at the tested 1024 and 512. Do not impose the OEM fixed depths on current downstream WFDMA. The normal software scheduler may stop earlier than the five-slot hard minimum. |

## Verification

[Machine-readable results](EVIDENCE.json). The new six-repository checkout
reproduced the selected configuration (`a6207721`). The export verifier
checked 102 OpenWrt and five LuCI paths. The pinned mt76 archive
(`3a384409`) plus all 12 package patches yielded 334 prepared files:
only `dma.c`, `mt76.h`, and `npu.c` differ from the reference.
The first scratch preparation omitted OpenWrt's generated `version.date`;
the source check rejected it. The successful run recreated it before patching.

- From clean radio sources the real selected OpenWrt make recipe linked
  `mt76.ko` (`afaabdcf`), `mt76-connac-lib.ko` (`8879a634`) and
  `mt7996e.ko` (`1a2b21b0`) against the read-only, previously verified
  6.18.64 Kbuild and backports. These are not three modules extracted
  from a completed tx1 world. Modpost emitted the existing missing
  MODULE_DESCRIPTION warnings; it completed.
- [Binary fixture](wire.py): executed 72 stock producer-admission cases,
  six normal stock writer cases, and eight linked ARM64 writer cases.
  The compiled writer executed the outer-shareable store barrier before
  its ownership store on coherent and explicit-DMA-sync paths. Ten real
  checked RV32 polls cover both groups, empty/available slots, wrap, deferred
  submission and the 128-entry limit. Each wrap case receives the actual
  208 bytes from the compiled host. The consumer never reads the host
  producer index in these cases. The downstream submit result, RAM,
  register space, copy and DMA services are modeled.
- [Host C fixture](enqueue.py): 56 sanitized enqueue/cleanup cases on the
  actual selected functions, including mapping limits, pre-token cleanup,
  format mismatch, owners and padding. Five independent mutations failed
  assertions. All 294 repository host tests passed.
- Reproduce from the linked tx1 project with [qualify.py](qualify.py)
  (`prepare`, then `module`) and [verify.py](verify.py) in the documented
  nice-19, no-swap, 384 MiB worker. All compiler/output writes go to
  native scratch. The C and binary fixtures can also take explicit paths.

Parent world A (`d61e036b`, lock `e4e47ec3`) finished core and download,
then hit its 1536 MiB no-swap cgroup cap during host CMake 4.4.3 bootstrap.
Its actual invocation lacked `--parallel`; the direct Ninja bootstrap did
not inherit the outer `make -j1`. Keep its partial outputs and the independent
serial parent firmware replay distinct from the successor. No FIT, physical
DMA retirement, TXFREE reclamation, boot/recovery, throughput or real-client
Wi-Fi has been proved by the checks above.

[Successor build procedure and tested CMake limit](WORLD.md). The separate
parent replay independently passed checkpoint 168 (147 RPCs and ten whole-pool
checks); neither that prefix nor the new build preflight is terminal.
