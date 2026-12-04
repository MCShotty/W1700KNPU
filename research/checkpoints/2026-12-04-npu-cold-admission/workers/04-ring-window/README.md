# Offline cold-ring oracle

Run `python3 test_ring_oracle.py -v` in this directory (Python 3.10+ and a host C11 compiler; `CC` defaults to `cc`). The suite builds in a temporary directory and compares the full parsed JSON from the two CLIs. `geometry_cases()` and `session_cases()` in the test file are the deterministic vector corpus; no external fixtures are needed. Expected diagnoses, selected range endpoints, and the ordered installation log are asserted independently of C/Python agreement.

## Geometry (`geom`)

`python3 ring_oracle.py geom 0x87100100 256 0x87000000 0x87034000 0x87068000 0x8706b000 1024 512` uses test-only addresses. The C executable takes the same arguments. The first two words are the `NPU_BOOT_REQUEST` base and size in the cold-loader plan (s2:61–69; s3:10–29), **not** the control session endpoint. The next six words are four raw bases in the following order, then the two TX entry counts (s2:17–38,56–81):

| Slot | Base register | Count register sampled | Selected entries × stride in bytes | Extent in bytes |
| --- | --- | --- | --- | --- |
| TX0 | `0x1ec0d0a0` | `0x1ec0d0a4` | 1024 × 208 | `0x34000` |
| TX1 | `0x1ec0d0b0` | `0x1ec0d0b4` | 512 × 208 | `0x1a000` |
| RX0 | `0x1ec0d180` | — | 512 × 24 | `0x3000` |
| RX1 | `0x1ec0d190` | — | 512 × 24 | `0x3000` |

The request must be exactly 256 bytes, 4-byte aligned, and wholly in both `[0x80000000, 0xc0000000)` and its containing 4 KiB page. The containing 16 MiB block defines the pool. Each ring must be 4 KiB aligned, fit in that pool, and avoid the entire request page and all other rings. Touching half-open endpoints is valid. RX lengths are fixed; RX counts are not sampled. C bounds each base with subtraction before adding a ring end; Python uses widened half-open intervals. The output also shows nominal extents for refused inputs, not usable allocations. If a nominal span fits inside the raw window, its diagnostic alias span is translated by subtracting `0x40000000` from both endpoints. For an accepted base this is equivalent to the mask/OR in s2:87–90; an exclusive raw end of `0xc0000000` translates to `0x80000000`, not another masked base.

**Retail comparison:** s6:1549–1573 shows a `0x68000`-byte TX allocation, base registers at offsets `0xa0` and `0xb0` separated by `0x34000` bytes, and writes of `0x400` (1024 entries) to both `0xa4` and `0xb4` during initialization. s6:1473–1504 shows a `0x6000`-byte RX allocation and RX bases separated by `0x3000`. This is static host-adaptor evidence, not a captured register state or proof of shared backing memory. The paired vectors keep the synthetic addresses and TX0 count fixed; only retail TX1 `1024` versus selected `512` changes. The selected checker rejects the retail count at slot 1, even when both sample reads agree.

## Sequencing (`step`)

```
step ACTION EPOCH TAG MB_BASE MB_BYTES ACTIVE AFAULT BFAULT CLOSED REQUEST RELEASED ARMED BOUND SAVED OBS CONF
```

`ACTION` is a supplied `refresh`, `run`, or `other`; the oracle does not poll the barrier. `TAG` is the cached epoch (zero means no `SAVED` tuple). `BOUND` is the supplied result of the bootstrap/endpoint/session binding check in s2:41–54 (`0`, `1`, or `-` for unavailable). Each sample field is six words or `-` for unavailable; missing views are never mapped to zero words. The model requires a nonzero epoch for a REFRESH or RUN comparison and does not establish which input states the real barrier can reach.

- The active/fault and open-state guards come first (s2:113–122). They are not checks of geometry.
- REFRESH with closed admission and valid binding requires two complete samples. If the epoch is already cached, either sample differing from the saved raw words is a drift fault **before** geometry. On either epoch path that reaches geometry, the first sample must pass and both samples must be equal. The same cached tuple can be reused without another installation.
- A passing REFRESH for a different epoch describes (but does not execute) saving the raw tuple, six 32-bit cache words, `fence iorw, iorw`, the 8-bit installed marker, and the cached-epoch update, in that order (s2:83–95,123–135). The subsequent admission-idle call in firmware is outside the oracle.
- RUN requires the cached epoch and binding, then compares **one** raw sample with the saved tuple; it does not re-check geometry or install (s2:136–143).

A `step` result reports the branch, the number of complete samples evaluated, a separate geometry diagnosis (`null` if not evaluated), and any descriptive events. Matching samples only prove equality of the supplied tuples, not atomic sampling, exclusive ownership, or stability beyond those reads. The checks do not validate other bootstrap regions or consumer payload footprints. No firmware, device, IRQ, release, drain, or READY operations are performed (s1:3,9). The host build and tests are supplied for rerun; they were not executed during this revision.
