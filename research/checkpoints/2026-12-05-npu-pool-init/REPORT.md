# NPU pool initialization through the checked loader

The ordinary cold-start builder reaches the two [source-compiled fill functions](../../../firmware/npu/pool-init/fill.c) in the W26 experimental CODE/DATA pair. Hart 0 entered the original public builder from its normal reset caller and returned to that caller. The [direct W25 parent](../2026-12-05-npu-id-return/REPORT.md) and W26 performed the same **73,743 ordered pool-data stores** inside that builder and both reached the unchanged startup gate. The separate public secondary reinitializer was **not called on cold boot**. Private stack traffic in the adapters is not part of that count.

## Which pool is which?

| Software path | What the evidence establishes |
| --- | --- |
| Regular RX ID pool | Getter selector `0x12` supplies `gp+0x7dc`. The cold builder writes 28,672 halfword indices. The separately configured limit at `gp-0x7e8` was 28,672 at publication, builder entry, return, and park. The running startup allocator actually read that value 2,048 times per image. Fresh public regular returns exercised final and penultimate producer slots with CPU-held ID `0x6fff`. |
| Secondary ID pool | Getter `0x8a` supplies the independent `gp+0x7e0` table. The builder and the standalone pre-use reset each write 16,384 indices. The reset clears **only** the two secondary cursors. Its two synchronization descriptors, order, and original return are preserved. |
| L2 startup ring | The earlier 8,192-entry selector `0x106` setup is separate. It does not determine either ID pool's limit. |

The [cold observations](BOOT.json), [capacity reads](CAPACITY.json), and [actual-input family review](CHECKS.json) have different scopes. A loop bound by itself is not a runtime capacity. W25's 16,384-entry large-pool experiment remains a valid configured fixture; its former attribution to the regular boot extent is superseded. The native secondary-pop listing has **two** [pre-existing redirects](SECONDARY_HOOKS.json) in selected, W25, and W26 CODE. The legacy listing is not executable evidence about the selected runtime path.

## Implementation and verification

- [PAIR](PAIR.json): candidate CODE SHA-256 `633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a`. Four 4-byte no-link hooks, 644 bytes of register-preserving adapters, and 58 bytes of C implement three builder loops and one reinitializer loop. They replace no public entry, getter, wait, acquire, or release. Two builds agreed. There are 670 actual differing CODE bytes versus W25. Only the matching CODE digest changes in raw DATA. Twenty-three rehashed changes outside the allowed contract were refused. The [Ghidra results](LINKED.json) cover all six new callee and adapter extents.
- [Native references](SOURCE.json): independently authored stationary RV32 sources reproduce the entire 212-byte builder (69 instructions) and 90-byte reinitializer (27 instructions) at the original addresses. W26 leaves all 286 bytes outside the four replacement words unchanged. These references are comparison artifacts, not additional firmware payload.
- [Cold builder](BOOT_EFFECTS.json): 16,384 secondary indices, 28,672 regular indices, 28,672 zeroed halfwords, and 15 pointer/selector/cursor writes. The full contents, relative offset/width/value order and all 32 architectural registers at each loop rejoin matched. The child store PCs were inside the compiled C. The `0x8a`, `0x12`, and `0x1d` getters retained their native links. An initially empty resident pointer produced one real delay call with argument 100, then normal setup supplied the pointer. No observer wrote readiness. Both cold runs also matched all 2,048 RX ID allocations and 8,192 downstream descriptor effects; all eight harts remained parked.
- [Public reset](RESET.json), [18 passive prefixes](PREFIX.json), and [six reset-to-return handoffs](HANDOFF.json): fresh, fully sized, disjoint, pre-use tables with no device-owned ID. Two table placements across harts 0, 2 and 7 agreed. The native locks acquired A then B, released A then B, and returned normally. Separate passive stops distinguish a status read that has not yet happened, partial fills, cursor clears and release writes; none delivers a failed status. In each handoff, actual guest instructions called reset then regular return without host mutation between them. The reset preserved the regular table; the subsequent return preserved the now-initialized secondary table. Only read-only hart identity is modeled on nonzero harts. These fixtures do not establish continuity with a device owner or the independent cold run.
- [Checked Linux loader](LOADER.json) and [pre/post capture](LOADER_OBS.json): W26 twice and W25 once were accepted. All five mixed or damaged inputs were rejected with `-22` before copy or register I/O. A second pass used a passive host debugger at the checked loader's entry, photographed each prefilled destination and checked its guards, then let the original loader finish. The reviewer checked 48 complete byte snapshots and eight measurement sidecars, including the one-bit DATA change. Leak checks were disabled only for the traced host runs; the separate untraced loader was also run. The [previous RX-ordering fences](ORDERING.json) are still present in actual copied CODE.
- [Production rebuild](PRODUCTION.json): 23 unchanged component ELFs and all 25 linked-image tests passed. Source lock, production TX7, FIT and hardware status are unchanged. No physical ring mapping, hardware startup, external drain, device generation completion, or real traffic is inferred.

The capacity-read PC decodes as `lw a1,-0x7e8(a5)` inside the unchanged, hash-checked 144-byte startup allocator. The [effect verifier](boot_effects.py) joins that instruction and the two loaded function bodies to the actual RAM-read history. The portable repository suite passed 646 tests.

## Worker evidence

Twelve distinct `gpt-6.2-sol` workers at reasoning `max` used the [direct OpenAI Responses API](WORKERS.json): 222 confirmed responses including follow-ups. All twelve final submissions were integrated and passed [214 tests with zero skips](QUALIFIED.json). The independently invoked [actual-input checks](CHECKS.json) cover the image contract, both stationary functions, all three pool families, cold chronology, lock ordering, guarded reset, incoming edges, inherited cold behavior, loader captures, regular bounds and continuous CPU handoff. The [only local adjustment](INTEGRATIONS.json) corrected a reviewer's interpretation of the wait record: it stores the delay argument and native return address. The native call target was checked separately in CODE. Worker proposals under `workers/` are not additional firmware selections.

## Reproduction

Use the canonical WSL checkout, existing pinned W25 inputs, and host tooling. Keep all raw or captured bytes private. Export steps require a fresh destination; omit `--export` on repeat once the private inputs exist.

```sh
repo=$(git rev-parse --show-toplevel)
export PYTHONPATH="$repo/tools:$repo/tests:$repo/tests/npu:$repo/.local/npu-reset/python-lib"
cd "$repo/research/checkpoints/2026-12-05-npu-pool-init"
cache="$XDG_RUNTIME_DIR/w1700k-pool-init-26"
python3 -B pool_pair.py --export "$cache"
python3 -B pool_sources.py --export
python3 -B pool_evidence.py loader --export "$cache/loader-review"
python3 -B loader_prepost.py --export "$cache/loader-prepost"
python3 -B pool_boot.py
python3 -B boot_effects.py
python3 -B pool_reset.py reset
python3 -B pool_reset.py prefix
python3 -B pool_reset.py handoff
python3 -B pool_evidence.py ordering
python3 -B pool_evidence.py production
python3 -B pool_workers.py qa
python3 -B pool_reviews.py
```

`pool_evidence.py linked --bundle PATH` checks the private Ghidra bundle. The [portable repository regressions](../../../tests/test_npu_pool_init.py) need no private images. No raw images, device secrets, debugger snapshots, or private API transcripts are in this checkpoint.
