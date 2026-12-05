# W25/W26 cold pool evidence checker

Two read-only, standard-library modes compare **already collected** evidence. Neither launches a guest, resets anything, modifies firmware or guest state, or supplies readiness. The scope is separate ordinary offline loader resets of the same healthy, initialized, fresh pre-use CPU-owned fixture. No device-owned, active or in-flight buffers; no failed locks, forced grants, helper substitution, injected IRQs, simulated retirement, or physical endpoint discovery.

```sh
python3 -m unittest -v test_w26_boot test_actual_cold
python3 actual_cold.py --root /path/to/checkout
W26_ROOT=/path/to/checkout W26_ACTUAL=1 python3 -m unittest -v test_actual_cold
```

The first command needs no checkout artifacts, binaries, emulator, hardware, or network. The latter two read only three local JSON files; the last opts in to checkpoint tests. No tests were run for this proposal.

## Actual final checkpoints (compact)

`actual_cold.actual_inputs(root=None)` returns the original JSON bytes in the order **W25 BOOT, W26 BOOT, W26 PAIR**. Use `w26_boot.check(*actual_inputs(root))` or `actual_cold.check_actual(*actual_inputs(root))`. Paths are `research/checkpoints/2026-12-05-npu-id-return/BOOT.json` (s3) and `research/checkpoints/2026-12-05-npu-pool-init/{BOOT,PAIR}.json` (s17, s11). Use `--root`/`W26_ROOT`, or set `W25_HERE` and `W26_HERE` to the checkpoint directories. `actual_inputs()` also looks for the fixed paths relative to ancestors of the current directory and the module. Input is capped at 256 KiB per regular JSON file. The CLI exits 1 on invalid, inconsistent, or unavailable evidence.

- The adapter hashes the **original bytes** of W25 BOOT and W26 PAIR against their retained SHA-256 pins, verifies W26 BOOT's `previous` and `pair` links, and checks the PAIR's direct-parent pin. The W25 reference is s3 **`cohorts.child`**, not its W24 parent. W26 PAIR's `loader.rows.parent` is the selected comparison image, not direct W25 (`pool_pair.views()`, s7). W26 CODE and runtime DATA come from `loader.rows.candidate`; raw DATA is a distinct pin. The report gives both reset pre-images and the W26 ELF pin (`build.elf`, also in s16). This authenticates the referenced publications, not an arbitrary edited observation file or the bytes of an ELF that was not supplied.
- Every field of W26's parent residual row must match the W25 reference, including the complete `pre`. The child may change **only the two pre-image SHA-256 values**, to the paired CODE and runtime DATA identities; both region bases and lengths stay fixed. Equality includes the entire site map and all eight harts' gate/shared-helper counts and first hits, inherited initializer records, the 2,048 startup allocations and normalized pop trace, 8,192 descriptor effects and ordered digest, L2 digest, closed/parked samples, and terminal PCs. This does not recover raw IDs, descriptor writes, or a full register dump from a digest.
- The recorded builder enters on hart 0 at `0x84004e76` and reaches the actual caller continuation at `0x84000170` with `a0=0`. Both sides observe getters `0x8a`, `0x12`, `0x1d`, in order at the original getter, with result checks at their real continuations. Both read a zero late pointer, enter the native delay once, and re-read nonzero before the clear. The memory and delay hooks in `pool_boot.py` (s8) and the entry/store/rejoin hooks in `loop_trace.py` (s10) provide the evidence. Static call links aren't return events. The compact inputs don't export the retired call/return instruction PCs, raw getter results, table bases, or the nonzero pointer value; none is reconstructed. The source `link` field is sampled at entry, not a sampled C return. The native rejoin and its register checks are observed separately.
- Cold loop coverage is three native loops on W25 vs three **hooked C entries** on W26 (two `w26_index_fill`, one `w26_zero_fill`). Each requires the scoped observations, the expected halfword count, both digests, the correct store PC and the original rejoin. The PAIR symbols identify legitimate sites but cannot by themselves earn execution credit. The compact ordered digest uses concatenated little-endian `<IH` records (relative byte offset, halfword value); the readback digest is over the table bytes. Together the three loops contain 73,728 ordered halfword stores.

| Cold loop | W25 store PC | W26 store PC | Original rejoin |
| --- | --- | --- | --- |
| Secondary index fill | `0x84004ed2` | `0x8405928c` | `0x84004ede` |
| Regular index fill | `0x84004ef6` | `0x8405928c` | `0x84004f02` |
| Scratch zero pass | `0x84004f1e` | `0x840592ac` | `0x84004f28` |

The boot channel on the other harts and cold public reinit (`0x84004e1c`) on **all** harts are measured zero by the armed public hooks. Getter and implementation counts here are scoped to the boot invocation, not all uses of shared code. A separate pre-use public-reinit execution is **unobserved by this comparison**; the cold three-loop coverage does not exercise its fourth route, its lock behavior, or its secondary-only fill.

The published compact BOOT lacks `initializer.*.sequence`. A refreshed BOOT from s8 may export it on both sides. When present, the checker verifies all 24 rows in order: 15 descriptor/pointer/cursor stores, three getter entries, three fill completions, two resident reads and one delay entry. When absent, that cross-channel chronology and its fixed-store count are `null`/`unobserved`; the recorded getters, loop rejoins, wait and publication checks remain usable. No expected rows are promoted to observations. The W26 BOOT digest is reported for identification, **not** pinned to one serialization or expansion.

## Detailed passive trace interface

For collectors that actually record retired edges and individual stores, the original interface is unchanged:

```sh
python3 w26_boot.py --w25 w25_cold.json --w26 w26_cold.json --layout w26_layout.json
```

Or call `w26_boot.check(w25, w26, layout)` with decoded JSON objects; invalid evidence raises `EvidenceError`. `check` doesn't treat a compact checkpoint as a detailed trace. The detailed capture has exactly `schema` (`w26-pool-capture/v1`), `scope` (`two-loader-resets/normal-cold/no-service-injection`), `policy` (the exact attestation fields in `w26_boot.POLICY`), `fixture` (same recipe ID for both resets), `pre`, `inherited`, and `harts`. `pre` pins `code` and `runtime_data` with `base`, `bytes` and `sha256`. `inherited` is the actual remaining W25-format observation row for that reset, compared to `inherited_reference()`; never substitute the reference for measured data.

The independent layout has `schema` (`w26-pool-layout/v1`), `pre` (W26 pins), and `loops` (`secondary`, `regular`, `scratch`, `reinit`). Each loop specifies half-open `adapter` and `body` spans `[entry, end]` taken from the trusted link map, not from the trace. Adapters are in the s1 window. A body may be shared, but may not overlap adapters or native helper sites. A layout is not execution evidence. `w26_boot_sites.S` annotates the native sites without patching any bytes.

Each `harts` row (`"0"` through `"7"`) has `boot` and `reinit`. `null` is unobserved or unusable coverage; `[]` means an armed channel observed zero invocations. A nonempty list contains complete invocations, each with sampled `gp` and ordered `events`. Don't pass incomplete or dropped invocations as zero coverage. CLI exit 0 means evidence matched where covered, not that an initializer necessarily ran.

| Ordered event row | Required observation |
| --- | --- |
| `["call", from, to, ra, sp, a0]` | Retired call and executed entry; registers sampled there. |
| `["tail", from, to, ra, sp, a0]` | Retired tail transfer with live link/context. |
| `["ret", from, to, sp, a0]` | Retired return and reached continuation with sampled SP/result; a decoded JAL cannot supply this row. |
| `["jump", from, to]` | Actual retired transition, including a native loop's last fall-through. |
| `["w", pc, address, width, value]` | Scoped retired store at the executing PC. |
| `["r", pc, address, width, value]` | Retired resident-slot load. |
| `["ram", rejoin_pc, base, byte_length, sha256]` | Digest of observed guest table bytes at the native rejoin. |
| `["slot", address, 4, value]` | Read-only secondary slot sample after the two reinit acquires. |
| `["wait-unobserved"]` | No usable wait observation, distinct from a sampled nonzero first load with zero delays. |

**Boot:** Taken public call; eight descriptor stores; getter entry/return with `0x8a`, secondary pointer publication, secondary fill, both secondary cursor resets; getter entry/return with `0x12`, regular pointer publication and fill; late wait; scratch clear; getter entry/return with `0x1d`, last pointer publication and both regular cursor resets; public return with `a0=0`. The measured wait first loads `0x3e90469c` at `0x84004f0a`. Each zero requires a call from `0x84004f12` to `0x8400420a` with `100`, an observed return, and the re-read at `0x84004f16`. The final nonzero is the scratch base. Include scoped non-stack stores and helper edges, not the helpers' interior effects.

**Reinit:** Independent normal public call to `0x84004e1c`, two real acquire entries/returns, `slot` from `gp+0x7e0`, just the secondary reinit fill (W25 store `0x84004e42`, rejoin `0x84004e4e`, `0x4000` halfwords), both secondary cursor resets, real release and real tail release to the caller. The inherited helper counts bound the reinit traces on each hart. Compare sampled lock arguments and ordering; don't infer a grant or assign a physical meaning to an argument.

Each W25 loop stream includes its stores, final edge to the native rejoin, and observed RAM digest. Each W26 stream includes the taken patch-to-adapter edge, the actual linked call, stores from the executing body, its actual return to the adapter, actual rejoin, and RAM digest. The checker requires addresses, width, value and order before normalizing the permitted loop PC changes. The detailed ordered digest uses absolute-address little-endian `<IBH` (address, width, value); it is **not** the compact digest. A digest of body bytes, a guessed entry from a symbol, or a return inferred from a static instruction can't substitute for an event. `scope_sha256` covers `[gp, normalized_ordered_rows]`, with validated loop blocks replaced by `["table", phase, base, count, ordered_sha256, ram_sha256]`. Waits compare separately when both are measured.

The detailed CLI bounds captures at 48 MiB each and layout at 64 KiB; the checker caps at 800,000 event rows per reset, 75,000 rows and 64 delays per invocation, and four invocations per hart/routine. Coverage statuses are `matched`, `covered-zero`, and `unobserved`; null is not zero. Neither mode proves live allocation limits, hardware timing/readiness causality, device retirement, deployment suitability, or physical binding. The mocked getter and already-ready slot from s4 are not cold getter or wait evidence.
