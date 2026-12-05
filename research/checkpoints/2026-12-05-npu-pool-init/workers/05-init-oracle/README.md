# W26 public builder: streaming effect oracle

This is an offline checker for `0x84004e76`, from normal public entry to return. The byte-and-event oracle applies only to **already-resident**, correctly provisioned, healthy, pre-use CPU-owned fixtures with disjoint adequate spans and no other writers. The separate cold-receipt adapter checks a documented observation that **did wait once**; it does not run the firmware or model a wait. The lengths `0x4000` and `0x7000` are halfword counts here, not live allocation limits. The separate `0x84004e1c` table reinitializer is not a builder case, and `0x84004ccc` is not the getter. No live reset, failed lock, forced grant, helper substitution, or endpoint binding is in scope.

## Synthetic tests

```sh
python3 -m unittest -v test_w26_init test_actual_initializer
```

Python 3.10+ and its standard library only. No environment variable, assembler, network, hardware, or binary input is required. `test_w26_init.py` supplies synthetic records and independently constructed readback bytes; `test_actual_initializer.py` also checks synthetic JSON and skips the hosted case by default. No tests were executed here.

## Byte-and-event API

```python
from w26_init import Fixture, Layout, Region, verify

# Parameters come from independent fixture provisioning and capture.
layout = Layout(base_8a, base_12, base_resident, base_1d,
                gp=entry_gp, pointee_1d_size=captured_opaque_size)
fixture = Fixture(layout, sp=entry_sp, link=caller_ra, before=before_regions)
summary = verify(fixture, captured_events, after_regions)
```

- Supply `Region(name, base, data)` with immutable `bytes` in entry and immediate post-return snapshots. Use the same names, bases, and lengths in both; input region order is immaterial. Include complete compared data regions, not just slices around reported changes. Each modeled span must fit in one region. Extra declared regions are checked as untouched.
- Provide the role-to-base mapping before looking at observed effects. The two index spans need `0x8000` and `0xe000` bytes and the resident span needs `0xe000` bytes. All three bases must be nonzero and halfword-aligned, with 16 captured canary bytes at each end. Include the word/halfword scalar slots, the resident slot, and the declared opaque extent at the word-aligned `0x1d` result (at least four captured bytes by fixture convention, not a native object-size claim).
- Checked spans (including guards) and snapshot regions are separately checked for overlap and RV32 wraparound. At entry `0x3e90469c` must already hold the provisioned nonzero resident pointer in little-endian form. The caller remains responsible for fixture health, ownership, and disjoint code, stack, and data backing; the checker cannot establish those from integers and bytes.

`verify` accepts a lazy iterable. For push use, construct `Checker(fixture)`, call `feed(event)` in order, then `finish(after_regions)` at EOF of the complete frame. Failure raises `CheckError` and closes that checker. `expected_events(fixture)` is a lazy reference for inspection, not an observed producer.

### Observation format

All numeric tuple fields are unsigned RV32 integers. Widths are in bytes, and memory values are the effective little-endian bits. Supply one record per access, without coalescing or suppressing same-value writes.

| Record | Meaning |
|---|---|
| `('entry', pc, ra, sp, gp)` | Actual normal public entry, including original incoming link and registers |
| `('w', addr, width, value)` / `('r', addr, width, value)` | Ordered architectural data effects |
| `('get', caller_pc, target_pc, selector_a0, ra, sp, gp)` | Actual getter entry, including executed call site, target and CPU-produced link |
| `('got', resume_pc, a0, sp, gp)` | Actual return to the builder, before it consumes `a0` |
| `('return', ret_pc, target_pc, a0, sp, gp)` | Executed builder return and its destination, before the caller resumes work |

A producer must preserve all non-stack data accesses by the builder and linked fill code, including unexpected accesses. It must not filter by known destinations or original fill-store PCs. The getter is observed at its boundaries, not modeled internally. Helper-private operations, instruction fetch, and private ABI stack traffic are outside this data-effect contract. Do not hide writes to checked data at any point in the frame. The original 16-byte frame at getter boundaries, public `sp`/`gp` restoration and the outer return link are checked, not a full ABI or instruction trace. Use genuine completed transfers/accesses, not injected helper results or predicted resumes after passive stops. The checker validates the supplied records and readback, not their provenance.

### Order and state (already-resident fixture)

The three calls target `0x84005200`. Each is a two-byte `c.jal`: the actual link and resume PC must match `call_pc + 2`. The resume's `a0` must match the independently provisioned role, and the publication must write that pointer. The final resume is `0x84004f2c`, **not** the publication at `0x84004f34`.

| Zero-based record ordinal | Required effect |
|---:|---|
| 0 | Public entry `0x84004e76` |
| 1–8 | Eight selector setup word stores; see `w26_init_sites.S` |
| 9–11 | `0x8a`: `0x84004ec8 → 0x84004eca`, then word publication at `gp+0x7e0` |
| 12–16395 | First index fill: halfword `i` at `base+2*i`, `0 <= i < 0x4000` |
| 16396–16397 | Halfword-zero pair: `0x3e901ba4`, then `gp+0x7d8` |
| 16398–16400 | `0x12`: `0x84004eec → 0x84004eee`, then word publication at `gp+0x7dc` |
| 16401–45072 | Second index fill: halfword `i` at `base+2*i`, `0 <= i < 0x7000` |
| 45073 | Word read from `0x3e90469c`, yielding the resident base |
| 45074–73745 | Resident zero fill: `0x7000` ascending halfword stores |
| 73746–73748 | `0x1d`: `0x84004f2a → 0x84004f2c`, then word publication at `0x3e901bc0` |
| 73749–73750 | Halfword-zero pair: `0x3e901bb4`, then `gp+0x7ec` |
| 73751 | `0x84004f48` returns to the original caller link with `a0=0` |

There are 73,743 writes, one read, six getter boundary records, and two public boundary records. These are effect ordinals, not timing. The reference generates events without adapting to observed addresses. Separately, the state comparison computes little-endian bytes from fixed write spans and checks every declared byte; untouched bytes come from the entry snapshot, including guards, cursor neighbors, the resident slot, padding, and the `0x1d` pointee. Exact equality is checked before success. An omitted same-value write, a duplicate zero store, and two halfword stores merged into a word can all leave the same poststate but fail the trace. An innocent permutation instead gets its own independently provisioned `Layout`: both placements can pass, even though their deliberately address-sensitive digests differ.

The checker holds one next reference step and consumes at most one excess record. Byte checking uses a fixed span plan and 4 KiB chunks, without copying snapshots to a full expected image. Input snapshots are limited to 64 regions and 16 MiB each. Success returns counts and two SHA-256 digests; failure reports one bounded mismatch. `untouched_bytes` counts bytes outside predicted write spans whether or not the required writes change bits.

## Optional: actual cold receipts

`actual_initializer.actual_inputs()` opens only `BOOT.json`, `PAIR.json`, and `LINKED.json` in the explicitly supplied `W26_HERE` checkpoint. It returns the same bounded JSON-compatible report the module prints. It does not look for the checkout, ELF, raw CODE/DATA or other inputs, and imports no runtime or project modules.

```sh
W26_ACTUAL=1 W26_HERE=/path/to/w26-checkpoint python3 -m unittest -v test_actual_initializer
W26_HERE=/path/to/w26-checkpoint python3 -m actual_initializer
```

Use the final expanded `w26-pool-cold/v1` receipt from `pool_boot.inner()` (s7), not the catalogue snapshot of `BOOT.json` (s16) that has loop evidence but no `initializer.<side>.sequence`. Missing or incomplete inputs fail when the hosted test is enabled. `verify_receipts(boot_bytes, pair_bytes, linked_bytes)` is the pure entry point for synthetic tests. Each receipt is capped at 1 MiB. The adapter hashes the supplied PAIR bytes for the BOOT and LINKED bindings, checks both cold CODE identities against PAIR and the child's published runtime DATA against PAIR's candidate, and matches the linked ELF identity and symbol bounds. It reports the supplied BOOT hash, but never pins an old BOOT serialization. The W26 loader's `parent` row is not the W25 return image; the parent runtime DATA check came from the producer's W25 candidate receipt (s6, s7), not a comparison to that row.

For each side the adapter checks:

- The real hart-0 public route `0x84004e76 → 0x84000170` with `a0=0` at the caller. The native `ret` instruction at `0x84004f48` is static evidence (s2); the receipt observes the caller continuation, not a separately sampled ret instruction PC. The producer checks preserved registers there.
- Three original getter select/link pairs with their frame SP. The producer hooks the real getter entry and the real resume, binds each result to its following publication, and checks the final pointer words and cursor halfwords (s7:53–99). `8a`, `12`, and `1d` in the store markers denote verified return values, not numeric addresses emitted by the adapter.
- All 24 exact timeline markers: eight setup word stores; `8a`, its publication, and the small fill; the two secondary cursor resets; `12`, its publication, and the regular fill; a zero resident read at `0x84004f0a`, one native wait (`a0=100`, link `0x84004f16`), the nonzero reread, and the zero fill; then `1d`, its publication, and the two regular cursor resets. This accounts for 15 fixed stores plus 73,728 halfword stores in the producer's scope, per image.
- For each fill, an independently calculated SHA-256 of `struct.pack('<IH', 2*i, value)` in ordinal order, where `value=i` for indexed fills and `value=0` for the zero fill. It also checks the captured `<H` contents hash. The producer (`loop_trace.LoopTrace`, s9:43–77) checks the width of every store, its exact address and bits before hashing it, and the final bytes and registers at the native rejoin. Counts are 16,384 / 28,672 / 28,672. The report's `write_ordinals` are zero-based among tracked *writes*, not marker indices or time.
- Parent store PCs must be the three exact Ghidra native SH sites (s2). Child store PCs must lie inside the corresponding linked Ghidra `w26_index_fill` or `w26_zero_fill` bounds (s15), matched to PAIR (s10). Child C entry, count and route link must correspond to the correct route, and both sides rejoin in the original order. The producer also checks the actual route-to-C instruction (s9:25–35); this adapter does not decode it.

These are checks on trusted producer receipts, not independent authentication of arbitrary JSON, complete actual access capture, or proof of actual canaries/untouched RAM. The producer hooks targeted fields and fill spans; only the byte-and-event oracle can compare full declared snapshots when given one. The cold receipt observed one wait, **not** the synthetic already-resident case. Neither path establishes physical ownership, readiness/timing, device retirement, or live pool safety.

## Static sources

- s2 (lines 12–52, 56–125) supplies native store widths, ordering, getter call sites/links, resident load/branch and epilogue. `w26_init_sites.S` is a readable site map, not a replacement routine.
- s1 and s6 distinguish the public builder from the reinitializer and document the three four-byte builder loop hook words and original continuations. s14 records the retained public body; s17 and s18 specify the child routes and layout. The byte oracle does not require native store PCs in linked loops.
- s3/s4 are prior synthetic-placement examples that stubbed getters. This proposal does not import them or substitute returns. The adapter uses only s7/s9's receipt format and the corresponding trusted receipts (s5, s10, s15, s16).
