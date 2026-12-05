# W26 offline handoff checker

`w26_handoff.py` checks **boot → fresh secondary reinit**, **boot → ordinary serialized CPU put/pop**, or a prefix containing both. It does not execute guest code. A verified phase is not a verified join. In particular, two separately initialized fixtures can have identical role addresses, cursors, bytes and hashes.

## Run the baseline locally

Use Python 3.10+ and the standard library. No image, toolchain, network or hardware is needed.

```sh
python3 -m unittest -v test_w26_handoff test_actual_handoff
```

The baseline uses isolated bytearrays and synthetic hook visits. It covers pointer/role swaps, independent equal runs, missing bytes or returns, observed versus copied handoffs, exact intermediate bytes, bridge stores and host patch guards, and ordinary CPU cursor and slot effects. An idle CPU, empty-readable CPU queue or idempotent reinit does not prove an external drain. The canonical replay test is skipped unless `W26_ACTUAL=1`. None of these tests were run for this submission.

A minimal runnable example using the test fixture:

```python
from test_w26_handoff import Ram, observe
from w26_handoff import check_handoff

ram = Ram(limit=4)
trace = ram.trace()
boot = observe(ram, trace, "boot")
reinit = observe(ram, trace, "reinit")
first_pop = observe(ram, trace, "pop")
report = check_handoff(boot, reinit, first_pop)  # synthetic CPU-only observations
```

## Reuse with a passive offline collector

1. Bind `Trace(label, read_frame, ...)` once per isolated memory incarnation. `read_frame()` copies actual `Frame` state from that **same** owner on each call. A `Frame` contains immutable little-endian `Region.data` bytes, independent reads of the three pointer slots and the opaque `0x1d` publication, and the two cursor pairs. Region order does not matter. `None` denotes unavailable bytes, not a zero fill. Boot entry may have unpublished secondary/regular slots, but their nonoverlapping backing spans must already be identified in the fixture. Scratch must already be nonzero and have its original resident backing.
2. Call `trace.begin("boot" | "reinit" | "put" | "pop", ...)` at the observed entry. Only `put` takes `ticket=...`. Call `trace.end(events)` at the observed original caller return or a passive earlier stop. Supply only observed events, in order. Use `capture_after=False` if there is no exit frame. An earlier stop is a prefix with no return event; never insert one because contents look right. No other work may intervene between linked spans. If continuity is lost, `seal()` the old trace; do not repair a gap with a copied image or rebind its reader.
3. Use `phase_report(phase)` for a standalone audit and `check_handoff(boot, *successors)` for a join. Both return JSON-ready dictionaries. `EvidenceError` indicates contradictory or malformed evidence or out-of-scope sequencing. Reinit is allowed only as the first phase of a fresh trace or immediately after boot, never after a CPU transaction.

| Role | Independent source and pointer slot | Halfwords | Cursor pair (fixed, then `gp`-relative) |
|---|---|---:|---|
| Secondary | getter `0x8a` → `gp+0x7e0` | `0x4000` indexed | `0x3e901ba4`, `gp+0x7d8` |
| Regular | getter `0x12` → `gp+0x7dc` | `0x7000` indexed | `0x3e901bb4`, `gp+0x7ec` |
| Scratch | resident read at `0x3e90469c` | `0x7000` cleared | none |

The getter `0x1d` result at `0x3e901bc0` is checked separately; it is not the scratch base or another table. For CPU operations pass `regular_limit` and `regular_consumer` explicitly. The limit is the fixture's configured ID count (range 2 through the number of halfwords in the captured regular span), **not** inferred from the fill bound. The collector supplies which of the two regular slots is the logical consumer. At limit `L`, the checker independently uses `1 + (producer - consumer - 1) % L` resident IDs; the last resident is not readable. A put returns an ID from the nonresident CPU-owned set, a nonempty pop reads the head, and an empty-readable pop returns `0xffffffff` without advancing. The full tracked bytes, including the regular tail outside `L`, are compared against allowed effects.

### Milestones (tuples, not an instruction trace)

- **Boot:** `("entry", 0x84004e76)`, `("get", 0x8a, base)`, `("secondary_fill", base, stores, end, index_end)`, `("get", 0x12, base)`, `("regular_fill", base, stores, end, index_end)`, `("resident_read", base)`, `("scratch_clear", base, stores, end)`, `("get", 0x1d, word)`, `("return", 0)`. The three passes have separately observed store counts and exclusive exit pointers; indexed passes also have an exit index. The completed boot must establish both cursor pairs and all three store images.
- **Reinit:** `("entry", 0x84004e1c)`, `("acquired", A)`, `("acquired", B)`, `("secondary_load", base)`, `secondary_fill` as above, `("released", A)`, `("tail_release", B)`, `("return",)`. `A = 0x3e901ba8`, `B = 0x3e901b9c`. Acquire/release milestones are for normal native helpers only. Tail release entry is not the caller return. Regular, scratch, their pointer slots, and the auxiliary publication must be unaffected.
- **CPU:** `("put", ticket)` or `("pop",)`, then `("regular_store", base, slot_index, ticket)` for a put or `("regular_read", base, slot_index, id)` for a successful pop, and `("return", result)`. The empty-readable case has no successful slot access. These are summaries of the logical access and return, not a specification of helper internals.

### What the report establishes

- `composed`: all supplied phases completed and checked with actual bytes; every edge joins consecutive records issued by the same trace and equal literal boundary state. The join checks bytes and metadata directly, never SHA equality. The per-role before/after SHA-256s are diagnostic. `state_sha256` includes the pointer/cursor words, role names, bases, lengths and bytes, not the owner label or CPU-idle annotation.
- `independent`: more than one owner in the supplied path, even if a fully observed boundary compares exactly equal. `owner_group` distinguishes owners only inside this report.
- `incomplete`: a caller return was not observed on an otherwise same-trace path. `unproven`: no successor, unavailable bytes, nonconsecutive records, or an unequal boundary. See `reasons` and per-phase `verified` for the details. A digest-only historical summary is not a record issued by its original owner, and cannot be imported as one.

The provenance boundary is the trusted in-process observer: one reader and one journal for one memory incarnation. This detects accidental cross-run joins, omitted observed phases, missing data and changed boundaries. It cannot authenticate dishonest observations or find unreported work that left the same bytes. It covers only the named fields and spans, not all RAM, order of every instruction, concurrent harts, or real lock behavior. Budget: at most one boot, one reinit and 96 CPU transactions; each phase has at most nine milestones and two fixed-size snapshots (144 KiB of payload per snapshot).

**External drain is always `not_assessed`.** Neither an idle CPU, a CPU empty result, a return from reinit, nor equal bytes give evidence of external retirement or reclaim. No external ownership transfer, live reset, wait stimulation, failed lock, forced grant, IRQ, endpoint binding, or device access is in scope.

## Opt-in: canonical direct caller, fresh reinit → one regular put

In the canonical local CPU sandbox set `W26_ROOT`, `W26_HERE` and `W25_HERE` to the scoped checkout and checkpoints, with the existing canonical `pool_pair.views()` inputs and dependencies available. The adapter also accepts the canonical export layout when `W26_PARENT_CODE` and `W26_CHILD_CODE` name `parent/CODE` and `child/CODE` under the same export (with its corresponding DATA and selected view). When set, those CODE paths and `W26_ELF` are checked against the pair. No reference ELF, cold emulation, rebuild, network or device access is needed.

```sh
W26_ACTUAL=1 python3 -m unittest -v test_actual_handoff
W26_ACTUAL=1 python3 actual_handoff.py   # calls actual_inputs() and prints its JSON report
```

- **Independent cold evidence** (s8–s9, s11–s12, s18): `cold_builder` verifies the archived BOOT schema, scope and PAIR association against the two loaded image views, the real core0 builder links, the three getter selections, resident read/wait sequence, and separate counts and hashes for the two fills and scratch clear. The expanded producer's `sequence` verifies 15 fixed-field stores, including publications matched to the actual getter returns at capture time. An earlier record without `sequence` is explicitly `unavailable_in_record` for this chronology. There is no exact BOOT file digest pin; neither version exports the backing addresses/bytes or a live owner for the next run. `boot_to_fixture.status` stays `independent`.
- **One observed reset→put per VM** (s7–s8, s10–s12, s15): `actual_inputs()` calls `pool_pair.views()` and `pool_reset.compare(..., stop=None, chain=True)` for both image sides of each of the six canonical cases. A read-only VM observer checks the two direct public entries and true resumes, the four intervening caller instructions that load the held token and call put, preserved ABI, and no store in the bridge. Host memory writes/remaps are disallowed after the one VM start. All four canonical fixture RAM regions (including table guards) are sampled at actual reset entry, reset resume, put entry and put resume. The reset resume bytes must equal both `compare`'s intermediate stage and the put entry bytes, literally, not by hash. Stack contents are not part of these samples; the bridge store hook covers all guest writes. The observer adds no mapping or guest mutation; the existing nonzero `mhartid` model is the only live register shim.
- **Effects and reporting:** reinit reads the secondary pointer slot, writes the ordered `0x4000` halfwords and clears its cursors without touching the regular mapping. Put reads the separate regular pointer slot, uses the held CPU token at the old producer slot, and advances the producer within the explicit fixture limit (`0x7000`), including the wrap case. The report includes per-stage hashes and cursor pairs, the old and new slot values, event counts and links. Parent and child are separate VMs; only the two calls *within* each VM are `observed_same_guest`. A digest, `same_guest` flag, or two matching standalone snapshots alone cannot satisfy `verify_continuous_handoff`. The only replay address values reported are guest fixture/code addresses, not physical bindings. The replay does not materialize a scratch span or imply anything about external drain.

## Evidence and optional native proposal

- **s1:3–7**, **s2:20–52, 81–125**, **s3:10–23, 28–54** give the roles, initialization order, helper boundaries and hook/rejoin points. The regular CPU table, secondary table and scratch window are distinct; the W20 startup ring in s1 is another object, not any of the three. This checker is a boundary and footprint specification, not a full ordered-effects harness.
- **s4:19–50** describes serial CPU operations with a reserved resident slot and CPU-exclusive ownership. Its fixture chains are not continuations of a W26 boot capture. **s5:194–273, 955–962** contains parked/admission samples and digests from a separate cold-boot scope; neither these values nor its 2048-ID count supply a W26 handoff or drain. **s6:12–24** describes independent buffer-init comparisons and their limits, not an owner-linked continuation. None of these records links a cold builder to a fresh reset or CPU caller on the same owner.

`w26_adapters.S`, `w26_loops.c` and `w26_adapters.ld` are optional offline source proposals for the exact s1:7 sites. They are not needed by the checker or baseline tests.

| Replaced four-byte SH | Original rejoin | Loop exit reconstructed by adapter |
|---|---|---|
| `0x84004ed2` | `0x84004ede` | `a0` advanced by `2*a4`, `a5 = a4` |
| `0x84004ef6` | `0x84004f02` | `a0` advanced by `2*a4`, `a5 = a4` |
| `0x84004f1e` | `0x84004f28` | `a5 = a4` (exclusive scratch end) |
| `0x84004e42` | `0x84004e4e` | `a4` advanced by `2*a3`, `a5 = a3` |

Each site has an uncompressed `jal zero` to the adapter. The adapters use a private 16-byte-aligned call frame, save integer caller-saved state, call ordinary volatile halfword C loops, and restore original state except for the documented loop-exit effects. There are no substitutions for public entries, native synchronization, getters, waits, epilogues, W25 machinery, or gates. The linker script confines the adapter/C body to the s1 window `[0x84059000, 0x84059800)` and checks the hook sites and sizes. This isolated link does not verify the selected firmware or the asserted free-window precondition.

For **optional static inspection** with an already installed GNU RV32-capable bare-metal toolchain (prefix shown as an example):

```sh
p=riscv64-unknown-elf
arch='-march=rv32imac -mabi=ilp32 -mno-relax'
"${p}-gcc" $arch -c w26_adapters.S -o w26_adapters.o
"${p}-gcc" $arch -Os -std=c11 -ffreestanding -fno-builtin -fno-pic -fno-pie \
  -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables \
  -msmall-data-limit=0 -c w26_loops.c -o w26_loops.o
"${p}-ld" -m elf32lriscv --no-relax -T w26_adapters.ld -o w26_proposal.elf w26_adapters.o w26_loops.o
"${p}-objdump" -dr w26_proposal.elf
```

This standalone ELF is for reading the linked instructions, not loading or running. No build, emulation, hardware execution, or deployment was performed.
