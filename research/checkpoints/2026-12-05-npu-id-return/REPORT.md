# CPU-owned RX buffer-ID return

The [W25 experimental pair](PAIR.json) adds a C implementation of the pool bookkeeping in the normal public ID return at `0x84004b96`. The original public frame, native acquire, native release and original caller return address are retained. A completed, matching acquisition selects the C body; the original continuation is preserved outside the validated domain and was checked statically only. None of the tests executes a failed acquisition or returns a buffer still owned by a device.

**CODE:** `f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1`. The direct parent is [W24's integrated outer RX service](../2026-12-05-npu-outer-service/REPORT.md), not the production TX7 comparator.

## Implementation and loader

| Evidence | Verified result |
| --- | --- |
| [Reproducible candidate](PAIR.json) and [Ghidra analysis](LINKED.json) | One 4-byte no-link jump at the native acquire return PC; 24 bytes of selection/return code and 78 executable C bytes. The ID goes to the old producer slot before the total, producer cursor, and optional statistic are updated. The release still tail-returns to the true original caller. Eighteen rehashed changes outside the contract were refused. |
| [Stationary reference](REFERENCE.json) | Independently authored assembly reproduced all 128 bytes (42 instructions) of the original public function at its actual address. W25 retains 124 of these bytes unchanged. The 128 reference bytes are not another 128 new bytes in the image. |
| [Eight loader invocations](LOADER.json) | Candidate, repeat, and direct W24 parent produced their pinned CODE and initialized DATA. Five mixed-generation/corrupt pairs returned `-22` before copy or register I/O; both complete destination buffers kept their prefills. |
| [Selected RX order](ORDERING.json) | The earlier RX-publication hook, two fences, owner store and true continuation are present in actual copied CODE. This is separate from executing a pool return. The W24 outer service sections are unchanged. |

## What executed

- [24 paired public puts](RETURN.json) called the native acquire, hart-ID leaf, and release, with both enabled and absent statistics. All external reads/writes, field widths, table and SRAM bytes, expected ordering, and caller ABI matched. The earlier W22 return differential stopped at the lock helpers; these runs execute them. Hart 0 reads the emulator's native CSR; for other harts only that read-only identity is modeled. The ordinary matching status comes from an isolated fixture, not a physical interconnect.
- [Eight large-pool pairs](LARGE_POOL.json) use a configured 16,384-entry regular fixture. They check last and penultimate producer slots, final-word wrap, high valid ID `0x3fff`, optional statistics and full-table canaries. **W26 correction (2026-12-05):** this is not the regular cold-boot extent. The [builder and allocator traces](../2026-12-05-npu-pool-init/REPORT.md) distinguish the 28,672-entry regular pool from the 16,384-entry secondary pool. W25's fixture measurements are unchanged.
- [16 serialized chains](CHAIN.json) ran 476 complete CPU put/pop calls **per image**, checking the ownership partition after each call. The last resident slot is held back: an initially empty fixture had resident ID 0; putting ID 1 made ID 0 readable. The next pop was empty, and a later put made ID 1 readable. Treating this as immediate return of the submitted ID is wrong. Calls using different modeled hart identities were sequential; this is not a concurrent arbiter measurement.
- [26 paired observation points](PREFIX.json) stop before the status read or a later architectural store, or at the caller continuation. Before status, only the acquire request was issued: no reply, table access or release was credited. Later samples distinguish a table write from an advanced producer cursor and a CPU release store from a returned invocation. A write of an unchanged value is still a real store.
- [29 public outer-service cases](CONTINUITY.json) reran from the integrated entry on each loader pair. Full ordered external histories, ten final storage regions, actual helper/return links, instruction profiles and ABI compared equal. None called put. A static conditional target in the outer service is not a dynamic ID-return witness.
- [Two fresh cold resets](BOOT.json) matched 2,048 startup ID allocations, 8,192 descriptor effects, the inherited lock trace and L2 digest. The expanded per-hart probes observed seven shared acquire entries, seven shared release entries and 1,629 hart-ID leaf visits on each image. The public put, its post-acquire word, its epilogue, and the entire source window received **zero** entries. All eight harts remained parked. Shared synchronization calls alone do not establish which higher-level service ran.

All [12 direct OpenAI API workers](WORKERS.json) completed their distinct assignments with `gpt-6.2-sol` at `max`: 181 confirmed responses, no V2 workers. Their [network-isolated qualification](QUALIFIED.json) passed 191 tests without skips. The separate [actual-input checks](CHECKS.json) ran all twelve reviewers against loader bytes or CPU evidence. The 106-byte implementation footprint includes the replaced instruction; 98 individual raw CODE bytes actually differ. A retained transmit-consumer callsite is not evidence it ran: the selected consumer entry redirects before those original calls. No completion record was synthesized to exercise them.

The [production rebuild](PRODUCTION.json) matched CODE, DATA, manifest and all 23 component ELFs, and passed all 25 linked-image tests. The complete repository suite passed 636 tests. Production TX7, recovery/rollback images and the disconnected-board boundary are unchanged. No device generation completion, physical grant, TXFREE retirement, IRQ, new FIT, physical radio start or real-client result is claimed.

## Reproduction

Use the canonical WSL checkout with the pinned W24 inputs and offline toolchain. The runtime exports are private and must not already exist when using `--export`; omit that option for a comparison-only rerun.

```sh
repo=$(git rev-parse --show-toplevel)
export PYTHONPATH="$repo/tools:$repo/tests:$repo/tests/npu:$repo/.local/npu-reset/python-lib"
cd "$repo/research/checkpoints/2026-12-05-npu-id-return"
python3 -B return_pair.py --export "$XDG_RUNTIME_DIR/w1700k-id-return-25"
python3 -B reference.py --export "$XDG_RUNTIME_DIR/w1700k-id-return-25/reference.elf"
python3 -B return_loader.py --export "$XDG_RUNTIME_DIR/w1700k-id-return-25/loader-review"
python3 -B return_run.py
python3 -B large_pool.py
python3 -B return_chain.py
python3 -B return_prefix.py
python3 -B paired_outer.py
python3 -B return_boot.py
python3 -B evidence.py ordering
python3 -B evidence.py production
python3 -B return_workers.py qa
python3 -B return_reviews.py
```

`evidence.py linked --bundle PATH` verifies the private REA/Ghidra bundle of the candidate ELF. The [repository tests](../../../tests/test_npu_id_return.py) also run without the private firmware images. The raw images, CPU logs, hardware data, credentials and private worker requests are not published.
