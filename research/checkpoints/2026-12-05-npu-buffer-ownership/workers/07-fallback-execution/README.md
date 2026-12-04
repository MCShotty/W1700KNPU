# Ordinary 4ff8 allocation differential

Run from this directory with Python 3.10+, RV32-capable Unicorn, and a hosted C11 compiler (`CC`, default `cc`). Use the existing local flat CODE paths, not containers, DATA, or startup ELFs:

```sh
W22_TX7=/local/tx7.code W22_PARENT=/local/w20.code python3 -m unittest -v test_catalog_diff
W22_TX7=/local/tx7.code W22_PARENT=/local/w20.code python3 catalog_diff.py
```

The full suite requires both files and fails on missing or mismatched input; there are no raw-case skips. `python3 -m unittest -v test_catalog_diff.SyntheticCTests` runs only the C fixtures, without ROM or Unicorn. The compiler outputs are temporary. The report command emits inventory facts, exact exhaustion certificates, branch counts, and trace hashes, not image bytes. The unchanged full CODE pins (s1) are:

| Input | SHA-256 |
|---|---|
| `W22_TX7` | `3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b` |
| `W22_PARENT` (corrected W20) | `9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e` |

## Contract and coverage

`Request` and `routine.h` describe RV32 words: `a0` is an ordinary kind, `a1` is selector 1 for `0x00..0x80` and 0 for `0x81..0xff` (s3). Native requests additionally require a matching ROM definition. The return in `a0` is a raw address word; `0x3e878000` is the raw refusal, not the outer wrapper's null. Only `0x84004ff8` is invoked. No dispatcher, guard, boot route, or ROM instruction is patched or called out of context.

* **ROM audit:** After validating each entire file, decode the pointer-slot base and read both actual definition lists through their first `0xffff` (s2:127–149; CODE base from s8:815–818). Check the 6 upper and 18 lower entries, 32-byte alignment tags, 4-byte minimum, 303168-byte maximum, and 753176-byte total reported by the host. Verify no defined zero-size row. Compute and check the exact complement in each selector band: 232 ordinary *numbers* have no row, not 232 legitimate native requests. No absent key is invoked and no rows are manufactured.
* **Native differential:** Fresh zero count, cursor, attempts and table per history; all subsequent state comes from calls. Replay 25 positive histories per view, including every definition, both groups, zero cursor, positive cursor with/without rounding, and first/later cache hits. Compare raw return, saved registers/SP, ordered 8-byte slots and the entire metadata snapshot, including unused slots and padding. Match ordered ROM and metadata reads/stores and boundary arguments against adapted s4 C. Check halfword kind and word address/count/cursor/attempt accesses, attempt increment on new lookups and no such access on hits. The bump cursor is a high-water measure in these bounded defined histories, not in a synthetic miss.
* **Synthetic only:** `test.c` has its own tables. It checks a defined size-zero record (not a miss), a sentinel miss plus cached zero, a naturally filled start-refusal case, and a naturally filled joint cursor/count quota case including quota before a hit. It tests carry beyond 255 by repeated bounded refusals and uses a C-only attempt-word fast-forward in that same fixed state to test 32-bit wrap. It also checks five diagnostic arguments even on start refusal. None of these fixture rows or counter values enter native state.

## Exhaustion proof and replay

For a bounded prefix of distinct positive tag-0 kinds, let `r` be its next rounded cursor. A successful insert has raw end `r + size`, so the new rounded cursor is `r + align32(size)`. Cache hits leave it fixed. A set can be placed from fresh state with all extents in bounds iff its sum of these rounded weights is at most 491520: in any order each proper prefix has strictly smaller weight, a new start is at most `POOL-32`, and the end is at most the next rounded cursor. The native code itself checks **start**, not extent end (s2:192–247); this harness preflights and never uses an extent-crossing commit to induce a later failure.

* **Joint quota (`0x84005182`):** requires both `used >= 491520` and `count >= 100`. At most 24 distinct defined kinds can commit; hits and refusals cannot create records. Unreachable in scope, zero native quota executions.
* **Start-bound (`0x84005150`):** with bounded state and 32-byte starts, the guard rejects exactly a new request whose next rounded cursor is 491520. At least one other kind remains if such a prefix fits, because the total rounded weight exceeds the pool. The test counts exact full subsets in 32-byte units by descending 0/1 DP and independently enumerates sums of the two halves to cross-check full/bounded counts and the maximum. It reports the maximal rounded prefix, gap, tight maximum bounded entry count, and witness. It replays that prefix either way. With a full witness, it verifies two actual start-bound returns around a cached hit; without one, it proves a positive gap and verifies only the bounded prefix and hit, with zero executed refusals. Aggregate size above the pool is not proof of an executed refusal.

## Evidence limits

The inventory figures and earlier test outcome are host-supplied observations; the revised tests and numeric subset results have not been run or observed in this submission. No start-bound execution is claimed until the local trace verifies it. Raw code executes the allocator's actual JALs. At the three listed sync/diagnostic entries the emulator stops before the helper body, records live arguments and link, and resumes at that link with a modeled scalar return. This is a serial boundary model, not semaphore port/read completion, a grant, log output, or proof of physical exclusion. There is no device interaction, payload memory use, concurrency, startup/gate proof, or native near-wrap experiment. s5 informs normal extent bounds; s6 informs the isolated ABI harness; s7/s8 are integration context, not substitutes for the two raw tests.
