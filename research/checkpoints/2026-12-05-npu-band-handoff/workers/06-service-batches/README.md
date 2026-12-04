# W22 `9da4` transaction oracle

This is a standalone RV32 test of the original service body, not a patch or a device test. `W23_PARENT` is the **experimental W22 CODE**, SHA-256 `e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54` (the W22 child, not the older file named `W22_PARENT` in the W22 comparison). The harness pins the whole local file before use, checks the caller and original-pop window hashes and the four direct call edges, then maps the unchanged CODE at `0x84000000`. There is no assembled stand-in or wrong-image fallback.

## Run locally

With Python 3 and Unicorn with RV32 support, from this directory:

```sh
export W23_PARENT=/path/to/local/W22.CODE
python -m unittest discover -v
python -m w22_ledger --case r1-9 --events
python -m w22_ledger --case all-busy-after-nine --helpers fixed --events
```

Omit `--case` to check the whole matrix. `--code` is an optional local path subject to the same pin. Missing or incorrect CODE is a test error, not a skip. No bytes from CODE are printed or included in this submission.

- `w22_oracle.py` builds bounded synthetic state and captures actual CPU instructions and stores. Both modes run `84009da4` and the original `84004c16`; only the decoded read-only `mhartid` read is supplied by the host. The semaphore accesses go to inert memory.
- `native` also runs the original `8400f1ea` and `8400f1b4` where admitted. `fixed` uses the checked, explicitly tagged successful handoff/index-publication contract at those same entries and resumes at the real links. It does not substitute for pop or modify the CODE. Both modes reject unknown execution; neither steps into an ungranted handoff.
- `w22_ledger.py` computes work and grouping from the initial fixture, not the observed branch results or the fixed-helper implementation. It compares an ordered ledger and final bytes of both RX rings, both TX descriptor/command arrays, globals, ID table and synthetic sinks, including untouched entries. The tests also compare the two modes' final memory and non-helper events.

## What the trace distinguishes

1. **Body credit vs. allocator:** the signed owner load precedes the selected ring's CPU `+0x104` increment. The original pop under the native `9e74 -> 4c16 -> 9e78` edge decides allocation and has its own counters, limit/bound reads, signed ID-table load and halfword read-index write. A miss is not a handoff result.
2. **Replacement vs. source:** on pop success the body writes the encoded replacement to `RX+8`, then `0x800` to `RX+4`. The `9eb6` handoff gets the *old* pointer, low-16-bit length, source ID from the old pointer relative to the pool, metadata at `RX+0x10`, and the stack output byte pointer. The handoff emits that band's output byte, command words, descriptor words and next halfword index; no payload memory is accessed.
3. **Three index observations:** the **RX last slot** is stored by the body at `9f54` (every eight) or `9f8c`/`9fc2` (partial). The **band next index** is copied to the selected 32-bit sink by `f1b4`, reached from `9f58` or `9f9e`. The trace checks the actual band and successful-count arguments; the original publisher uses the band, not the count. The **RX next cursor** is written separately at `9ef4`, even unchanged on an ordinary no-descriptor return. Service result `1` means a body publication, not packet completion.
4. A `read` or `write` has words `(address, width, value)`. CPU stores are checked in guest memory at the next boundary (the Unicorn write hook alone is pre-store); fixed writes are separate host effects with readback. `handoff-enter` gives call site, link, `a0..a4`, band, band index, current and successor status, and previous band byte. `publish-enter` gives call site, link, band, count and index. `pending` records local `s11` and the still-persisted cursor. An `edge` is an observation of the real caller transfer, not a claim the destination returned.

## Fixtures and asserted paths

| Fixture | Expected distinguishing observations |
|---|---|
| `r0-*`, `r1-*` with `1`, `7`, `8`, `9` | Tail 1; tail 7; exactly one full group; full group then tail 1. The single case advances both RX and selected band from the last slot to zero and takes the partial-wrap store. The eight-entry group can publish RX slot 1023 and band next index zero. The seven-entry tests deliberately select a band different from the RX ring. Band capacities are 512 and 1024, independently of the RX ring capacity 1024. |
| `r0-127`, `r1-128`, `r1-cap129`, `r1-cap-u32` | Requests 127, 128, 129 and `0xffffffff` produce 127, 128, 128 and 128 successful handoffs. Descriptors and IDs are still available, and the following descriptor remains unvisited. Positive sequences also wrap the original ID table. |
| `r0-none`, `r1-none`, `short-input` | An initial nonnegative owner stops before credit/pop/publication, with unchanged cursor written back and result 0. With a prefix of three, the next nonnegative owner ends the loop and produces only a partial publication. |
| `r0-empty`, `r1-empty`, `empty-on-four/eight/nine` | Original pop observes its bound and returns `-1`; caller and allocator miss accounting stay separate. The failed slot gets a status-only rearm, keeps its old pointer and never enters the handoff. A partial group with no successes skips `f1b4`; an eighth-attempt miss still calls the full-group publisher with count 7. A ninth-attempt miss publishes another RX last slot but no second band index. |
| `all-busy-first`, `all-busy-after-nine` | No band has an admissible pair at the stop: each has its legal spare and an outstanding successor. The first case reaches `f1ea` with no prior handoff. In the second, ten credits, pops and replacements precede the stop, but only nine handoffs have returned. RX last-slot 1023 and band index 5 were published after eight; band RAM index is now 6. Local RX index is 1; the persisted cursor is still 1016. No tail publication, pending TX write, helper return or service epilogue is fabricated. |

“All busy” means no enqueue grant on either band, not an impossible forced full-ring image. The busy fixtures seed contiguous, outstanding entries with distinct synthetic owners and retain a spare slot. They never change outstanding status to available during a run. The emulation stops *before the first instruction* of the denied handoff at `0x8400f1ea`, with native link `0x84009eba`. This preserves work already done by the body without inventing a return, rollback or drain.

## Evidence and limits

Source basis: s1 supplies the input identity and scope; s2 gives admission, store ordering, links and batching; s3 gives actual publisher behavior; s4 gives the original pop and semaphore accesses; s5 gives both fast TX admissions and the command/descriptor format. s6 records the earlier one-descriptor sandbox pattern and s7 its window hashes and prior receipts. This implementation does not import the earlier worker. Fixtures, helper contracts and predictions are derived from those sources. The new suite was **not run in the source-staging environment**; this is not a new execution receipt.

Only ordinary RX rings 0 and 1 and positive budgets are exercised. Diagnostics, busy waits/override, readback retry, allocator put-back, other callers, mixed-band groups, startup, and physical scheduling are outside scope. A modeled memory change and a guest CPU store are not evidence of device acceptance, IRQ, packet delivery or per-engine retirement. There is no device contact, hardware response, completion injection or reclaim operation.
