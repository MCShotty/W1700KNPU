# Ordinary band-handoff chronology checker

This standard-library Python 3.10+ checker validates a finite observation of **one** original `84009da4` CPU invocation, including its ordinary `84004c16`, `8400f1ea`, and `8400f1b4` subcalls. It never executes firmware, changes a ring, supplies a load value, acknowledges an IRQ, or contacts hardware. A checked CPU return is not DMA completion, an ownership release, or Linux RX delivery.

```sh
python3 fixtures.py wrap0 > sample.json
python3 chronology.py sample.json
python3 fixtures.py ninth-busy | python3 chronology.py -
python3 -m unittest -v
```

The CLI prints a JSON report and exits 0 for any of the **three** valid outcomes below; scripts must read `outcome`, not treat exit 0 as return. Invalid input exits 1 with a diagnostic. The library entry points are `parse_trace(raw) -> Trace` and `check(trace) -> Report`; pass untrusted data through the parser. `InvalidTrace` is the validation exception.

## Input: `band-chronology/1`

The file is one JSON object with exactly `format`, `context`, `events`, and `end`. This minimal example has captured the entry only:

```json
{
  "format": "band-chronology/1",
  "context": {"cpu": 2, "gp": "0x3e909000", "sp": "0x3e940000", "link": "0x84001000"},
  "events": [{"kind": "entry", "seq": 100, "cpu": 2, "pc": "0x84009da4", "args": [1, 1]}],
  "end": {"kind": "prefix"}
}
```

* `context` is captured at entry: full CPU/hart ID, entry `gp`, pre-prologue `sp`, and caller return address `link`. Every protocol event must originate on that exact CPU. The lock request/release values encode only its low eight bits; that does not weaken the origin check. The documented ordinary service is on core 2 (s1); the observed hart, served RX ring, and outgoing TX band are different fields, not interchangeable IDs.
* Every row has `kind`, `seq` (unsigned 64-bit), and `cpu`. The given order must be strictly increasing in `seq`; gaps are fine. Other numbers are unsigned 32-bit unless narrowed by width. JSON integers or `0x`-prefixed hex strings are accepted, not booleans, negative numbers, or floats. PCs and targets are full, even byte addresses; `gp` and `sp` are aligned to 4 and 16. Addresses and access widths must be naturally aligned. Unknown/extra fields are errors.

| `kind` | Additional fields | Meaning |
|---|---|---|
| `entry` | `pc`, `args` | At `0x84009da4`, entry `a0, a1` = served ring (0 or 1), budget. |
| `load`, `store` | `pc`, `address`, `width`, `value` | CPU observation, width in bytes (1, 2, or 4); `value` is the raw width-sized data, not a sign-extended register. A store row is not by itself a readback. |
| `call` | `pc`, `target`, `args` | Original call instruction and actual destination. Project only the used argument words in order (`[]`, 5 words, or 2 words for pop, handoff, or publisher). |
| `return` | `pc`, `target`, `a0` | Return instruction and its actual continuation; scalar `a0` is an RV32 bit pattern, e.g. `0xffffffff`, not `-1`. Use `null` for the void publisher's `a0`. |
| `message_irq_ack` | `irq` | Optional independently classified observer annotation with its own CPU and sequence. Its presence, even on the invocation CPU, satisfies no call, memory, or engine obligation. No `peer_completion` kind is admitted. |

`end` is exactly one of:

* `{"kind":"returned"}` — the service return and every required projected observation must be present.
* `{"kind":"prefix"}` — a cut before the next required observation, including an unknown/ungranted access **before** obtaining a value. The report names the next required observation in `frontier`. No end-of-trace default load, completion, return, or deferred publication is supplied.
* `{"kind":"blocked","reason":"tx-current"}` (or `tx-next`, `tx-readback`, `rx-diagnostic`) — the last protocol observation must actually witness that boundary. These are a nonnegative current owner word, a nonnegative look-ahead owner word, a negative post-store owner word, or a diagnostic guard of 1 after an ineligible RX probe, respectively. Stop at the witness, before polling/retries or the unsupported branch. No subsequent protocol event is legal after the witness. Independent ack annotations do not change it.

`outgoing_progress`, `rx_publications`, and `band_publications` report **observed** stores, with `seq` and either `ring` or `band`. An already published batch can legitimately remain visible when a later packet blocks; the blocked packet earns no future publication. `outgoing_ownership_stores` and `matching_owner_readbacks` are separate counts. `rx_software_cursor` and `cpu_return` are null until the respective observation. `peer_completion` is always `not-assessed`. Even a prefix with all publications and the final RX cursor store is still a prefix if it lacks the CPU return.

## Projection and independent checks

This is a lossless **protocol projection**, not an instruction stream format or a converter for the two prior JSON receipts. Record the selected observations below in order, including all instances, wrong values/addresses at selected sites, and unexpected accesses to watched protocol state. Do not discard extras based on expected values, re-pair operations by address, or filter a wrong-lane write into an ack. Unrelated spills, statistics, and arithmetic instructions are not protocol rows. The collector, observation attribution, genuine capture boundary, and admission to the supplied nonaliasing layout are trusted inputs. The checker cannot discover dropped rows or authenticate a coherently forged trace. Repeated observations of stable RAM must agree with prior observations or intervening projected stores; this is never a substitute for a read. MMIO is not shadowed. No concurrent owner/queue changes are modeled in this standalone profile.

PCs below are offsets from `0x84000000`. Accesses are words unless marked byte or halfword.

1. **RX and runtime pop (s2, s3).** Record entry, `9db2` RX software cursor load at `gp+0x3d4+4*ring`, `9de0` zero byte at `sp-0x45`, and `9de8` load of the ring base from `0x3e901f28+4*ring`. The RX slot is `base+32*cursor`, modulo the RV32 address width. At `9e2e`, the sign of slot `+4` decides eligibility; take its low 16 bits as the handoff length if eligible. The ineligible branch reads `9fac` (`0x3e904640`) before the normal exit path. The eligible branch loads the pool word at `9e6a` and old pointer at `9e6e` before calling `4c16` at `9e74` (continuation `9e78`).

   Capture `4c22` (selector at `0x3e901bb8`), `4c40` (lock request), `4c44` (lock read, not a completion test), `4c4a` (head at `0x3e901bb4`, halfword), `4c52` (`gp-0x7e8`, wrap comparison), and `4c72` (`gp+0x7ec`, halfword). The address lane is `(selector & 31)*4`. The next head is `(head+1)&0xffff`, reset to zero if equal to the configured wrap word. On the observed-empty path require `4cc6` then `4cca` and no ID load/head store. Otherwise require `4c94` (`gp+0x7dc`, table pointer), `4c9a` (ID halfword at `table+2*head`), `4ca2` (head halfword store), `4cb0` (unlock), and `4cb2` (signed halfword return). A consumed `0xffff` advances the pop head and still returns the same sentinel as empty.

   With the sentinel, the caller only rearms the slot at `9f3e`; no replacement or handoff. Otherwise observe its pool reload at `9e80`, then `9e9e` (slot `+8` replacement) and `9eaa` (slot `+4` rearm `0x800`). The replacement pointer uses the **popped** signed ID, `((pool_after + (pop_id << 11)) & 0x3fffffff) | 0x80000000`. The **old** ID is the low 16 bits of `((old - pool_before) & 0xffffffff) >> 11`. The well-formed profile also rejects an old/replacement alias. Call `9eb6 -> f1ea` with the raw old pointer, 16-bit length, sign extension of the old ID, slot `+0x10`, and the result-byte pointer. The ordinary successful return is `f45e -> 9eba`, `a0=0`.

2. **Outgoing gates and stores (s4).** `f1f0` and `f266` load metadata words from RX `+0x10` and `+0x18`. Bit 25 of the first word chooses the outgoing band; the served ring never chooses it. Observe the following band-dependent sequence:

   | Observation | Band 0 (512 slots) | Band 1 (1024 slots) |
   |---|---|---|
   | Descriptor-base pointer read | `f26c`, `0x3e9021ec` | `f2e6`, `0x3e90459c` |
   | Header-base pointer read | `f270`, `0x3e901f38` | `f2e8`, `0x3e902abc` |
   | Cursor read (halfword) | `f278`, `0x3e903978` | `f2f0`, `0x3e9021f4` |
   | Save band (byte), probe current owner | `f286`, `f28c` | `f2fe`, `f304` |
   | Reload descriptor base, probe next owner | `f348`, `f34e` | `f37c`, `f380` |
   | Reload cursor, store next (halfword) | `f4c8`, `f4de` or wrap `f520` | `f4ea`, `f500` or wrap `f514` |

   Check descriptor stride `0x10`, header stride `0x80`, and owner words at descriptor `+4`; both the current and modular next owner must be observed negative before metadata stores. The stores must be ordered `f3ae` (header `+0x24`, `0x210000 | route<<8 | tag2[30:24]`), `f3b6` (`+0x20`, old ID in bits 31:16, `tag2[31]` in bit 2, literal `0x180`), `f3ca` (`+0x28`, code shifted 16 OR 8, or `0x0fff0008` for code `0x7ff`), `f3da` (`+0x30`, raw old pointer), and `f3de` (`+0x34`, low 12 bits of length). `route` is bits 29:26 and `code` bits 24:14 of the first tag word. Then require `f3e8` (descriptor `+0`, header pointer masked to 29 bits), `f3ea` (`+8`, zero), and `f3ee` (`+4`, `0x40800000`). Only after the **observed** `f3f0` load back from `+4` may outgoing progress and the handoff return follow. The native fast path tests sign at readback; this ordinary stable profile additionally requires the written word to match. It does not authorize an unexpected clear-sign read or a retry after a negative read.

3. **Later publications (s2, s5).** Use the original unsigned budget logic (cap at 128, attempt the initial eligibility check even at zero, decrement on success modulo 32 bits). Each successful handoff or pop refusal rearms one RX slot. After eight processed slots, `9f4c` reads the band byte, `9f54` publishes the just-processed RX index, then `9f58 -> f1b4 -> 9f5c`. A nonempty tail writes the last processed index at `9f8c` on wrap or `9fc2` otherwise; if it had any successes it then reads the byte at `9f96` and calls `9f9e -> f1b4 -> 9fa2`. The RX CPU-index address is `0x1fb50908+0x10*ring`, not the RX DMA-index address. At either call, `a0` is the most recent handoff's band, and `a1` counts successes in that group/tail, not successes per band. Mixed bands do not imply one call for every band. Observe the selected publisher's register-base read (`f1be` from `0x3e904700` or `f1dc` from `0x3e9046fc`), selected software cursor read (`f1c4` or `f1e2`, halfword), and `+8` CPU-index store (`f1c8` or `f1e6`) with that cursor. Return at `f1ca` or `f1e8`. At service exit observe `9ef4` (next RX software cursor), then `9f12` (return 1 iff there was an RX publication).

## Evidence, fixtures, and limits

* **s1** defines the ordinary call sites, CPU-only scope and stop boundary. **s2** lines 156–293, **s3** lines 41–103, **s4** lines 184–350 and 421–455, and **s5** lines 26–44 supply the checks above. These are source-derived expectations, not execution results. The original code's busy-loop, abort, debug and retry paths are not a route to qualify publication here; if a collection reaches the first blocking witness, stop. Inputs cover the two evidenced served rings (0 and 1) and both independently chosen outgoing bands. The nonaliasing, legitimately available configuration is a premise; this does not validate memory mapping, arbiter success, CPU/device memory ordering, or the state of unobserved engines.
* **s6** is a summary of a separate isolated caller/pop experiment; in particular its `occupied-ffff` consumed/refused counts differ. Its publication entries are not templates for the native service or proof of peer progress. **s7** is a stopped, emulated callback access receipt with hart attribution, selected empty engine/register intersections, and no `npu_admission_retire_irq` entry for those callbacks. It is not a multi-engine timeline and does not supply a general PC/address signature for completion or message acknowledgment. The optional annotation must come from an independent observer; the checker does not relabel a store from the receipt as either event.
* `fixtures.py` transcribes literal expected metadata, raw IDs, pointers, cursor values, and publications without importing the checker. The observations are synthetic examples, not device inputs or evidence of a generated READY/IRQ/drain. Cases include each band wrap, RX wrap, idle, both pop refusals, an eighth-slot refusal, mixed-band batch and tail, a busy current slot, a blocked ninth handoff with earlier publications, and a cut before readback. `test_chronology.py` asserts those facts, cuts a complete capture at every event boundary, and mutates origins, addresses, values, calls/links, order, presence, and stop claims. Reordering mutations renumber `seq` to exercise the actual chronology checks. The files have **not** been executed here.
