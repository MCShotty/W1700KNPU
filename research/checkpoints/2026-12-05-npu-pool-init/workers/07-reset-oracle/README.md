# W26: independent oracle for the `0x84004e1c` pre-use reset

This checks **only** the secondary table. The caller must explicitly declare a healthy initialized pre-use CPU-owned fixture with zero outstanding ownership for that table: no clients, tokens, in-flight work, or device claims. Cursor equality is neither required nor evidence of quiescence. Nothing here establishes ownership, contacts a device, forces a grant, executes a failed lock, or resolves a physical endpoint.

## What the sources show

| Evidence | Scope |
|---|---|
| `s1:3,5,7`, `s2:28–54` | The native public body acquires A (`0x3e901ba8`) then B (`0x3e901b9c`), reads the 32-bit secondary pointer at `gp+0x7e0`, and stores `i` as a halfword to `base+2*i` for `i=0..0x3fff`. It clears halfwords at `0x3e901ba4` then `gp+0x7d8`, releases A, then tail-releases B with the incoming caller link. The separate regular table at `gp+0x7dc` is not used. Its `0x7000` fixture extent is not an inferred live limit. |
| `s3`, `s4:16–29` | Prior offline fixtures and the pending-access convention. A cut does not retire the pending effect or imply a return. No helper substitutions or prior model outputs from those tools are evidence here. |
| `s5:3–9`, `s6:97–109`, `s8:24–53,80–174`, `s9:25–36,52–76` | The canonical published-pair loader and ordinary public CPU runner provide initial bytes, complete mapped access records and snapshots, actual lock/caller marks, and linked-source marks. Its fresh secondary seed is `(13*i+37) % 0x4000` with distinct cursors `71,94` and two placements. `s11` and `s12` are record examples, not substitutes for fresh runner inputs. |
| `s7:51–103,109–126`, `s16` | The cold boot observation is a different entry. The expanded producer records 15 fixed-field stores, three getter selectors and links, three fills, the resident reads/waits, and whether pointer publications matched returned pointers. |

## Standalone oracle and synthetic tests

Python 3.10+. With no `W26_ACTUAL=1`, run `python3 -m unittest -v test_w26_reset test_actual_reset`. This uses only standard-library modules and scripted data; the actual test is skipped. No emulator, binary input, network, device, or environment variable is needed for baseline tests. Tests have not been run for this proposal.

```python
from w26_reset import Cut, Ownership, Phase, Prior, expected_events, make_fixture, predict

fixture = make_fixture(
    Ownership(initialized=True, pre_use=True, cpu_owned=True, healthy=True, outstanding=0),
    prior=Prior.WRAPPED,
)
cut = Cut(Phase.BEFORE_FILL_STORE, stores=8192)
state_prediction = predict(fixture, cut)
row_predictions = expected_events(fixture, cut)
```

The synthetic factory supplies a complete rotation `(i+1) % 0x4000` or affine permutation `(5*i+7) % 0x4000`. A custom `Fixture` takes a checked `Layout`, explicit `Ownership`, and an immutable `Image` with every secondary ID present once and the two cursor seeds independently in range. `Image` includes 32 bytes on each side of both full table spans, the global cursor plus its high-half sentinel, and the GP cursor, high-half sentinel, and two pointer cells. The regular span is opaque unchanged data.

Keep captures separate from predictions. Pass `Observation(before, retired_rows, after, recorded_pc, observed_caller_arrival)` to `verify(fixture, cut, observation)`. `verify` checks events once in order and compares all snapshot bytes, including the closed-form identity prefix, exact old suffix, cursor cells, guards, and regular bytes. It uses at most `0x4008` event pulls including the EOF/extra probe, and does not materialize the event stream. A different effect, extra same-value access, wrong halt PC, or wrong after-image fails. The body records are `('r'/'w', address, width, value)` and `('call', helper_pc, descriptor, actual_link)`, including the tail transfer. This projection excludes helper internals and private ABI stack traffic; it is not a lock model. Capture buffering is outside the core oracle.

| Cut | Next native PC | Retired body effects |
|---|---|---|
| `BEFORE_TABLE_LOAD` | `0x84004e3c` | Two acquire transfers; no pointer read. |
| `BEFORE_FILL_STORE`, `stores=k` (`0 <= k < 0x4000`) | `0x84004e42` | Both acquires, pointer load, and exactly `k` stores. Both cursors unchanged. |
| `BEFORE_GLOBAL_CLEAR` | `0x84004e5a` | Full fill; both clears pending. |
| `BEFORE_GP_CLEAR` | `0x84004e5e` | Full fill; only the global cursor cleared. |
| `BEFORE_RELEASE_A` | `0x84004e62` | Both cursors cleared; both releases pending. |
| `BEFORE_TAIL_B` | `0x84004e72` | A released; B pending. Not a return. |
| `CALLER` | fixture caller link | Both releases in order, with independently observed caller arrival. |

These are instruction-entry prefixes. Partial cuts do not return and never credit their pending instruction. In particular the native fill and cursor sequence has no intervening data read; these observations do not assume one or inject one. For a linked fill cut, `linked_store_pc=` takes a separately established store PC in the W26 window; it must not be guessed from the reported halt.

## Optional canonical-input adapter

In the provisioned isolated host sandbox, run `W26_ACTUAL=1 python3 -m unittest -v test_actual_reset`, or use `W26_ACTUAL=1 python3 actual_reset.py` for compact JSON. `W26_HERE` names the canonical checkpoint. The adapter calls `pool_pair.views()` (or uses its canonical export layout when the supplied `W26_PARENT_CODE` and `W26_CHILD_CODE` point there) and checks the published W25/W26 pins. It imports the canonical modules only on opt-in. It needs no separate reference ELF and emits no input blobs, backing addresses, or raw event list.

For each placement, `pool_reset.compare(images, Scene(hart=0, ...), build['symbols'], stop=..., chain=False)` creates fresh fixtures for a full public return and five cuts: before the first, middle and last halfword store and before each cursor clear. There is no chained W25 call, replay of `HANDOFF.json`, or post-entry injection. The adapter checks **every original halfword** against the seed, the complete initial and unchanged regular region, every byte of both mapped guard bands (256 before and 3840 after each span), and all mapped ordinary RAM except the retired cursor halfwords. It then uses the independent oracle on **both** observations to check each access, each retired index value and the exact unretired suffix. The linked store PC comes from the pinned child's bounded `w26_index_fill` symbol, not the captured stop PC. The adapter validates the recorded helper/caller marks and associates each helper transfer with its descriptor read in the ordered access stream. `compare` itself verifies true arguments and exact helper-interior traffic. No new runner hooks or helper models are installed by the adapter.

The JSON keeps `public_reset` separate from `recorded_boot`. The latter checks the on-disk `BOOT.json` schema and its matching `PAIR.json` and published cohort hashes, then checks the recorded getter, fill, wait/read and downstream counts. If an expanded sequence is present, both sides must have it, report matching pointer publications, and agree on the sequence with all 15 fixed-field stores. A legacy record without a sequence is labeled as such; it contributes no expanded store count. The reported BOOT digest is provenance for the record read, not a hard-coded acceptance pin. Cold entry is not rerun by this adapter. None of this is a live reset, device quiescence, external retirement, or deployment result.

## Reset-only assembly proposal

`w26_reset.S` and `w26_reset_fill.c` are offline relocatable source, **not** inputs to `actual_inputs()`. Following `s1:7`, `s2:36–54`, and the reset path in `s17:17–56,88–100` / `s18:6–16`, link `.w26_reset_site` at `0x84004e42` as exactly one four-byte non-linking `jal` in place of the original `sh`. Place `.w26_reset_route` and `.text.w26_reset_fill` in an assigned disjoint slot of `[0x84059000, 0x84059800)` and define absolute `__w26_reset_rejoin = 0x84004e4e`. Use ordinary freestanding RV32IMAC/ILP32 without relaxation (cf. `s6:26–32`). The route preserves the ABI frame and caller-saved registers other than the native exit values of `a4` and `a5`; the C loop performs volatile halfword stores. Public entry, helper calls, both clears, epilogue, tail jump, and the three boot sites stay untouched. This source has not been built or linked here. Any offline integration must still verify placements, instruction width, continuation, ABI liveness, and ordered stores.
