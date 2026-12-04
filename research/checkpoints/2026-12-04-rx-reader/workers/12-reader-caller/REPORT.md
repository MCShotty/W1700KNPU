# Original indication reader: caller, continuation, and admission boundary

**Selected-image correction.** The load/branch pairs below describe
the stock listing. TX7 replaces all three at cd3e, cd8a and cd9e with checked
JALs. The integrated extractor validates their actual targets. Its selected
callsite replay ends before either return-path gate, and the separate
[cold trace](../../HART6.json) observes the startup gate without overriding
it. See [POLL.json](../../POLL.json) for the measured return branches.

**Evidence status.** The caller and contracts below are from the scoped assembly listings; the cold-owner values are prior checked-in emulation receipts. The host reports a 1,099,244-byte selected CODE publication. The revised extractor and tests have not been run here. Table entries for fixture outcomes are assertions for the host rerun, not new device or scheduling observations.

## Original caller and services

The authoritative caller is **`worker_8400cd1a`**, startup log name `eagle_handle_ind_cmd_ring_part1` (s9). Its independently identified text is `[0x8400cd1a,0x8400cdc6)`, 172 bytes / 62 instruction starts. `0x8400cd2e`–`0x8400cd3a` set up the addresses `0x3e9046f0` (`s1`) and `0x3e9046ec` (`a4`). At `0x8400cd3e`–`0x8400cd44` the worker requires both 32-bit cells nonzero, short-circuiting back to `0x8400cd3e` on zero. This is a local startup condition, not a dispatcher contract. The 100,000-iteration startup wait precedes the log call at `0x8400cd7e` to `0x840048f4`. `0x8400cd82`–`0x8400cd88` initialize `s0=999`, `[sp+0x10]=0`, `s2=0x2000` (s9:42–80).

| PC (prefix `0x8400`) | Little-endian bytes | Contract from s9, checked against selected CODE |
|---|---|---|
| `cd8a` / `cd8c` | `9c40` / `99cb` | `c.lw a5,0(s1)` reads `0x3e9046f0`; `c.beqz a5,cda2` is **taken** on zero, otherwise falls to `cd8e`. |
| `cd8e` | `eff06fcf` | `jal ra,0x8400c284`; link address `0x8400cd92`. Reader polls globals; no explicit argument is required. |
| `cd92` | `65dd` | `c.beqz a0,cd8a`: `a0=0` **takes** the immediate repoll edge; `a0=1` **falls through** to `cd94`. A repoll is not an unconditional second call. |
| `cd94`, `cd98`/`cd9a`/`cd9c` | `93070971`, `fd17`/`3ece`/`f5ff` | `s2+0x710=10000`, decrement, store to `[sp+0x1c]`, repeat while nonzero. After the final zero, the branch falls through to `cd9e`. |
| `cd9e` / `cda0` | `9c40` / `fdf7` | Reload the same cell; `c.bnez a5,cd8e` re-enters the callsite only when nonzero, else falls to `cda2`. |

The zero-run-cell path `0x8400cda2`–`0x8400cdc4` does a separate 1,000-iteration idle wait and goes back to `0x8400cd8a` (s9:91–103). Neither the full idle loop nor the startup wait is needed for the caller fixture.

**Reader `0x8400c284`.** `0x8400c2bc` increments `*[0x3e901f18]+0x144` even on a miss. The current 8-byte indication is at `*[0x3e902aa0] + 8 * [0x3e901fd4]`, index `0..1535`. At `0x8400c2de`, word 1 bits 31:29 differing from the byte at `0x3e904590` branches to the epilogue with `a0=1`, no cursor advance, no ACK. On a match `0x8400c2f2` increments `stats+0x148`; `0x8400c318` skips records when word 1 low 13 bits are zero. Index advances modulo 1536 at `0x8400c4a8` and wrap advances phase modulo eight at `0x8400c934`. A nonmatching address-table tag can increment `stats+0x14c` and invalidate the entry (`0x8400c3e6`/`0x8400c3ec`) while still consuming the indication. `0x8400c4d0` sets `a0=0` on consumption, including both no-record cases. All these paths return at `0x8400c506`. The address ACK uses `*[0x3e904610]` (`0x8400c412` per-four; `0x8400c4a0` trailing); the index batch byte `0x3e903908` drives the separate `0x8400c4e0` store to `*[0x3e902a9c]+8`. Thus consumption is not enqueue or host delivery (s2:287–348,353–405,468–474,528–573,919,935–939).

**Auxiliary comparison: `worker_8400c9b0`** (`eagle_handle_rro_msdu_pg_ring`, s3:68–187). Its startup polls nonzero cells `0x3e901f44`, `0x3e903954`, `0x3e902ce8`, `0x3e9046ec`; it has a 100,000-iteration wait and log at `0x8400ca38`. Each service uses `a0 = *(*ptr_cell + 0xc)` as a producer snapshot and `a1 = sp+8` pointing to its in/out cursor. It calls on cursor inequality with a `0x2400` call budget per slice. It reloads `[sp+8]` after the call, tests budget and cursor rather than return `a0`, and commits the cursor. After the third service it backs off 50,000 counts and `0x8400cb0c` returns to `0x8400ca72`. These are caller-side contracts, not claims about the helper bodies.

| Link | Service | Pointer cell | Cursor cell | Commit PC |
|---|---|---|---|---|
| `0x8400ca88` | `0x8400bfba` | `0x3e90395c` | `0x3e904580` | `0x8400ca9e` |
| `0x8400cab8` | `0x8400c0a8` | `0x3e902a80` | `0x3e902ac8` | `0x8400cace` |
| `0x8400cae8` | `0x8400c196` | `0x3e904630` | `0x3e904598` | `0x8400cafe` |

## Bound inputs and checkable replay

Use the repository's offline checkpoint/loader toolchain and RV32 Unicorn. `reader_build.published()` runs in a fresh temporary directory; only its **selected loader-published pair** is used (s1:18–25, s10:14–25). Verify both hashes against the ingress selected pin, not the owner receipt's pin or either replacement pair. Do not use raw DATA or the reader redirect to `0x84054400`. JSON includes full CODE/DATA sizes and SHA-256, the actual caller span bytes/digest and the link/return window. Decoding walks only the known 172-byte span at actual instruction boundaries; fixed reader anchors are checked directly. There is no firmware sweep, halfword search, or fallback. The entire CODE and DATA are mapped unchanged initially via s4's `Guest`; the span is not an emulator image.

The fixture uses s4's bounded native FIFO initialization (stop before the stats allocator, use private mapped stats pages), bootstrap `gp`, and mature producer input geometry (s4:52–101,137–160,193–224). It does **not** call the helper that writes `FLAG`. Each case gets fresh RAM. The mapped ring at `0x45000000` uses slot `0x45002ff8` (index 1535), phase 7, batch byte 127. Word 0 is `0x04150400` (serial `0x415`, special table ID `0x400`); word 1 varies below. Table entry `0x451000a8` binds block `0x47400180` (alias `0x87400180`), two records with table tag 1 or stale tag 2. The well-formed record case uses source IDs 7 and 13, 984/816-byte fragments (s4 `stimulus(0)`), staging `127/127` and initialized recycle cursor 8191. `input` reports slot and address-entry bytes plus block and fragment hashes. Local ACK targets are inert guest RAM `0x47600000` and `0x47600108`. The cache instruction uses s4's checked shim. No consumer, host publish or DMA completion is executed.

| Trial | Word 1 | `a0` | Attempt/match/address-miss deltas | Index/phase/batch after | Port stores / staging |
|---|---|---:|---|---|---|
| Phase miss | `0x00000001` | 1 | `1/0/0` | `1535/7/127` | None, no enqueue |
| Matched, count zero | `0xe0000000` | 0 | `1/1/0` | `0/0/0` | Index 1535 only, no enqueue |
| Matched, stale address tag | `0xe0000001` | 0 | `1/1/1` | `0/0/0` | `0x04150400`, index 1535; tag becomes `0xff`, no enqueue |
| Matched, valid records | `0xe0000001` | 0 | `1/1/0` | `0/0/0` | Same ACKs; two enqueues at `0x8400c900`, staging input `127→1`, recycle entry 3 and cursor `8191→0` |

`entry` executes the native cell-address setup and one startup poll prefix on untouched words, then **explicitly** starts the post-log loop setup to obtain the real `s0/s1/s2`. It executes `cd8a`/`cd8c`: the load reports actual address/width and loaded value, and the branch reports operands, taken status and executed successor. If that local probe does not reach `cd8e`, the link trial is explicitly entered there (`slice_entry=explicit-at-jal`); if it falls through it is marked `poll-fallthrough`, still only in a local slice. The run/start and admission words are monitored for writes and compared unchanged. No scheduling or parked-state changes are part of this fixture.

`crossings` gives `(PC,size,ra,a0)` at the actual `jal`, reader entry and reader `ret` under a 150,000-instruction call cap, with preserved SP and loop registers. `phase_test` records the actual reader phase split. `post.native` records the actual `cd92` edge. The separately labeled `post.a0_only` case changes only `a0` in the return snapshot for the single branch, then restores that snapshot for actual execution. The consumed path steps the real poll load and branch and stops before another call. The miss path checks `cd94` and by default executes one three-instruction countdown iteration (9999 remaining, taken backedge). With `--full-backoff`, check all 10,000 decrement/store/branch iterations (30,000 body instructions, first taken with 9999, last not taken with zero), then execute `cd9e`/`cda0` and stop before `cd8e` or `cda2`. This is count evidence, not wall-clock speed or completion of another indication.

```sh
python3 -B -m unittest discover -s "$PROPOSAL" -p test_reader_caller.py -v
NATIVE_REPO="$REPO" python3 -B -m unittest discover -s "$PROPOSAL" -p test_reader_caller.py -v
python3 -B "$PROPOSAL/reader_caller.py" --repo "$REPO" --extract-only
python3 -B "$PROPOSAL/reader_caller.py" --repo "$REPO" --site 0x8400cd8e --full-backoff
```

The first command's synthetic layout controls do not qualify firmware. The integration test and non-extract CLI require **one** verified original site with all four cases. A missing/mismatched anchor fails without searching elsewhere, and an incomplete replay reports rejection and exits nonzero. A successful extraction-only run is a static result, not an execution result.

## Cold admission: stop condition and next observation

The prior s6 reset compared eight parked words `[1]*8` and zero at `ADM+4` (s6:39–62). The s7/s8 selected owner receipt through reply 339 has `0x3e906104=0`, eight parked ones, 13 zero drain words and `hardware=false`. It binds group-1 stats (`0x3e901f18→0x3e8614e0` at serial 305), indication registers (`0x3e902a9c→0x2000a040` at 312), ring (`0x3e902aa0→0x3e836040` at 313), ACK (`0x3e904610→0x2000a050` at 314), and special table (`0x3e90458c→0x43036000` at 300). These pointer bindings are not a ready descriptor, dispatch event, or hardware IRQ (s7:19–24,39–62; s8:21–38,96–184,187–201,308–329).

For scheduling attribution, add **read-only** taps to one existing s7-budget owner replay with the same pin and all request/reply checks. Verify that cohort's loaded text before tapping `0x8400cd1a`, `0x8400cd3e`/`0x8400cd42`, `0x8400cd8a`/`0x8400cd8c`, `0x8400cd8e`, `0x8400c284`/`0x8400c506`, and `0x8400cd92`; retain counts plus first/last `(hart,PC,ra,a0)` without expanding the trace indefinitely. Sample the two run/start words alongside `STATE+20` (eight parked words), `STATE+52` (13 drain words) and `0x3e906104` at the verified 339 boundary. If still parked with zero admission, stop: *isolated caller qualification is distinct from normal dispatch, which was not observed*. A later trace requires a source-supported normal admission transition **and its dispatcher-to-hart mapping in that same pinned owner**, not another payload, a written gate, or an injected interrupt. Leave admission unresolved if no such transition is supported; do not modify the checked receipts or infer physical reception, drain or retirement.
