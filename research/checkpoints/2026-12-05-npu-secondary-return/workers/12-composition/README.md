# Dual public-return verifier

`dual_return.py` checks **S→R and R→S** on the same pinned CODE and seed. S is the secondary producer, not the pop. Each order is a separate uninterrupted run of both public calls in one guest.

```sh
python3 -m unittest -v test_dual_return
python3 dual_return.py TRUSTED_PINS.json "$W27_HERE/SR.json" "$W27_HERE/RS.json"
```

The tests are in-memory vectors, not guest captures. The optional receipt check is read-only. Neither real captures nor images were supplied or used; the tests were not run here.

## Required evidence for real inputs

A trusted passive observer must independently bind the loaded image, initial CPU ownership, guest incarnation and hart to a lossless window from first public call through second caller return. Record genuine taken call/tail/return edges and registers, not PC hits or assigned links. Take independent complete byte cuts at each of the four landings. Record every data access in the window including the caller gap, excluding only code activity and verified private ABI-stack traffic. Do not hide unexpected access or execution landmarks (including other public, selector or pop visits). No guest replacement, reset, writes by the observer, or other actors between cuts. `s2` is precedent, not a sufficient receipt.

Bind each entire receipt with a SHA-256 pin from a separately trusted source. This is an input trust boundary, not an authentication service: a digest computed from the same untrusted receipt cannot make it genuine. The verifier checks continuity under that capture contract; identical bytes alone prove neither one guest nor CPU ownership.

### Pin object (`TRUSTED_PINS.json`)

Use JSON integers for numbers. These are the exact members:

| Members | Values |
|---|---|
| `code`, `path` | Lowercase loaded CODE SHA-256; `native` pins the exact W26 parent from `s1`, `w27` requires an independently checked child of that parent. Run the verifier separately per image. |
| `hart`, `abi` | Hart 0–7 and common caller frame `[sp,gp,tp,s0,…,s11]`. |
| `held`, `tables` | Distinct CPU-held `[S_ID,R_ID]` for that hart; guarded `[S_allocation_base,R_allocation_base]`. |
| `stats`, `sem`, `ports` | `0` or an independently reserved RAM statistics object base; observational semaphore page base; `[[S_req,S_status,S_release],[R_req,R_status,R_release]]`. No port is accessed by the verifier. |
| `regular` | Checked `[public_pc,acquire_call_pc,acquire_link,release_tail_pc,put_descriptor_addr,consumer_addr]`. Obtain these and the port map from independently checked inputs; the scoped excerpts do not give all the numbers. |
| `runs` | `SR` and `RS` members, each an object with `guest`, `run` identity strings, lowercase `sha256` of the exact receipt bytes, and `calls` (two `[caller_call_pc,link]` pairs in order). Run IDs must differ. |

The pre-use layout is the `s2` fixture shape: RAM `0x3e900000` of size `0x5000`, guarded S/R allocations of sizes `0x9000`/`0xf000`, tables at allocation base + `0x100`, capacities `0x4000`/`0x7000`. This fixture's resident interval is `[consumer,producer)` modulo capacity, including its held-back slot. The checker rejects equal cursors (ambiguous in general), requires a spare slot after insertion, and checks valid distinct resident tokens and absence of both held IDs from the pre-return arcs. Stale inactive slots are allowed. These are pre-use fixture constraints, not assumptions about the broader pop protocol.

### Receipt object

Exact members: `code`, `order` (`SR` or `RS`), `guest`, `run`, `hart`, `rows`, `cuts`. Each cut is `[row_index,guest,run,[ram_hex,secondary_allocation_hex,regular_allocation_hex]]`, in the order entry₁, return₁, entry₂, return₂. Full cut bytes are required, including guards.

Ledger rows begin with a contiguous zero-based index and then the type and fields below. Unlisted ordinary instructions need no row. `acquired` and `return` represent actual native return landings.

```text
enter     call_pc public_pc ra a0 abi
acquire   call_pc native_acquire_pc ra a0
r / w     instruction_pc address width value
acquired  pc ra a0 [s0 for S only]
select    pc a0 s0                  (W27 S only)
body      pc a0                     (W27 S only)
wrap      pc a5                     (S, next cursor before the native mask)
release   tail_pc native_release_pc ra a0 abi
return    pc ra a0 abi
```

Exact access PCs are checked where supported by the scoped evidence; other access PCs come from the observer. Only ordinary matching acquisitions are supported. `s1`/`s4` pin the secondary entry and order (stats before cursor); `s3` gives the regular body order (cursor before stats); `s2` gives the fixture and normal lock/ABI precedent.

## Composition criterion

Predict the ordered access obligations and byte patch from each *observed entry*, without replaying the receipt's stores. Compare the full predicted postimage and the actual postimage. Tie all cuts to adjacent phase boundaries on the one pinned ledger and compare exit₁ to entry₂ byte-for-byte. No omitted phase, in-between ordinary access or cancelled cross-write is allowed.

From common initial bytes, require disjoint byte writes and no write into the opposite phase's read/address/precondition dependency set. Check unchanged footprints between orders. Then neither patch changes the other's destinations or values, so the ordinary patches commute; also compare full final bytes. Reject overlap even if writes would happen to produce equal final bytes. The shared stats pointer is read-only and its bytes are retained across cuts; optional `+0x18` and `+0x4c` stores belong to different patches. Semaphore request/status/release traffic is checked within each phase, not modeled as state. Code, private stack, semaphore state, redirected routing and device behavior are outside the equality claim.
