# Experimental NPU Components

The [TX7 RX publication checkpoint](../../research/checkpoints/2026-12-04-rx-order-pair/REPORT.md)
selects [rx-publish.S](rx-publish.S) in the actual pair. Both host RX
rings use the two fences. The [preceding TX6p5 experiment](../../research/checkpoints/2026-12-04-tx6p4-pending-stop/REPORT.md)
tested the same instructions without including them in that release.
Neither hart ordering nor Linux loader acceptance proves physical retirement.

## Checked Startup Gate

The tx6 checked pair links [cold-ring-gate.c](cold-ring-gate.c) at the
coordinator's original ring-cache call. This board-specific adapter is
selected by the firmware source lock. It uses the generic barrier and
admission routines without changing their wire ABI or drain semantics.
[Matched probe, queue and gate checks](../../research/checkpoints/2026-12-03-cold-probe/REPORT.md)
describe the before/after behavior and the remaining hardware gates.

The [tx6p1 radio driver correction](../../research/checkpoints/2026-12-03-tx6-pci-dma/REPORT.md)
uses that same checked pair. It refuses to enable polling on a short cold
RX refill; it does not change the firmware wire format or assert a drain.

The [tx6p2 firmware-download cleanup](../../research/checkpoints/2026-12-04-fwdl-retirement/REPORT.md)
also keeps the NPU pair unchanged. Normal MT7996 FWDL retirement requires
a coherent consumer observation. Host unmaps and skb frees in the
disconnected replay are not proof of physical radio completion.

The [tx6p3 radio RRO credit fix](../../research/checkpoints/2026-12-04-pcie-tail-credits/REPORT.md)
preserves the checked pair and its barrier contract. The NPU, not the
Linux shadow rings, supplied the six radio RRO descriptor bases and their
credits. The TXFREE event ring is different: it shares Linux's posted
ring, and its observed index stayed at 511. That is not a TX completion.

The [tx6p4 radio fetch stop](../../research/checkpoints/2026-12-04-tx6p3-activation/REPORT.md)
also leaves the pair unchanged. A checked radio reset disables fetch
on its present HIF windows and tests HIF BUSY; it still denies shared
DMA reuse. The stock CPU copy-controller resource is independently
mapped at the same physical base as the NPU GDMA helper, so a parked
firmware worker alone does not establish exclusive domain ownership.

## Canonical PCIe Tail And INODE Owners

The normal Makefile now builds22 RV32 objects, including `cold-pcie-tail.c/.h`
and `cold-inode.c/.h`. Their canonical fixtures/drivers use explicit normal-build
object directories; qualification links those objects rather than recompiling
substitute owner objects. PCIe passes446 host/RV32 calls/376 controls; INODE
passes382 host and2312 RV32 calls/142 controls. Both HIF profiles, all15 compiled
host mutants and ASan/UBSan/leak pass. INODE uses one effect per finite-budget
RV32 call with unchanged500M-instruction/30-second limits.

Original-store assembly passes42 PCIe/120 INODE ABI cases with explicit guard
stubs. This is not real ownership admission: PCIe0/2/15 and INODE2/7 remain
unbound to the authenticated native path. Their exact next contracts remain
NEXT_NATIVE.md/NEXT_INODE.md in the corresponding checkpoints. Largest individual
INODE frame4688 bytes is not a full caller/interrupt-chain or physical stack bound.
Final IRQ is a separate host/provider contract;21 actual-C modeled cases expose
12 lost write errors, not a source fix or observed hardware bus fault.

See `research/checkpoints/2026-10-15-npu-owner-promotion/REPORT.md` for canonical
receipts, preserved producing cohorts, image/source closure and full remaining
native/IRQ/worker/hot/lifecycle/physical/recovery/client requirements.

## Portable RX-event PCIe Ownership

`cold-rx-pcie.c/.h` is the20th normal archive object:136-byte plan and168-byte
one-shot state. It requires matching completed DESC10/RX/PKT ownership and final
DESC10 memory at every transition, derives BAR+0xd4590 with its full12-byte
register extent, and reserves metadata3e902a90/width4/preimage/value before the
caller store. Exact readback gates publication; failures retain possible effects.
No reset or retirement is provided.

The bounded reader verifies20998 final cells with a linear free-ID scan and
owner liveness before/after. It does not recheck transient overwritten stores.
The selector10/API0 native binding now checks mapped spans, typed allocations,
original locks, session/nonce, metadata neighbors and original continuation.
It is component18 in the raw18/147 composition. The fresh actual-C caller passed
through this stage and DESC10 with all856064 protected bytes, before canonical
promotion; that producing cohort is preserved separately. This does not admit
the following PCIe0/2/15 or INODE commands or prove full setup/physical acceptance.
Scope: `research/checkpoints/2026-10-14-npu-rx-pcie-bind/REPORT.md` and the newer
canonical-promotion report above.

## Original DESC10 Binding

DESC10 is component17; with RX PCIe, the current raw pair has18 components and147 hooks.
Its retained DESC10 owner binds ordered RX/API22 progress, the actual held cold
session and shared PKT bitmap to the original count/pointer/descriptor/SKB/
readiness instructions. Original frames and lock ownership are preserved through
the detours; a failed reservation or readback retains the owner and blocks success.
Both the valid-count metadata stores atb45e/b46a and their alternate copies at
b530/b53c are bound. They share the same two recipe effects, not four effects
in one invocation. Opcode equality alone did not establish this branch coverage.
The store boundary validates address/width before reading the destination and
normalizes register values to that width, matching native byte/halfword semantics.
Before any constructor effect, the binding checks the actual allocator's unique,
unreserved packet/type8a, SKB-queue/type12 and temporary/type1d records and exact
paired-CODE definition sizes32768/57344/4096. The queue owner uses only16384 bytes
of the full57344-byte native allocation. A merely aligned interior heap pointer
does not establish an allocation. All held metadata stays pinned thereafter.

Type0x107 is an immutable native L2 table lookup at3e8adc70, not a heap
allocation. The portable plan pins that exact ID-pool address; original lookup
does not grow allocator metadata. Earlier prior-owner checks remain fixed for
their own commands, while DESC10 supplies independently verified packet growth.
RX steps1->2 and exact header1a/API1/value512 govern the ordered cold exchange.

The binding's qualification belongs to current checkpoint receipts and the
canonical ledger, not this contract description. This does not establish
physical backing, exclusion, coherency, drains, recovery or actual clients.

## Portable DESC10 Ownership

`cold-txdone.c/.h` is the19th object in the portable Makefile. A136-byte plan
and13512-byte one-shot state bind the completed RX-event plan/readback and the
existing2560-claim PKT bitmap. Each additional packet claim is independently
reserved and its committed/published progress retained. Exactly512 further
claims precede full SKB initialization; they cannot be authorized by a mutable
PKT self-count alone.

The ordered recipe owns the earlier count/ID-pool pointer, all six writes per
descriptor/ID, temporary sentinels/occupied IDs, SKB clear/mark/ordered queue,
head/tail, counter and final ready byte:25606 possible stores. Reservations
retain possible effects before writes; exact address/width/value readback gates
publication. Partial effects and lost queue-head publication are never erased.
The caller must still supply original locks, exact typed allocations, immutable
TX descriptor inputs, live prior owners and appropriate backing/readback.

The normal-Os object passes portable host-C/RV32 tests and sanitizers. That
portable receipt does not establish original native execution. The current
raw17/145 binding is described above; complete current-input sender/native and
physical containment/coherency/drain acceptance remain unproven. Portable scope:
`research/checkpoints/2026-10-14-npu-desc10-owner/REPORT.md`.

## RX-Event Enrollment And API22

The retained RX-event allocation now enrolls eight mailbox handles and its actual
512x16 DMA ring before queue exposure; later TX allocation appends six handles.
The80-byte wire stays unchanged. Private cold history is388 bytes, including
pending/accepted RX handle and API22 progress. A partial or lost reply preserves
the native prefix and host backing without publishing caller outputs.

`cold-rx-event.c/.h` adds a152-byte one-shot owner to the normal18-object archive.
Selector0/API22 pins the full prior TX/descriptor/boot/BAR/mailbox plan, reserves
the exact4-byte metadata preimage and records a possible irreversible effect
before the original store. Readback and unchanged neighbors gate publication.
The raw binding window is840d0000/4000, with original wrapper/store hooks and
original lock18/IRQ exclusion. No rollback, reset or retirement operation exists.
Other API22 selectors and authenticated DESC10 remain unsupported. This is
software ownership, not physical DMA visibility, drain authority or complete
setup. Validation scope belongs to the checkpoint receipts, not this contract.

## 2026-10-13 - Original API21 Callbacks Bound

The17th portable object now has a native binding in raw component15, with47
new hooks/124 total and213200-byte retained state in CODE storage. Original
metadata/internal/static-L2 effects use exact operands, preimages, readback,
tables/TXPKT/prior-owner/held/lock/IRQ checks. Private cold history is368 bytes;
the80-byte wire carries enrolled handles in actual GET/SET order. Portable/wire/
raw-image tests pass. Actual allocator/caller/raw-native covers six phases/53260
byte effects/76 controls; source/world/Ghidra59/FIT218+78 pass. FIT9d1fa30d is
unflashed; previous images and companions are preserved. RX-event/lifecycle,
broader native controls and physical/client gates remain. No hardware claim.
Scope: `research/checkpoints/2026-10-13-npu-api21-native/REPORT.md`.

## 2026-10-11 - Ordered Descriptor Lookup

`cold-descriptor.c/.h` is the16th archive object. A6188-byte retained one-shot
state owns GET selectors0,2,10,11,12,8,5,7 and1536 original TX status stores.
Component14 adds three native hooks, for77. Original lock18 and exact arena,
allocator/subregion/slot/session/held/earlier-owner checks cover each access.
Reserve precedes original store; readback precedes publication. Faults retain
claims and partial progress; there is no reset, rollback or retirement API.

Wire80 is unchanged; server history120 records getter count/arena preimages.
Stateless codec checks pointer geometry; Linux additionally pins order and arena
before caller output. Unsupported0x457 success is never accepted as an address.
Callback cleanup uses a per-invocation acquisition flag, so a rejected reentrant
callback cannot release an earlier invocation's lock. This also applies to the
indication and TX bindings. Actual TX setup stops
at denied API21 after GET5; manual GET7 is diagnostic. Host DMA lifetime and
remaining setup/physical/client gates remain open. No hardware action.
Current qualification and scoped evidence:
`research/checkpoints/2026-10-10-npu-cold-descriptor/REPORT.md`.

## 2026-10-10 - Retained TX0/TX2 And Token Programming

`cold-tx.c/.h` is the15th archive object. Its80-byte one-shot owner pins the
44-byte plan and reserves11 writes before original metadata/index/CSR/token
stores. Original allocator lock18 pins the unique type1 arena, count/used,
identity/sequence and full RX/page/indication prefix. TX0 precedes TX2, then
the original32-bit token-limit store. Readback gates publication and outer
completion; failures retain claims and the callback lease. No reset/reclaim API.

The separate13th raw native component installs11 operand-preserving hooks.
API19 selectors0/2 and API33 selector0 now use the authenticated cold lane.
Host pointer values must match bound BAR0+0xd4420 and +0xd4450/+0xd8450;
the complete12-byte HIF2 register span must fit. Native CSR values retain the
original arena subregion arithmetic, including the one-past end value. Modeled
readback does not establish register side effects, physical engine coverage,
exclusive backing/cache visibility or DMA drains. The80-byte wire is unchanged.

Initial raw regression now uses actual cold-client C, not a test-written active
lease or direct owner initializer. Later TXDONE still uses a modeled lease and
ring metadata. Remaining RX-address/INODE/TXDONE/final IRQ setup, other owners,
hot/postgate and physical recovery/client acceptance remain open. No hardware
operation is authorized by this work. Current qualification is recorded in
`research/checkpoints/2026-10-10-npu-cold-tx/REPORT.md`.

## 2026-10-10 - Retained Indication Initialization

`cold-indication.c/.h` adds the one-shot1536-record indication owner as the14th
archive object. It reserves each original8-byte record before read/store, checks
publication readback and validates the complete span before outer success. Faults
retain the span and committed/published prefix, with no reset/retirement API.

The native adapter acquires original allocator lock18 and pins its unique type1
WLAN arena and type6 subregion, count/used metadata, bound session/identity and
held epoch. Every guarded record rechecks parked/ready/drain/deferred state. First
authenticated DESC8 initializes ownership; hooks precede original record reads
and stores. Other packet/BA owners are unchanged. Cold104-byte private history
now records all five RX/page counts and requires their full profile before
indication setup. The80-byte wire format is unchanged.

The checked provider also routes indication address/DESC and metadata-only ACK
address commands. The next TX0/type19 operation programs DMA base registers and
is not yet integrated into the strict path. Remaining TX/INODE/TXDONE setup,
other owners/hot/postgate and physical containment/coherency/drains/recovery/
clients remain open. Validation scope is recorded in
`research/checkpoints/2026-10-10-npu-cold-indication/REPORT.md`; no hardware action
or flash is part of this checkpoint.

## 2026-10-10 - Session-Bound BAR And Page Setup

The checked provider binds PCI BAR0 start/length from the real mt7996 PCI caller
before mt76 publishes its NPU/PPE pointers. Binding uses two cold-envelope
metadata commands in the existing provider session. The native64-byte owner
retains the window and exact completed prefix; no new nonce or reset is added.

Port/RX0/RX2 setup now requires that window. Page5/6/7 address commands must match
BAR0+0xd45a0/0xd45b0/0xd45c0 exactly, fit the aligned below-0xc0000000 window,
and avoid the six retained bootstrap regions. DESC limits remain256/512/1024.
Authenticated first DESC5 initializes BA ownership; late failure retains claims
and active/inflight state. These are software geometry/ordering contracts, not
physical PCI ownership, prior-user exclusion, cache coherency or drain proof.

The current host sender still stops at unsupported indication selector8. INODE,
TXDONE/full setup, other owners/workers/hot/postgate, physical retirement/rearm/
recovery and actual clients remain open. No flash/reset/contact is part of this
checkpoint. Validation scope and reproduction are recorded in
`research/checkpoints/2026-10-10-npu-cold-pages-wire/REPORT.md`.

## 2026-10-10 - Checked Linux Boot Launch

The normal provider now checks14 existing boot writes and allows one launch
attempt. First errors stop programming before provider publication; exposed
buffers/module/device references remain retained. Checked pairs require a
successful native0x457 version reply; legacy version reporting remains optional.
Neither the reply nor register success certifies physical cold containment.

Actual-C/fault/mutant/probe checks, native version before DISCOVER and current
6.18.52 reset reconstruction/host/AArch64 replay pass. World/source/image checks
pass; FIT `b0400eaa...`, previous image preserved. No flash/contact. Strict real
setup, other owners/hot/postgate and physical recovery/clients remain open.
Evidence: `research/checkpoints/2026-10-10-npu-boot-launch/REPORT.md`.

## 2026-10-10 - Checked Runtime Loader ABI And Packaging

The normal world build now stages/packages the checked raw MT7996 pair and
manifest; the archive remains a separate component library, not raw CODE.
CODE tag at0x3f000 and DATA descriptor at0x6400 carry the versioned ABI and
CODE/DATA-payload SHA256. Stored plan0x6300/session0x6380/identity0x63a0 remain
zero. The cold-format flag is a format contract, not a containment witness.

Actual Linux loader checks both tags/digests/zero slots before copies, obtains
a nonzero runtime random identity and publishes/readbacks the private native
plan and identity. After first exposure it retains coherent mailboxes, device
reference and module pin; error/detach cannot free them. Repeat load and retained
same-device rebind deny. There is no retirement/reclaim/hot-rearm API yet.
The host RNG fixture is deterministic; that is not proof of physical entropy.

Actual-C fault/mutant tests, raw native boot using actual C-published bytes and
all-hart parking, full raw RX/TXDONE/BA replay, assembly, complete world and
incremental package freshness pass. Latest FIT `05ca2802...`; no flash/contact.
Full strict setup still denies. Physical cold exclusion/reservation/coherency,
real strict callers, other owners/hot/postgate and drains/recovery/clients remain
required. Older dated entries retain their original scope. Reproduction and
sealed receipts: `research/checkpoints/2026-10-10-npu-loader-publish/REPORT.md`.

## 2026-10-10 - Linux Producer Of The Native Plan

The canonical provider now prepares the48-byte plan from reserved memory and its
actual coherent core0 DMA address before copying firmware. Raw native bootstrap
accepts the emitted dynamic address and rejects the old fixture; plan bytes and
all-hart parking are checked. The firmware core/raw bytes are unchanged.
This is private software preparation, not actual SRAM/boot-identity publication
or a physical containment contract. Full strict setup remains denied. New kernel/
image and scoped proof: `research/checkpoints/2026-10-10-npu-provider-plan/REPORT.md`.

## 2026-10-10 - Complete Raw Pair Target

`make pair PAIR_OUT=../../.local/npu-pair-fresh` compiles the twelve linked native
components into isolated output and assembles checked CODE/DATA with61 final
hooks, explicit NOBITS zero-fill and fresh startup metadata. `make pair-check`
checks the selected `PAIR_OUT`. Run from this directory with the repository's
Python dependencies available; output must be fresh under ignored build storage.
Normal `make all` still builds the component archive.

The raw DATA leaves the plan/session/boot-identity slots zero. Do not substitute
fixture identity, request addresses or a held lease for real provider publication.
Raw-only full instruction replay and actual current provider-C copy/failure tests
pass at their modeled scope. Neither this target nor range fit installs firmware,
proves prior-user containment or permits live/hot replacement. The production
package still uses vendor blobs. Actual loader/caller/physical contracts remain.
Full commands, hashes, controls and receipts:
`research/checkpoints/2026-10-10-npu-raw-pair/REPORT.md`.

## 2026-10-10 - Shared Cold TXDONE Binding

Selected RX0/RX2/TXDONE packet getters now share the retained PKT state in native
instruction composition. A guarded TXDONE wrapper and publication path retain
claims after SKB failure and validate immutable plan, head/count history and
bitmap population before readiness. Exact full-prefix/native RAM/SKB/lock proof,
25 controls/six mutants and full RX/page regression pass. The portable core and
normal twelve-object archive are unchanged; this binding is not installed CODE.
Actual packaging/provider/identity publication boundaries are documented in
`research/checkpoints/2026-10-10-npu-cold-txdone/INSTALL_TRACE.md`.
Complete raw pair, real loader/storage/strict setup, other owners/hot lifecycle
and physical drain/recovery/client acceptance remain required.

## 2026-10-10 - Cold Packet Profile And Locked RX Binding

`cold-packet.c/.h` specializes the retained-claim algorithm for 16,384 packet IDs
and 2,048-byte slots, separate from 8,192 BA pages/128-byte slots. Its distinct
state is 2,076 bytes. Page ABI and compiled object remain byte-identical.
Neither profile has a release/reset/recycle API; storage, exclusion and physical
backing are platform contracts. The normal archive now builds twelve objects.

The native test binding validates the checked allocator's type-0x8a table record
and immutable pointer, executes original lock28 acquire/release, retains late
claims/head publication and denies failed descriptor/readiness exposure.
Selected RX0/RX2 instruction composition passes 2,560 claims, 50 controls and
six initialized mutants; BA replay and original statistics compatibility pass.
Exact compiled packet replay passes 8,243 calls/546 controls/five mutants with
sanitizers. This binding is not installed in the supplied vendor blob or loader.
Evidence: `research/checkpoints/2026-10-10-npu-cold-packet/REPORT.md`.

## 2026-10-10 - Active Statistics Allocation Binding

The reviewed type9/type10 native callers now use the shared checked allocator
under a held cold callback lease. Statistics identity, native unwind and RX
readiness guards prevent failed allocations from reaching a NULL clear or false
outer success. The core ABI/code is unchanged; 60-site instruction composition
and compatibility proofs are in `research/checkpoints/2026-10-10-npu-rx-stats/REPORT.md`.
Real loader/strict setup, packet ownership and physical acceptance remain open.

## 2026-10-10 - Native Queue Publication

`npu_cold_page_queue_take()` composes retained claims with snapshot verification,
ordered native-head publication/readback and late-fault checks. Queue pointers,
backing and exclusion are platform contracts; no release/reclaim API is added.
The normal archive includes this extension without undefined runtime helpers.
DESC5/6/7 native instruction composition and fault/mutant proof are recorded in
`research/checkpoints/2026-10-10-npu-cold-page-native/REPORT.md`.
The binding is not installed in the vendor blob or physical loader.

## 2026-10-01 - Exact Built-Object Replay

The final cold-page test runner accepts `--core-object` to link the RV32 probe
against an existing archive member while retaining source-built host/sanitizer
checks. The receipt records the supplied object's path and SHA256. Fresh source
and built-object runs each pass 5,702 calls, 294 controls and ten mutants;
the object hash matches `cold-page.o` extracted from `libw1700k-npu.a`.
The user authorized this follow-up and the cold-page work for `main` integration.
See `research/checkpoints/2026-10-01-npu-cold-page/REPORT.md` for final receipts.
This does not install the core into the vendor blob or prove physical ownership.

## 2026-10-01 - Checked Cold Page Ownership Core

- Preserved pending work after remote-verified `eabfedb`; completed the shared
  cold-page ownership core and added cursor/claim-history consistency validation.
  Claims and late-fault committed resources remain retained; no recycle/reset
  reclamation is implemented. The core is compiled, not wired into native callers.
- 5,702 host/RV32 calls, 294 controls, ten mutants and address/undefined/leak
  sanitizers pass. Existing 273/165 loader-memory, nine mutants, 6,174 retry and
  44 V2 cases pass. Eleven RV32 components and offline image checks pass; unchanged
  FIT `230e03a7b87cb9e14e0464b53d324bb2c4eb650b3c9a64a63514b30dde4458fe`.
- Corrected native 50-hook caller replay shows direct RX0/RX2 statistics callers
  use original unchecked type-10/type-9 allocator fallback, adding two records.
  Strict setup remains denied; an earlier expected-hold assertion was incorrect.
- TypeSafe receipts retain the five initial semantic checks and three approved
  claim checks; exact models/probabilities are recorded in the report.
  Full native ownership/error/publication, strict callers, loader,
  physical drains/recovery and clients remain open. No flash or hardware changes.
  Evidence: `research/checkpoints/2026-10-01-npu-cold-page/REPORT.md`.


The 2026-09-23 non-OC merge integrates the implemented host/provider patches
and shared Linux control client into the main OpenWrt build. The canonical
RV32 components build together through `Makefile`, including the V2 bootstrap
dispatch gate. This is one experimental project, not a separate candidate track.

The RV32 archive is not a bootable replacement for the supplied NPU blob.
Real loader/caller/postgate integration and physical recovery remain unfinished.

The latest 2026-10-01 page-ring checkpoint executes original DESC5/6/7/8 helper
bodies after the complete native RX prefix, checking whole RAM and ordered
writes. Four nominal cases/48 controls/five native mutants pass. Verified
capacities now guard selected MT7996 provider requests in the canonical kernel
patch and image; actual C/packaged AArch64 each pass 12,096 cases/384 rejections.
Valid-count allocation failures still leave partial ownership and an outer
success reply. Native error/ownership integration, strict full setup and
physical acceptance remain open. No native blob or RV32 core change is claimed.
See `research/checkpoints/2026-10-01-npu-page-rings/REPORT.md`.

The 2026-10-01 production provider framing correction now sends at least 24
bytes for short MT7996 INODE requests, covering the original wrapper's reads.
It is integrated in the canonical kernel patch/source lock and rebuilt image,
not the RV32 component archive. Actual C and packaged AArch64 sender replay
each pass 1,056 frames/30 controls; 16 original native entries and five mutants
pass their expected controls. Native replay stops at selector helper entry;
it does not establish full setup, physical mailbox delivery or recovery.
See `research/checkpoints/2026-10-01-npu-inode-frame/REPORT.md`.

The 2026-10-01 native composition replay extends the initial parking checkpoint:
hart7 reaches its bridge outer loop with all 50 detours installed. Its shared
startup allocation binding now recognizes that selected first-epoch post-gate
caller and retains a committed allocation after a concurrent stop. Nineteen
guard cases/nine mutants and the wider allocator regression pass. Other harts
still await later host setup; direct SET19 analysis does not open strict
transport, and drains remain modeled. This binding is not in the vendor blob
or the RV32 component archive. See
`research/checkpoints/2026-10-01-npu-postgate/REPORT.md`.

Do not infer safe NPU recovery from source integration or these tests. Current
build and image evidence is in `docs/NONOC_MERGE.md`. Dated checkpoint scopes
below preserve their original evidence limits; old "unpromoted" labels describe
those checkpoints, not a policy of withholding implemented changes today.

`barrier.c` implements the common protocol for eight harts, including the
coordinator and tunnel hart. Generation-tagged worker and domain slots prevent
old completions from authorizing reclamation. A stopped but never-started hart
must participate; absence is not an acknowledgement. Generation exhaustion
fails closed and requires independently contained cold initialization.

## Caller Contract

- Control operations and domain completions run through one serialized
  coordinator. Each hart alone writes its worker slots. Do not reenter a hart's
  poll/refresh path from an interrupt. State must be aligned shared coherent
  memory. Hardware validation of that placement remains required.
- Close external producers. Each worker gates datapath interrupts and calls
  `npu_barrier_poll()` only at a reviewed ownership boundary. PARK/FAULT permits
  no further descriptor, allocator or DMA work. REFRESH permits only reloading
  new cached state, then `npu_barrier_refreshed()` with the returned epoch.
- Only after all harts park, collect generation-matched platform drain witnesses
  for ingress, copy engines, PPE/tunnel, Wi-Fi DMA, and interrupt publication.
  This list is a required minimum pending the full ownership inventory, not a
  proved exhaustive set. `npu_barrier_record_drain()` records a witness; it does
  not perform or prove the drain. A fence, IRQ mask, timeout or old DONE is not
  a witness. Keep the control mailbox functional without admitting other writes.
- `npu_barrier_reclaimable()` is the sole protocol authorization to reclaim old
  storage. After preparing replacement resources, call `prepare()` and then
  `release()`. Release immediately revokes reclamation, even if restart fails.
- Wait for every hart's new-generation refresh and successful platform restart,
  then call `arm()`. Only after arm succeeds may ingress reopen. A partial
  restart requires another complete stop before reclaiming anything.
- Timeouts retain resources and the stop generation. Repeated stop is idempotent
  while parked. Do not cold-initialize this state to escape a timeout.

## Current Evidence

- Same C compiles as native and RV32IMAC code: 9,351 differential call pairs,
  100 stop/resume cycles, each missing worker/domain/refresh, stale completions,
  partial restart, bad arguments and generation exhaustion. Three check-removal
  mutation controls fail as expected.
- Four test-only core-5 detours execute against original firmware instructions
  in Unicorn. Startup, outer poll and both empty-ring paths park; an in-flight
  helper delays ACK; replacement ring/index refresh and register/MIE preservation
  pass. The helper's return, other harts and drain witnesses are modeled.
- Native UART and PPE interrupt counterexamples remain after vendor STOP/GET0.
  Their real integration cannot be replaced by a worker-only patch.
- The combined emulator ELF now adds 16 adapters for the other six workers:
  20 detours total, with five refill pointer caches and both fast-RX indices
  refreshed. Fast startup also needs index refresh. New tests pass 16 stop/
  resume, 96 differential register/MSTATUS, 17 missing-startup, six in-flight
  and six interrupted-refresh cases, three shared-SRAM seven-worker cycles,
  and 19 negative controls. Scheduling is serialized; coordinator 0, helper
  returns and physical drains are modeled. See the `2026-09-05-npu-workers`
  checkpoint for exact scope and remaining reachability boundaries.
- Coordinator admission now has two native detours and a strict mailbox-table
  adapter. Eight saved contexts supply actual-code ACKs while control remains
  available. Deferred IRQs, active-handler retention and fault propagation pass
  1,667 native/RV32 pairs plus native-handler tests. Physical reclaim/restart
  capabilities remain clear. See `ADMISSION_ABI.md`; no production integration
  or automatic upgrade of legacy STOP/GET3 is claimed.

The test linker addresses and state at `0x3e906000` are emulation fixtures, not
validated production reservations. Do not append code at the original blob end:
the next region contains hart stacks. No patched firmware binary is emitted.

`startup.c/.h` adds a cold-loader header and coordinator initialization gate.
Two native reset adapters reject stale entries before coordinator BSS clear and
hold workers until candidate state initialization completes. The loader must
independently contain prior users and upload the fresh template coherently.
READY is not full bootstrap, all-hart acknowledgement or physical containment.
Fault/publication races use one authoritative atomic phase; an already-passed
gate is not instantaneously revoked. See the `2026-09-06-npu-startup` checkpoint.

`bootstrap.c/.h` adds a separate MT7996-only, six-command reserved-memory gate
and early version query. The test binding installs its mailbox handler through
native IRQ registration before source 8 is enabled, uses a private validated
payload and retains active/resource state after failure. Late cold workers no
longer misread the coordinator's normal marker update as warm entry. General
mt76 setup remains closed; this is not complete native boot or a physical
ownership witness. See `BOOTSTRAP_CONTRACT.md` and the `2026-09-06-npu-bootstrap`
checkpoint for the limited footprint checks and exact execution boundary.

The separate `tests/npu/bridge-startup-emulation.S` sidecar adds two hart7
failure guards without changing the original candidate ELF. Native bridge
startup no longer continues after a null allocation or failed channel bit in
the post-gate analysis fixture. Fifty-two native cases, seven mutants, four
missing models and18 late-ready holds pass; all28 detours with the initial gate
retained still park all eight harts without bridge access. The88-byte sidecar
is unpromoted. Allocator ownership, buffer extent, timer semantics, cold-init
permission and physical containment remain open. See the
`2026-09-09-npu-bridge-startup` checkpoint; this is not full boot or recovery.

`allocator.c/.h` adds a checked cold dynamic allocator with immutable definition
tables, explicit lock callbacks, under-lock metadata validation and full-extent/
cache-capacity checks. Failed calls preserve metadata and never release denied
ownership. Cached lookup remains valid when heap/cache capacity is exhausted.
The diagnostic attempt counter is not a reset generation. All metadata users
must honor the same lock; physical grant/release/cache semantics remain caller
contracts. Fixed-L2 getter paths are not replaced.

`tests/npu/allocator-bridge-emulation.c` binds only hart7's bridge allocation
call to this core. It uses native lock routines, validates the lock ID and
holds before base publication on failure. An allocation committed before a
concurrent barrier fault is retained, not rolled back. This standalone binding
leaves core0 and other callers unchanged; the newer startup binding below adds
reviewed core0 integration. All 29 detours
with the first gate retained keep every hart parked; no cold-init permission is
invented. Verification passes 1,367 same-C native/RV32 pairs, eight mutants,
32,000 pthread calls, 48 original comparisons, four counterexamples and eight
bridge cases.
The declared heap cannot fit type-2 after the core0/bridge allocation sequence;
checked rejection is not complete boot support. Memory budgeting, bridge
extent, global ownership, hardware lock/cache and production placement remain
open. See `2026-09-09-npu-allocator/REPORT.md` for exact evidence and replay.

`tests/npu/allocator-reset-emulation.S` corrects a separate lifetime defect:
native cold reset published a four-byte type-0x89 control allocation, then
cleared count/cursor and allowed the ID pool to reuse it. Two detours and a
20-byte adapter now initialize metadata before that allocation and preserve
its record. The native control writer no longer changes pool entries. A reset
must not discard records for published allocations; valid metadata alone
cannot detect live pointers retained elsewhere.

Five native primitive cases, four mutants, full core0 initialization, four
checked bridge cases and a later control-word write pass whole-memory checks.
All 31 detours with the first gate retained keep every hart parked. The word
costs 32 aligned bytes, leaving 2,305 bytes after bridge setup; the type-2
capacity deficit remains unresolved. This is an unpromoted, independently
contained cold-reset model, not safe active reset or hardware containment.
See `2026-09-09-npu-allocator-reset/REPORT.md` for replay and remaining contracts.

`tests/npu/allocator-startup-emulation.c/.S` selects seven reviewed core0 return
sites and the hart7 bridge caller at the getter entry. Other calls replay the
native first instruction and continue unmodified. The selected callers validate
type/role/cold state, then use the checked core and original lock routines.
Core0 failure enters the existing faulted idle only with an installed/enabled
strict control IRQ, saved interrupts enabled and no active callback. Otherwise
it holds with interrupts disabled and retained ownership; no service or callback
unwind is claimed. Hart7 publishes only the barrier fault and holds.

All seven core0 startup allocations are verified after IRQ8 installation, so
no new mailbox transport is needed. Eighteen failure/context cases, 52 control
replies, thirteen rejected legacy-version requests, five hart7 cases, eight
mutants, 36 preserved lookups and all 31 retained-gate detours pass. No failed
initializer resumes, and a post-commit fault retains its allocation. Whole
SRAM/heap/L2 checks and byte-identical replay apply. The startup getter hook
replaces the older hart7-only allocation detour, not both at once. Other
allocation callers, active-callback/IRQ-repair policy, memory budgeting and
physical delivery/containment/recovery remain open. See
`2026-09-09-npu-cold-allocator/REPORT.md` for exact scope and reproduction.

`tests/npu/txdone-init-emulation.c/.S` adds six selected cold API1/selector10
detours. Request/count and selected metadata checks, a private payload,
bufid/SKB ownership checks and a pre-load temporary bound preserve normal
TXDONE output while rejecting local failures. Partial descriptors/IDs and
active ownership are retained; failed helpers cannot silently clear the index
or publish legacy ready. Other callback consumers remain native and strict
API1 admission remains closed. This is not a production bootstrap route.

Sixty-two native cases, eight mutation tests, four integration controls and
four missing-model controls pass whole-memory/exact-write/lock checks. All
37 detours installed before reset retain every first startup gate. Replay is
byte-identical. Native RX0/2 fallback is equal before/after; corrected success
reads2,048 temporary
halfwords instead of8,192 across the4KiB allocation. The1,738-byte sidecar is
test-only and emits no patched firmware image. Actual host backing remains
unvalidated: the short-ring control stops at an access caught only by the
emulator. Full pointer/allocation provenance, asynchronous publication,
physical containment/lock/cache/drains and remaining boot/recovery paths stay
open. See `2026-09-09-npu-txdone-init/REPORT.md` for boundaries and replay.

## Host TXFREE Boundary

The unpromoted `005-mt7996-npu-txfree-preflight.patch` checks selected host
queue ownership, pointers, 512-entry metadata and DMA address before
attachment helpers. Normal allocation already requests 8 KiB. 152 host-C
cases, nine mutants, 34 unchanged controls, ten AArch64 objects and strict
checkpatch pass. The patch stays outside the firmware overlay/source lock.

Twenty-two native bridge cases feed recorded allocation-derived SET22/DESC10/
SET0 messages into the MT7996 fixture without preinitializing the descriptor
pointer. Full successful memory, exact writes/locks and strict API1 rejection
verify; receipts replay identically. MT7992 host rows test shared message
shape, not MT7992 firmware compatibility. Forged count still reaches a backing
failure caught only by the emulator, and three timeout-delivery alternatives
reach native ready despite host failure. Published ownership remains retained.
Earlier queue MMIO publication, actual DMA backing/cache, immutable ownership,
concurrent publication and full attachment/recovery/parity remain open. See
`2026-09-09-npu-txfree-host/REPORT.md` for boundaries and reproduction.

## Bridge Allocation Extents

Native bridge/header teardown now reproduces the 58,879-byte allocation
mismatch: the header getter adds 65,536. Four stores in a bridge-first
component order overwrite a following descriptor allocation; after actual
core0 startup the first store is 4,352 bytes beyond the heap. Eight primitives
and two startup cases pass exact memory/write checks and identical replay.

A 68 KiB ROM-table sizing hypothesis contains the selected header operations
in isolation but exceeds the startup budget by 8,448 bytes. The checked
allocator holds before publication, so this is not a fitting implementation.
The SKB initializer's hard-coded 28,672 entries also rule out shrinking its
allocation table alone. Full capacity/initialization/host-count contracts,
consumer bounds and placement remain open. No memory layout is promoted.
See `2026-09-09-npu-memory-budget/REPORT.md`.

## Command Ring Placement

The allocator layout now accepts optional immutable typed placements outside
the heap. Definition extents, alignment, wrapping, overlap and cached addresses
are checked; fixed records preserve native metadata but consume no heap cursor.
Backing, initialization and a non-aliasing address namespace remain caller
contracts. The metadata/result ABI is unchanged; the RV32 layout is 32 bytes.

An alternate test-only startup binding reserves all 32,784 command-ring bytes
in a PROGBITS section at 0x84060000. Native core0 initialization and the 68 KiB
bridge fit with 24,352 heap bytes left, without reducing descriptor/SKB/ring
capacity. Four selected header stores, eight native cached lookups and later
compiled type 2/9/10 allocations verify. The bridge size is changed in emulator
memory, not packaged in the ELF or a raw firmware image.

2,362 allocator differential cases, 64,000 threaded calls, 8,194 native queue
pairs and 28 mutation controls pass, alongside startup failure/control checks.
All 37 retained detours still park all harts; three receipts replay identically.
The queue probes enter explicit instruction slices and do not execute their
downstream helpers. Native consumers have no publication fences. Physical
cache/PMA/alias and ordering, complete loader backing, full allocation/consumer
closure and boot/recovery remain open. This profile stays unpromoted. See
`2026-09-09-npu-command-ring/REPORT.md`.

## Native Queue Ordering

`tests/npu/command-ring-order-emulation.S` adds four IORW fences through three
native detours. Its 44-byte test-only sidecar replays original operations at
producer publication, consumer acquisition and slot return without changing
queue capacity. It does not add cache maintenance or authorize reclamation.

96 pinned herd/RVWMO cases cover selected stale-payload/reuse outcomes and
successful handoffs. Producer acquire alone is redundant in this particular
coherent-memory projection; the four-boundary implementation is retained.
384 register/CSR comparisons and 8,194 native queue pairs pass. All 40 detours
installed before reset retain the initial gates. The unfenced baseline and
both exact receipt replays pass. Native slices and formal projections have
different scopes; neither proves physical cache/PMA, initialization visibility,
full alias/consumer/lifecycle closure, performance or NPU recovery. The candidate
remains unpromoted. See `2026-09-09-npu-ring-order/REPORT.md`.

## Host Generation-Control Client

`control-client.c/.h` implements a host byte codec and serialized
DISCOVER/BIND/STOP/STATUS client. It checks reply identity, exact stop epochs,
snapshot consistency and one outstanding local completion ticket. Failure or
abort is terminal; late completions cannot advance the client. No resource
allocation/free, Linux provider binding, reclamation or restart API is provided.

6,443 x86/AArch64 comparisons, eleven round trips with eight saved RV32 contexts,
twelve firmware scenarios, ten mutants and ASan/UBSan pass. A complete parked
mask is only a software observation. Explicit controls retain V1's same-epoch
wire-replay and replacement-provider ambiguity; transport ownership must close
both. See `CONTROL_CLIENT_CONTRACT.md` and the `2026-09-14-npu-control-client`
checkpoint. This does not make existing L1 or full-reset cleanup safe.

## V2 Control Identity And Transport

`control-v2.c/.h` and `control-v2-client.c` implement an 80-byte protocol
with a wire sequence, loader-supplied boot identity and checked STATUS binding.
It reuses the existing admission/barrier and host epoch/mask checks without
changing the V1 source or silently downgrading the wire protocol. Failed BIND
requests consume their sequence so duplicate replay cannot activate them later.

830 x86/AArch64 host and 254 x86/RV32 server comparisons, 21 scenarios, 51
malformed/boundary cases, six mutants and eight saved contexts pass. Original
firmware and V1 endpoints reject the new probe; the V1 regression receipt is
unchanged. A deliberately reused boot identity plus replayed old BIND remains
accepted, preserving the real loader uniqueness obligation.

Provider patch 928, now included in the integrated kernel patch, carries the complete request/reply through the
existing coherent bounce buffer; legacy GET drops the request body and remains
unchanged. 290 sanitizer assertions, six AArch64 kernel objects and strict
checkpatch pass, with unchanged public layout. The source lock now includes
the transport and the canonical firmware has the 80-byte bootstrap gate.
Real loader identity, mt76 caller binding, complete provider lifetime and
physical drains remain open. See `CONTROL_V2_CONTRACT.md` and
`research/checkpoints/2026-09-14-npu-control-v2/REPORT.md`.

## V2 Cold-Bootstrap Admission

`bootstrap-v2.c/.h` and the canonical `control-v2.c` dispatch gate join V2 control with the
existing cold-start/IRQ and six-command bootstrap binding. Requests stay at the
exact pinned buffer and are either 12 or 80 bytes. Binding too early would
invalidate the original bootstrap freshness predicate; the new gate consumes
and rejects that BIND without setting the admission nonce. Setup can continue,
but duplicate replay cannot bind later. Missing/stale identity fails cold startup.

Native reset/early version/original callback tests reach the existing core0
boundary at 0x8400e330, including the 56 KiB TX-check clear. Three valid profiles,
six early-BIND cases, six cold failures, six callback failures, 28 transport
rejections, 786 policy cases, eight mutants and 453 sanitizer assertions pass.
Standalone V2 regressions retain their prior behavior. The original V1/V2
sources were unchanged at that checkpoint; the merge now folds the guard into
the canonical V2 server and tests that source directly.

That first checkpoint did not cover all-hart/postgate or later-detour
composition, a real loader-identity generator or physical containment/drain
proof. No cleanup/restart capability is added. See `BOOTSTRAP_V2_CONTRACT.md`
and `research/checkpoints/2026-09-16-npu-bootstrap-control/REPORT.md`.

## V2 All-Hart Cold-Start Composition

The separate composition runner now installs all 50 retained detours before
native reset and relinks dependent components against the V2 base. Four
banked-PLIC profiles reach all eight initial parking gates with exact V2 masks;
six cold rejections, three allocator failures, seven missing-hook controls and
one stale-link control pass. 209 x86/AArch64 host and 96 x86/RV32 control
comparisons pass. The full ring and checked allocator/reset placement remain
selected, and no postgate packet sidecar executes.

A flat-PLIC limit control loses mailbox enable despite successful direct
handler calls. Initial parking composition is now covered; physical delivery,
loader identity/coherency/placement, postgate boot, provider/mt76 integration
and real drains/recovery remain open. That checkpoint made no packaged source
change; the current merge integrates the implemented components. See
`research/checkpoints/2026-09-16-npu-bootstrap-composition/REPORT.md`.

## Host Callback And Reference Lifetime

Two patches, now part of the unified driver build, cover selected Linux CPU lifetime boundaries.
Provider 929 initializes managed watchdog work before IRQ registration and
cancels it after devres releases the IRQ producers, including probe failure.
mt76 007 unpublishes both providers, waits for RCU readers, and retains references
through the detach function's queue cleanup. They compose with the existing
control-provider and earlier host candidates without changing public layout.

193 corrected provider cases, 24 corrected reader schedules, baseline controls,
four mutants and 12 AArch64 kernel objects pass. Actual driver/helper C executes
against explicit framework models under ASan/UBSan. This is not a loaded-kernel
or hardware test. Earlier token/ring cleanup, complete consumer IRQ/NAPI and
device lifetime, V2 integration, physical drains and safe recovery remain open.
See `research/checkpoints/2026-09-16-npu-host-lifetime/REPORT.md`.

## Host RX Packet Ownership

Patch 008, integrated after the host-lifetime correction, preflights complete RX
packets before skb ownership transfer, snapshots descriptor metadata after DMA
read barriers, bounds reported lengths by mapped spans, and retains incomplete
or allocation-failed packets. Complete length/capacity drops count against NAPI
budget; zero-budget polls do not refill page-pool buffers.

3,228 baseline/3,376 corrected host cases, eleven mutants, six AArch64 kernel
objects and strict checkpatch pass. Actual selected dequeue/poll/refill/cleanup
C executes against modeled skb/page-pool/DMA/NAPI dependencies. Physical producer
publication and complete ownership-safe teardown remain open, as do downstream
RXD/header/group extents and nonlinear payload views. No packaged source or
firmware image changes. See `research/checkpoints/2026-09-16-npu-rx-ownership/REPORT.md`.

## Shared RX Header Views

Unpromoted patch 009 follows the ownership fix into the shared MT7996 parser.
It pulls required RXD/data-header prefixes before caching pointers, preserves
fragmented data bodies, supplies flat control views, retains RX vectors across
header edits and guards absent-station reconstruction. MAIN/NPU0/NPU1 host tests
cover 7,680 baseline and 613,113 corrected executions, five baseline failures
and eleven mutants. Four AArch64 driver objects, two target-layout probes and
strict checkpatch pass. skb/framework dependencies remain explicit models.

Firmware-event body/TLV validation, full control/PPE/network-stack semantics,
real metadata/producer contracts, DMA and complete lifecycle remain open. No
packaged source or image changes. See
`research/checkpoints/2026-09-23-npu-rx-parser/REPORT.md`.

## Linked Host Modules

The retained mt76 candidates including RX patches 008/009 now link as
`mt76.ko`, `mt76-connac-lib.ko` and `mt7996e.ko` in an isolated AArch64 build
with NPU enabled. Six MT7996 NPU imports resolve to the linked mt76 module;
mt76 imports get/put from the built-in provider. A temporary symbol index from
installed mac80211/cfg80211/compat modules substitutes for the missing original
external `Module.symvers`. Three existing module-description warnings remain.

That first link check used the kernel before provider patches 928/929. Link
success does not establish loading, physical DMA, complete boot or recovery.
See `research/checkpoints/2026-09-23-npu-linked-modules/REPORT.md`.

## Linked Provider Kernel

Provider candidates 928/929 now rebuild and link inside an isolated prepared
kernel. Its configuration is unchanged, and regenerated exports include
get/put and `airoha_npu_wlan_control`. All three retained NPU-enabled mt76
modules relink against this kernel; an unloaded GPL probe resolves the control
API. Actual mt76 still calls only get/put, so V2 integration remains open.

Independent readback matches 45 files. The initial builds retain 65 kernel,
three mt76 and one probe description warnings under stripped-metadata
configuration, with no compiler/unresolved-symbol errors. This is prepared-tree
kernel/module composition, not loading, a packaged image, physical drains or
whole-device lifecycle acceptance. See
`research/checkpoints/2026-09-23-npu-provider-kernel-link/REPORT.md`.

## Linux Control Executor

The Linux control executor now binds the portable V2 client to a mutex and the
candidate provider transport. It has once-only initialization, explicit
operation checks, sticky errors and close joining active CPU calls. Forty-four
host cases, six mutants, two unloaded AArch64 module profiles and 83-file
independent readback pass. It is not yet called by mt76: fresh cold provider
lifetime, loader identity and bootstrap order must be established first.
See `LINUX_CONTROL_CONTRACT.md` and
`research/checkpoints/2026-09-23-npu-linux-control/REPORT.md`.

## Reset-Control Prerequisite

The cold-provider review found shared reset callbacks that use an indeterminate
write value and hide register errors. Candidate 930 preserves maps/polarity and
returns failures. All 147 reset entries pass 23,088 host-model cases, four
original controls, seven mutants and four AArch64 object builds. Each target
variant executes 5,007 native-instruction cases; this compiler already produces
matching nominal polarity but the original hides injected errors. Independent
readback verifies 132 files. No provider reset wiring or physical containment
is established. Loader identity/publication and V2 caller integration remain
open. See `research/checkpoints/2026-09-23-npu-reset-control/REPORT.md`.

## Replay

From the repository in WSL, with clang 21, lld 21, Unicorn 2.1.4 and pyelftools:

```sh
PYTHONPATH=.local/npu-reset/python-lib python3 tests/npu/test_barrier_protocol.py
PYTHONPATH=.local/npu-reset/python-lib python3 tests/npu/test_barrier_core5.py
PYTHONPATH=.local/npu-reset/python-lib python3 tests/npu/test_firmware_stop_irqs.py
python3 tests/npu/verify_barrier_evidence.py
PYTHONPATH=.local/npu-reset/python-lib python3 tests/npu/test_barrier_workers.py
PYTHONPATH=.local/npu-reset/python-lib python3 tests/npu/verify_worker_evidence.py
PYTHONPATH=.local/npu-reset/python-lib python3 tests/npu/test_firmware_mailbox_dispatch.py
PYTHONPATH=.local/npu-reset/python-lib python3 tests/npu/test_admission_protocol.py
PYTHONPATH=.local/npu-reset/python-lib python3 tests/npu/test_admission_native.py
PYTHONPATH=.local/npu-reset/python-lib python3 tests/npu/verify_admission_evidence.py
PYTHONPATH=.local/npu-reset/python-lib:tests/npu python3 tests/npu/test_control_client.py
PYTHONPATH=.local/npu-reset/python-lib:tests/npu python3 tests/npu/test_control_v2.py
PYTHONPATH=.local/npu-reset/python-lib:tests/npu python3 tests/npu/build_control_v2_provider.py
PYTHONPATH=.local/npu-reset/python-lib:tests/npu python3 tests/npu/test_bootstrap_control_v2.py
PYTHONPATH=.local/npu-reset/python-lib:tests/npu python3 tests/npu/test_bootstrap_v2_composition.py
PYTHONPATH=.local/npu-reset/python-lib:tests/npu python3 tests/npu/test_npu_host_lifetime.py
PYTHONPATH=.local/npu-reset/python-lib:tests/npu python3 tests/npu/test_npu_rx_ownership.py
PYTHONPATH=.local/npu-reset/python-lib:tests/npu python3 tests/npu/test_npu_rx_parser.py
python3 tests/npu/test_npu_linked_modules.py --build-name linked-replay
python3 tests/npu/test_npu_provider_kernel_link.py --build-name provider-replay --output-dir .local/npu-provider-kernel-link/replay-evidence
PYTHONPATH=.local/npu-reset/python-lib:tests/npu python3 tests/npu/test_npu_linux_control.py --build-name linux-replay --output-dir .local/npu-linux-control/replay-evidence
PYTHONPATH=.local/npu-reset/python-lib python3 tests/npu/test_npu_reset_control.py --build-name reset-replay --output-dir .local/npu-reset-control/replay-evidence
PYTHONPATH=.local/npu-reset/python-lib python3 tests/npu/test_npu_reset_native.py --output-dir .local/npu-reset-control/native-replay
```

The runner accepts system `ld.lld`, otherwise the locally unpacked
`.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld`. Proprietary inputs remain in
the existing ignored `.local/npu-quiescence/firmware/` directory with SHA guards.

Next: complete boot/helper/IRQ path closure; physical copy/PPE/tunnel/DMA drains;
production host integration; validated SRAM/code placement and cache
validation; then common Linux L1/full-reset/probe-unwind/removal retention and
late-completion generation checks. Full host-adapter parity and client Wi-Fi
acceptance remain separate open requirements.
