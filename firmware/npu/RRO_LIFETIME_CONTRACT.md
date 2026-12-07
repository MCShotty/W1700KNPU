# RRO Ownership Journal

> **Reconciliation status (2026-12-07):** Since the 2026-10-23/24 notes below, the shipping `r38728-merged-3e2654d3e6-tx7` stack (lock `fcc181b2`, Linux `6.18.64`, `mt76` `r7`, checked pair `3b28d3f2…`/`0d34c8c8…`) completed offline qualification of the full V3 RRO constructor (139 extents, 129 publications, `2026-12-04-rro-constructor`), checked RRO CLOSE ack (`tx5` / `9999-w1700k-zz-rro-close-ack.patch`), V3 RRO receive-credit preservation (`tx6p3` / `905-w1700k-preserve-checked-rro-credits.patch`), radio WFDMA fetch stop (`tx6p4` / `906-w1700k-quiesce-checked-radio-dma.patch`), publisher joining (`tx6p5` / `907-w1700k-join-checked-npu-publishers.patch`), and the 339-exchange r7/TX7 joint run (`2026-12-04-tx7-joint-irq`). Physical DMA/TXFREE retirement, BA-ID reuse fencing across hot reset, and board qualification remain open. See [docs/NPU_REVERSE_ENGINEERING_MAP.md](../../docs/NPU_REVERSE_ENGINEERING_MAP.md).

Status: identity-bearing transport integration under qualification, not a
physical retirement mechanism. `rro-lifetime.c` is part of the normal RV32
archive and the canonical provider Kbuild. Actual provider-owned allocation,
process-context mt76 bridges and early closing handoff now invoke it. Native
broker enrollment and correlated replies are implemented; current raw-pair and
provider qualification remain pending. Actual MCU/work-item generations, hot
reset and physical retirement are still incomplete. Legacy selectors0/1/3
remain denied; typed RRO transport is a separate admission path.

## Current Retained Host BA Association

Status0 now snapshots actual RX-TID serial, original active WLAN/TID and primary
WCID into a separate preallocated1025-entry binding table attached to the pinned
owner. The table stays below32KiB; the existing owner stays below64KiB. All
unpublished allocation/reference failures unwind both objects. Published table,
records and pins remain independently retained; no event allocates a BA record.
Core association fields are write-once. Conflicting serial or tuple cannot rebind
the first association and retains the proposed fault metadata. Missing-owner
events still latch the pre-publication error; they cannot publish a later owner.

DELETE requires the retained session/WLAN/TID association and snapshots its BA
serial without looking up the current RX object. Work checks that snapshot and
tuple before the existing typed reset-generation/ticket operations. Generation1
is still the initial reset journal generation, not the BA creation serial.
Closed/faulted valid metadata remains held without new reset admission. No
provider-loss CPU fallback, production retirement/rearm or free authority is added.

The combined actual selected RX creation/shutdown/stop, AMPDU, per-link BA loop,
status/DELETE and complete owner C passes23 setups/14 controls. Separate worker
23/eight includes explicitly synthetic prior BA enrollment; real creation/status
is executed in the joint fixture. Framework scheduling/locks/references, provider
transport, IRQ-abort effect and physical MCU/backing/drain remain models.

First unseen cookie-less late status can still bind a replacement. Current
firmware reachability/order, association authentication and late/reuse fencing
remain unqualified. Close rejects later admission but is not a join for a status
writer already accepted before close; the final tid->id write follows helper
owner-lock release while retaining the TID lock/RCU. Full hot CPU lifetime must
cover these readers/writers before consumer or backing retirement. Parked-only
transport remains unchanged; no module-load/image/hardware/client proof follows.

## Accepted Owned BA Writer Join - 2026-10-24

The owned process join requires monotonic closed admission, joins the actual WED
work callback, waits an RCU grace period, and only then records joined if inflight
is clear. Successful owned BA admission and its final TID ID write share the
existing RCU read-side section; a writer admitted before close is covered by the
subsequent grace period. Three outer work cancellations remain for legacy WED.
No process wait holds owner lock, RCU or device mutex at the inspected callers.

Selected actual C passes37 measured setups/eight compiled controls with pthread
RCU/work/lock models, ASan/UBSan/leaks and separate TSan. Actual kernel scheduling
is not executed. Late retained metadata may still arrive: joined is not a complete
RX/NAPI/IRQ/PCIe/device ingress join, firmware association/reuse fence or physical
drain/retirement/free/rearm authority. Existing parked-only guards remain. Current
module produceraa15d714/lock1c1573cb; read ba-join REPORT/EVIDENCE.

## PCI Callback And Tasklet Join - 2026-10-24

Primary/HIF2 IRQ registrations retain exact requested IDs, independently of PCI
vector IDs, plus separate acquisition flags. Serialized PCI lifecycle cleanup
masks sources and closes poll-completion scheduling under the IRQ lock, removes
registered callbacks, then joins the tasklet before consumer token/DMA cleanup.
Normal removal retains the HIF2 device reference through unregister and acquired
vector frees. IRQ zero and failed acquisition prefixes are accounted for.

Selected actual C passes234 setups/13 controls with kernel/PCI/WED/tasklet/DMA/
MCU/reference effects modeled. Current modules:producer99e7ac56/locke54552fe.
This is not complete RX/NAPI or separate NPU ingress exclusion, concurrent HIF2
driver/devres binding pinning, physical drain or retirement/free/rearm authority.
Full cold-prefix unwind, firmware reuse and hot admission remain unqualified.
NAPI ownership release is not callback return. RX releases explicit RCU before
the completion callback; TX invokes IRQ enable after completion. Those tails
still require lifetime exclusion before consumer-private storage retirement.
Read pci-join REPORT/EVIDENCE; no hardware or current-image acceptance follows.

## 2026-10-24 - Tracked NAPI And NPU IRQ CPU Cleanup

MT7996 opts into separate registered/enabled state serialized by a control mutex.
Permanent cleanup closes add/enable, disables enabled slots only, joins explicit
RX/NPU/TX poll RCU sections through completion/rearm, then deletes registered NAPI
and frees/nulls dummy netdev pointers. Reset paths use the tracked slot set and
join disabled tails. RX budget0 does not process RX/page-pool operations; TX
budget0 cleans TX without completing NAPI. Other drivers remain untracked.

NPU IRQ close is serialized with registration/start by the device mutex. It
rejects future registration/start/rearm, attempts suppression and removes all
requested exact IRQ/queue-cookie actions even if physical masking fails. Normal
remove places NPU IRQ close/NAPI join after MCU/PCI close and before token/DMA
cleanup. Partial/repeated tracked CPU cleanup does not double-disable or free.

Actual selected C passes NAPI44/12/separate TSan, IRQ360/10 and PCI234/14. Current
regressions/four links pass (producer8582153e/lock1177bd53,17 fuzz0 outputs).
NAPI/RCU/IRQ/framework effects are models, not Linux concurrency or physical
drain qualification. Full cold-prefix async work/MCU lifetime, concurrent HIF2
binding, firmware association/reuse, hot admission and physical retirement/rearm
remain. Native q3 is terminal failure on profile2 PUBLISH0 after two complete
profiles; compact replay is still frozen/live. No full image/hardware/client pass.
Read napi-lifetime REPORT/EVIDENCE. The full NPU objective remains active.

New detach CPU controls are themselves conditional on the driver opt-in flag;
selected actual detach C passes16 setups/two controls across tracked/untracked
and absent/present provider models. Existing non-opt-in detach behavior remains.
Reset re-enable requires both allocation and registration. Actual full/L1 RX
enable loops execute in readiness cases; unallocated registered RX stays disabled.

## Current Provider Integration

`rro-native.c` now implements the reconstructed target memory effects using
the same journal and the new typed client/codec/broker transport.
Publication latches exposure before table access, clears complete element
blocks, sets signature bytes and verifies exact readback. Session publication
preserves nonsignature bytes. Reset requires the caller's generation/ticket,
checks the exact retained table pointer and changes only signature bytes for
the selected ID, including ID1024. Partial/error prefixes remain retained.
The integrating caller must provide stable plan/context, mapped backing and CPU
exclusion for the whole call. These callbacks establish no physical capability.
The 256-byte protocol binds the full provider/endpoint/boot/nonce/epoch identity,
profile, operation and control sequence. Publication also binds ordinal, journal
ticket, selector and all four words; reset binds session/generation/ticket.
Only reply tag/status may change. This is correlation, not cryptographic
authentication or a physical MCU witness. Host client/broker integration passes
19,261 complete journal comparisons across all three profiles and two reset
generations, with five compiled controls; raw-pair target qualification is pending.

The 2026-10-23 rro-native checkpoint includes 14,412 host sanitizer cases/four
controls, full exact-normal-object Unicorn RV32 execution, supplemental
host-seeded boundary faults and six observer-method units. These are distinct
proof scopes; MCU success and backing/exclusion remain models, not hardware.

An independent heap owner belongs to the provider's existing retained DMA
lifetime and pinned-reference contract. It snapshots protected identities and
records full backing before enrollment/caller output. Four optional operations
provide open/allocate/publish/close through consumer-mutex process wrappers.
Three additional reset operations now connect retained work to typed NPU-reset,
MCU-begin and MCU-complete phases with exact session/reset-generation/ticket.
Only EOPNOTSUPP at open permits the legacy managed-allocation lane.

Publication retains possible exposure and its host invocation ticket before a
typed RPC, while the provider process mutex joins that call. The control mutex
returns the exact accepted sequence. A separate origin/control/step chain extends
the immutable TX allocation serial, preserving every late handle/geometry/identity
check. Errors hold both ownership and control state; host/native journals remain
separate. Owned initializer errors propagate before hardware entry.
Owned free attempts closing before mode checks/managed frees and never falls
through after provider loss. Lower detach also closes before unpublication.
Neither closing call claims CPU join or any physical domain observation.

The new raw pair uses outer ABI2 so a current kernel rejects older ABI1 pairs.
The 30,588-byte boot-owned native session is materialized zero inside CODE, not
borrowed from unused SRAM. That binding is implemented but remains unqualified
until image/link/readback and actual target-transport tests pass. MCU/reset work
identity, hot execution and physical retirement remain required.

## Current Retained Reset Integration

The one-shot consumer owner starts at journal generation1, not an authenticated
BA lifetime. Its typed NPU and MCU-begin failures prevent a new physical MCU call;
it rechecks close after the sleeping begin bridge. Raw physical MCU return and
typed completion-bridge return remain separate. Exact late host metadata can be
recorded after close without issuing a new RPC, joining CPUs or granting free
authority. The parked-only client/broker guard is unchanged; hot use is open.

The ba-status checkpoint refreshes6150 actual provider/client/broker/native
host-C reset transactions across three profiles/two journal generations,12
negative cases/three controls,22 worker/eight controls,18 measured BA setups/six,
broad456 allocation/fault cases/four and1090 callers/seven. Four target modules
link and142 units pass,zero skips. Backing/transport/MCU/concurrency remain models.
The older BA15 label was hardcoded; counter-only replay measures14 old setups
with every old assertion retained. Four new setups yield18; old receipts remain.

The parser requires complete32-bit status0 before WCID/TID lookup and binding.
Legacy DELETE IDs above1024 skip allocation without stopping later TLVs;1024
is valid. Owned invalid tuples still reach retained fault handling. No cached-
pointer status3 retry or ambiguous-descriptor RX recycling was restored. These
rules do not authenticate a BA lifetime or qualify a late-event/reuse fence.

## Current Device-Local RX-TID Creation Identity

The ba-creation checkpoint adds an immutable nonzero u64 serial to each actual
successfully allocated RX-TID before its RCU publication. A per-mt76-device
sequence is protected by the existing device mutex. Failed allocation consumes
no serial. MCU failure does not recycle a published serial. Exhaustion returns
EOVERFLOW before shutting down an existing object; ordinary ENOMEM still follows
the existing stop-before-allocation behavior. No BA stop/recovery reset is added.

The actual selected creation/shutdown/stop/AMPDU/per-link BA/event suite passes19
measured setups/12 compiled controls, including distinct WCID/TID creations and
the final u64 value. Framework/concurrency/physical MCU remain host models.
Current BA18/six, worker22/eight, joint6150 resets/12 negatives/three controls,
broad456/four, callers1090/seven and142 units pass; all four modules link.

This serial is not carried by current firmware events and has not yet been
propagated into immutable retained BA status/delete/reset associations. It is
neither a host arrival ordinal nor a reset-journal generation. An injected
cookie-less late status still selects the replacement even when creation serials
differ. This proves host indistinguishability, not real firmware reachability.
A current-build firmware cookie or qualified late/reuse fence remains required.
No hot admission, production retirement/rearm, DMA drain or free authority follows.

## Current RX BA Creation And Link Evidence

The ba-link checkpoint executes the actual RX-TID start/shutdown/stop, AMPDU,
per-link RX BA loop and status parser together in14 measured host setups/seven
controls. The status path now follows def_wcid and takes tid->lock, rejecting an
already stopped object under the same lock as shutdown. RCU protects lookup and
disposal; RCU scheduling, locks, nested types, allocation, active-link iteration,
work and physical MCU remain models, not kernel-concurrency qualification.

The host fixture injects an old-looking status after replacement and observes
the current slot receiving it. This establishes host indistinguishability, not
real-firmware reachability/order or a physical race. A current-build firmware
cookie or qualified reuse fence remains required. No actual BA token/generation
was created by this fix. MCU errors retain the published context, including
partial per-link enable; no physical rollback/free authority is established.
Current BA18/six, worker22/eight, joint6150 resets/12 negatives/three controls,
broad456/four, callers1090/seven and142 units pass; all four target modules link.
Parked-only guards, hot admission and physical-retirement limits remain unchanged.

## Identity And Storage

The caller supplies an initially zeroed, exclusively owned lifetime object and
an immutable plan. Serialize every operation on that object. Only the sticky
first-error latch may be written asynchronously. Plan identity includes exact
64-bit provider and endpoint identities, boot and nonce identities, an epoch,
and the V3, V3.1 or V3.1-WED profile. These opaque values do not acquire real
device references. The integrating code must hold those references and the
backing allocation storage independently.

Enroll the actual allocation prefix, in selected-source order. The complete
profiles have 139, 139 and 137 extents: 128 element blocks of 65,536 bytes,
eight MSDU blocks and an 8,192-byte session table, with the profile-specific BA
or EMI allocations. Preserve the full CPU pointer, DMA handle and byte length.
Reject CPU overflow/overlap, unrepresentable high DMA bits, alias overlaps and
overlap with declared mailbox, TX, RX-event, native or BAR spans. The alias
check models the selected firmware's address window; it does not prove physical
PMA/cache correctness or exclusive reservation of undeclared memory.

The journal stores metadata, not the allocation bytes. Its integrity checks
assume readable, writable caller-owned storage. They do not make arbitrary
unmapped pointers safe or establish cross-thread synchronization.

## Publication And Reset

`publish_begin` constructs the exact four payload words for each of the 128
element publications followed by the session-table publication. It latches
possible exposure and allocates a nonzero ticket before returning a command.
The actual transport must bind that ticket to its particular transfer. A
transport error retains the ambiguous extent and a sticky error; it is not
permission to free or retry from a new identity. An exact late completion can
update bookkeeping before the CPU join but cannot clear the sticky error.

All 1,025 session IDs, including the special final ID, have separate reset
generations. Requeuing an outstanding generation returns its existing ticket.
NPU completion must match that generation and ticket before the MCU phase can
begin. Each transport has one in-flight credit. Failures retain the phase,
ticket and first transport error. Successful MCU completion advances the
generation; old completions cannot complete a newer request. Scalar
constructors2/7 are not interchangeable with these commands.

The request counter never wraps and reserves the final representable ticket
for retirement. Real generation creation, work-item retention, process/atomic
context handoff and completion authentication are integration obligations.

## Closing Is Not Reclamation

`retirement_begin` blocks new work and records the current or immediately next
stop epoch. Closing does not discard pending publications, reset requests or
extent metadata. An exact ticket/epoch CPU join must be recorded before any of
the five domain observations. After that join, transport completions are stale.
Only the complete set reaches `NPU_RRO_DRAIN_RECORDED`.

That state records caller assertions. It is not proof that a physical IRQ,
DMA engine, native firmware, cache or PMA domain is quiescent. There is no free,
reset, cancellation, rearm, reinitialization or reclamation-capability API.
Even a fully recorded retirement retains every extent. The actual handoff
must precede the selected explicit RRO frees, not merely final mt76 detach.

See `RRO_LIFETIME_REQUIREMENTS.md` for the remaining operational and physical
contract. Never use a successful journal call as a substitute for it.

## Executed Coverage

`tests/npu/test_rro_owner.py --name <fresh-name>` compiles the selected mt7996
geometry into the host harness. Its 5,279 ASan/UBSan/leak cases cover complete
profiles, every allocation/publication prefix, all session IDs, reset ordering,
duplicates, ambiguous errors, late completions, credit limits and every subset
of the five domain observations. Addresses and devices are synthetic metadata.
The counter boundary uses injected near-exhaustion state, not billions of calls.

Three controls remove the exposure latch, ticket comparison or join gate.
Each must compile and fail at its specific assertion, without a sanitizer
fault. The 134 emitted frames must exactly match the independently executed
selected caller frames. These are host executions and byte comparisons, not
execution of the new RV32 or AArch64 journal instructions. Consult the dated
checkpoint for the actual compilation, module-link and image qualification
scope; old images do not gain new source merely because their hashes still match.

The rro-provider checkpoint additionally executes 448 actual provider/core/bridge
cases and four compiled controls, with DMA/reference/framework models. The 1,090
selected caller cases and seven controls run actual consumer/process wrappers:
1,040 explicitly optional-provider cases and 50 modeled owned-provider cases.
The latter check error propagation and retained teardown, not successful current
RRO or full joint kernel execution. Baseline leak checks remain enabled; the four
provider mutants disable only leak checking for intended pre-disposal exits.
