# Staging consumer integration contract

The consumer candidate extends the composed reader raw pair at commit
d7e818e. A single JAL x0 at 0x8400e51e goes to 0x84054b00, and an
RV32 ABI bridge returns to the existing work/idle continuation 0x8400e636
with the caller's stack (including +0x30) intact. The selected core3
startup/outer detours at e440/e4d4 and both earlier primary calls remain.
The original slice is e51e..e7f0; use instructions rather than decompiler
casts and do not simplify observable volatile access widths/order.

rxs_gather starts with the halfword cursor and owns no FIFO writes. Set
head, accepted, valid and commit on every return. commit==0 only on the
initial unowned head; a nonlast-limit with zero accepted still commits
the unchanged cursor. rxs_attempt(slot, id) makes the initial and optional
retry calls, handles +bc/+88 exactly, returns the ID to dispose and does
not return/clear a source, change the cursor, or manufacture a completion.
rxs_retire owns one real free per accepted entry and only the final cursor
store. For group rejection it skips attempts, not disposal. An unreturned
native scheduler call is never failure evidence. rxs_delay receives positive
10000 (gather) or 8000 (after a failed retry), an actual decrement/store loop.
No per-slot rearm, rollback of published siblings, READY writes or fake IRQ.

The coordinator provides stage_build.build(tmp) -> (selected_raw, reader_raw,
consumer_raw, info); stage_build.published(tmp) -> ((selected_live, reader_live,
consumer_live), proof). Each pair is (CODE bytes, DATA bytes). info has
entry, site, resume, code, data, body_sha256, body_bytes, symbols[name] (absolute
address), source, elf. tmp/stage.elf is retained when building in a supplied
empty directory. STAGE_PAIR.json is the publisher receipt. All negative/gate
claims must bind the correct raw or provisioned form.

stage_guest.Consumer(code,data) extends the prior Reader/Many fixtures with
admission of the independently verified consumer loader output. It supports
the earlier prepare(head,n,marker), real decoder and native MMIO/GDMA/free
services. stage_guest.indicate(d) runs the original public reader entry on
the already prepared guest, checks the actual resulting enqueue calls, and
returns its return code. stage_guest.iterate(d, hart=3, work=1, limit=...)
starts at the public staging slice after native producer or explicit test
queue setup, with the native worker live-ins and work word. It stops at
0x8400e4cc on normal return. No admission/READY cell is written.
d.calls15 records each scheduler call with site, phase, 9 words, and
return (None until observed); d.delays15 tracks countdown entry/iterations
for both native and replacement code. No store before it retires proves
publication. The caller may attach narrow observation hooks before iterate.
Prefer event/absolute address alignment over equating different instruction PCs.
The fixture is synthetic hardware data, not a cold running worker.

Do not edit prior checkpoints, gate/production rules, images, recovery or any
protected data. Return independently runnable local proposals and test oracles,
not claims of execution. The normal system remains board-disconnected.
