"""All inputs here are synthetic, including stand-ins for qualified receipts."""
from dataclasses import replace
from hashlib import sha256
import unittest

from gdma_retirement import (
    Copy, CopyState, DONE, ENABLE, GDMA_BASE, GuardTrace, HOST_VIEW, Inventory,
    Latch, Lease, Mark, Op, Origin, PhysicalState, PhysicalWitness, SELECTED_HART,
    SELECTED_WRITER, Step, StopCut, Transaction, Visibility, Writer,
    WriterGeneration, check,
)

COPY = Copy(Lease("fixture-boot", 7, SELECTED_HART, SELECTED_WRITER, "lease-7"),
            0x82000010, 0x82020000, 984)
CHAN = GDMA_BASE + 16 * SELECTED_WRITER.channel
BIT = 1 << SELECTED_WRITER.channel
UNRELATED_DONE = 1 << 31
OTHER = Writer("other-dma-fixture", 0)
GEN = "observed-g1-fixture"
DEVICE = Origin.DEVICE_MONITOR
PLATFORM = Origin.PLATFORM_MONITOR


def fixture(copy=COPY, *, first=100, gen=GEN, early=True):
    rows = []

    def add(op, address=None, word=None):
        rows.append(Step(first + 10 * len(rows), op, address, word))
        return rows[-1].seq

    add(Op.READ, CHAN + 8, 0)
    add(Op.FENCE)
    add(Op.WRITE, DONE, BIT)
    add(Op.FENCE)
    add(Op.READ, DONE, UNRELATED_DONE)
    add(Op.FENCE)
    add(Op.WRITE, CHAN, copy.source)
    add(Op.WRITE, CHAN + 4, copy.destination)
    add(Op.FENCE)
    launched = add(Op.WRITE, CHAN + 8, (copy.length << 16) | 0x23)
    add(Op.FENCE)
    if early:
        add(Op.READ, DONE, BIT | UNRELATED_DONE)
        add(Op.READ, CHAN + 8, ENABLE)
    add(Op.READ, DONE, BIT | UNRELATED_DONE)
    add(Op.READ, CHAN + 8, 0)
    add(Op.FENCE)
    add(Op.WRITE, DONE, BIT)
    add(Op.FENCE)
    ack = add(Op.READ, DONE, UNRELATED_DONE)
    guard = GuardTrace(copy.lease, ack + 9, tuple(rows), Origin.CPU_TRACE,
                       "fixture/cpu", True, True, True)
    txn = Transaction(copy, copy.lease.writer, gen, "reused-device-ticket")
    signature = sha256(b"x" * copy.length).digest()
    latch = Latch(txn, launched + 1, (first, guard.through), signature,
                  DEVICE, "fixture/device-latch")
    visible = Visibility(txn, ack + 5, HOST_VIEW, signature, DEVICE, "fixture/visible")
    return guard, latch, visible


def busy_prefix(guard):
    rows = guard.steps[:13]  # through the first post-launch ENABLE=1 read
    return replace(guard, steps=rows, through=rows[-1].seq)


def timeout_prefix(guard):
    rows = guard.steps[:13]
    return replace(guard, steps=rows + (Step(rows[-1].seq + 1, Op.TIMEOUT),))


def edit_step(guard, index, **changes):
    rows = list(guard.steps)
    rows[index] = replace(rows[index], **changes)
    return replace(guard, steps=tuple(rows))


def physical_fixture(copy=COPY):
    cut = StopCut(copy, copy.lease.boot, copy.lease.run_epoch + 1, 215, 500)
    a = WriterGeneration(copy.lease.writer, GEN)
    b = WriterGeneration(OTHER, "other-g-fixture")
    inv = Inventory(cut, (a, b), PLATFORM, "fixture/exhaustive-scope-inventory")
    receipts = tuple(PhysicalWitness(
        cut, member, PLATFORM, Mark(310, "fixture/held-submit-gate"),
        Mark(330, "fixture/no-engine-work"), Mark(350, "fixture/no-posted-writes"),
        cut.at) for member in inv.members)
    return cut, inv, receipts


class CopyEvidenceTests(unittest.TestCase):
    def test_early_done_is_active_not_complete(self):
        guard, latch, _ = fixture()
        prefix = busy_prefix(guard)
        r = check(COPY, prefix, latches=(latch,))
        self.assertIs(r.copy.state, CopyState.IN_FLIGHT)
        self.assertEqual(r.copy.reasons, ("done_with_enable_set",))
        self.assertEqual(r.copy.at, prefix.through)
        self.assertIs(r.physical.state, PhysicalState.UNKNOWN)

    def test_attributed_completion_with_or_without_a_busy_sample(self):
        for early in (False, True):
            with self.subTest(early=early):
                guard, latch, end = fixture(early=early)
                r = check(COPY, guard, latches=(latch,), visibility=(end,))
                self.assertIs(r.copy.state, CopyState.COMPLETED)
                self.assertEqual(r.copy.at, end.seq)
                self.assertEqual(r.copy.launch_generation, GEN)
                self.assertIs(r.physical.state, PhysicalState.UNKNOWN)
                self.assertEqual(r, check(COPY, guard, latches=(latch,), visibility=(end,)))

    def test_fence_w1c_programming_and_order(self):
        guard, latch, end = fixture()
        bad = (
            edit_step(guard, 0, word=ENABLE),  # no successful pre-idle sample
            edit_step(guard, 2, word=UNRELATED_DONE | BIT),  # broad W1C
            edit_step(guard, 5, op=Op.READ, address=DONE, word=0),
            edit_step(guard, 6, word=COPY.source + 1),
            edit_step(guard, 7, word=COPY.destination + 1),
            edit_step(guard, 9, word=((COPY.length - 1) << 16) | 0x23),
            edit_step(guard, 10, seq=guard.steps[9].seq),
            replace(guard, steps=guard.steps[:12] + guard.steps[15:]),  # ACK on DONE alone
        )
        for i, wrong in enumerate(bad):
            with self.subTest(case=i):
                r = check(COPY, wrong, latches=(latch,), visibility=(end,))
                self.assertIs(r.copy.state, CopyState.CONFLICT)

    def test_stale_done_ack_failure_and_ack_prefix(self):
        guard, _, _ = fixture()
        stale = edit_step(replace(guard, steps=guard.steps[:5]), 4, word=BIT)
        self.assertIn("preclear_not_observed", check(COPY, stale).copy.reasons)
        _, latch, end = fixture()
        ackfail = edit_step(guard, -1, word=BIT)
        r = check(COPY, ackfail, latches=(latch,), visibility=(end,))
        self.assertIs(r.copy.state, CopyState.UNKNOWN)
        self.assertIn("ack_clear_not_observed", r.copy.reasons)
        r = check(COPY, replace(guard, steps=guard.steps[:-1]),
                  latches=(latch,), visibility=(end,))
        self.assertIs(r.copy.state, CopyState.UNKNOWN)

    def test_reused_ticket_nonce_ranges_across_generations(self):
        _, old_start, old_end = fixture()
        for key in (replace(COPY.lease, run_epoch=8), replace(COPY.lease, boot="new-boot")):
            with self.subTest(key=key):
                copy = replace(COPY, lease=key)
                guard, latch, end = fixture(copy, first=1000, gen="new-device-g")
                self.assertEqual(old_start.txn.ticket, latch.txn.ticket)
                r = check(copy, guard, latches=(old_start, latch), visibility=(old_end,))
                self.assertIs(r.copy.state, CopyState.UNKNOWN)
                self.assertIn("device_generation_unknown", r.copy.reasons)
                stale_tag = replace(end, txn=replace(end.txn, generation=GEN))
                r = check(copy, guard, latches=(latch,), visibility=(stale_tag,))
                self.assertIs(r.copy.state, CopyState.CONFLICT)
                self.assertIn("device_generation_mismatch", r.copy.reasons)
                r = check(copy, guard, latches=(old_start, latch), visibility=(old_end, end))
                self.assertIs(r.copy.state, CopyState.COMPLETED)

    def test_lease_hart_channel_ticket_transfer_and_view_are_not_interchangeable(self):
        guard, latch, end = fixture()
        other_leases = (replace(COPY.lease, nonce="other-lease"),
                        replace(COPY.lease, hart=2),
                        replace(COPY.lease, writer=replace(SELECTED_WRITER, channel=0)))
        for k in other_leases:
            wrong = replace(end, txn=replace(end.txn, copy=replace(COPY, lease=k)))
            self.assertIs(check(COPY, guard, latches=(latch,), visibility=(wrong,)).copy.state,
                          CopyState.UNKNOWN)
        for changes in ({"source": COPY.source + 1}, {"destination": COPY.destination + 1},
                        {"length": COPY.length - 1}):
            wrong = replace(end, txn=replace(end.txn, copy=replace(COPY, **changes)))
            self.assertIn("visibility_transfer_mismatch",
                          check(COPY, guard, latches=(latch,), visibility=(wrong,)).copy.reasons)
        for wrong in (replace(end, txn=replace(end.txn, ticket="different-transaction")),
                      replace(end, view="cpu-cache-snapshot"),
                      replace(end, destination_sha256=b"\0" * 32),
                      replace(end, seq=guard.through + 1),
                      replace(end, seq=guard.steps[-1].seq - 1)):
            self.assertIsNot(check(COPY, guard, latches=(latch,), visibility=(wrong,)).copy.state,
                             CopyState.COMPLETED)

    def test_other_dma_writer_does_not_supply_attribution(self):
        guard, latch, end = fixture()
        # Identical bytes and tuple, and even a ticket collision, prove nothing
        # about the GDMA transaction when the observed bus master differs.
        for writer in (OTHER, replace(SELECTED_WRITER, channel=0)):
            foreign = replace(end, txn=replace(end.txn, writer=writer))
            r = check(COPY, guard, latches=(latch,), visibility=(foreign,))
            self.assertIs(r.copy.state, CopyState.UNKNOWN)
            r = check(COPY, guard, latches=(latch,), visibility=(foreign, end))
            self.assertIs(r.copy.state, CopyState.COMPLETED)  # this is historical, not exclusive ownership

    def test_unexpected_second_launch_on_owned_channel(self):
        guard, latch, end = fixture()
        copy = replace(COPY, lease=replace(COPY.lease, nonce="unserialized-lease"))
        other = replace(latch, seq=latch.seq + 1, txn=replace(latch.txn, copy=copy))
        r = check(COPY, guard, latches=(latch, other), visibility=(end,))
        self.assertIn("another_lease_latched_on_selected_channel", r.copy.reasons)
        self.assertIs(r.copy.state, CopyState.CONFLICT)

    def test_duplicate_latch_or_completion_is_conflicting(self):
        guard, latch, end = fixture()
        for duplicate in (end, replace(end, seq=end.seq + 1)):
            r = check(COPY, guard, latches=(latch,), visibility=(end, duplicate))
            self.assertIs(r.copy.state, CopyState.CONFLICT)
            self.assertIn("duplicate_completion", r.copy.reasons)
        r = check(COPY, guard, latches=(latch, latch), visibility=(end,))
        self.assertIn("duplicate_device_latch", r.copy.reasons)

    def test_cpu_only_and_emulated_generation_are_unknown(self):
        guard, latch, end = fixture()
        for origin in (Origin.CPU_TRACE, Origin.MODEL):
            r = check(COPY, guard, latches=(replace(latch, origin=origin),),
                      visibility=(replace(end, origin=origin),))
            self.assertIs(r.copy.state, CopyState.UNKNOWN)
            self.assertIn("device_generation_unknown", r.copy.reasons)
        r = check(COPY, guard)  # perfect guard-shaped projection alone
        self.assertIn("device_generation_unknown", r.copy.reasons)
        self.assertIs(r.physical.state, PhysicalState.UNKNOWN)
        for changes in ({"origin": Origin.MODEL}, {"irqs_gated": False},
                        {"serialized": False}, {"lossless": False}):
            r = check(COPY, replace(guard, **changes), latches=(latch,), visibility=(end,))
            self.assertIn("no_qualified_guard_projection", r.copy.reasons)

    def test_missing_device_generation_or_gap_is_unknown(self):
        guard, latch, end = fixture(gen=None)
        r = check(COPY, guard, latches=(latch,), visibility=(end,))
        self.assertIs(r.copy.state, CopyState.UNKNOWN)
        self.assertIn("device_generation_unknown", r.copy.reasons)
        guard, latch, end = fixture()
        for g, start, finish in (
            (guard, latch, replace(end, txn=replace(end.txn, generation=None))),
            (guard, replace(latch, generation_window=None), end),
            (busy_prefix(guard), replace(latch, generation_window=(100, latch.seq)), None),
        ):
            r = check(COPY, g, latches=(start,), visibility=() if finish is None else (finish,))
            self.assertIs(r.copy.state, CopyState.UNKNOWN)
            self.assertIn("device_generation_unknown", r.copy.reasons)

    def test_timeout_not_resolved_by_late_copy(self):
        guard, latch, end = fixture()
        for ends in ((), (end,)):
            r = check(COPY, timeout_prefix(guard), latches=(latch,), visibility=ends)
            self.assertIs(r.copy.state, CopyState.UNKNOWN)
            self.assertIn("timeout_unresolved", r.copy.reasons)
            self.assertIs(r.physical.state, PhysicalState.UNKNOWN)
        # DONE absent: the guard never makes the paired control read in s1.
        guard = edit_step(guard, 11, word=UNRELATED_DONE)
        guard = replace(guard, steps=guard.steps[:12] + (Step(guard.steps[12].seq, Op.TIMEOUT),))
        r = check(COPY, guard, latches=(latch,))
        self.assertIn("timeout_unresolved", r.copy.reasons)

    def test_outside_selected_scope(self):
        for copy in (replace(COPY, length=0), replace(COPY, length=0x10000),
                     replace(COPY, lease=replace(COPY.lease, hart=2,
                                                writer=replace(SELECTED_WRITER, channel=1)))):
            self.assertIn("outside_selected_nonempty_path", check(copy).copy.reasons)


class PhysicalEvidenceTests(unittest.TestCase):
    def test_independent_cut_does_not_fix_timeout(self):
        guard, latch, end = fixture()
        stop, inventory, witnesses = physical_fixture()
        r = check(COPY, timeout_prefix(guard), latches=(latch,), visibility=(end,),
                  stop=stop, inventory=inventory, witnesses=witnesses)
        self.assertIs(r.copy.state, CopyState.UNKNOWN)
        self.assertIn("timeout_unresolved", r.copy.reasons)
        self.assertIs(r.physical.state, PhysicalState.WITNESSED_AT_CUT)
        self.assertEqual(r.physical.cut, stop)

    def test_neither_completed_copy_nor_partial_writer_set_is_quiescence(self):
        guard, latch, end = fixture()
        stop, inventory, witnesses = physical_fixture()
        for proofs in ((), witnesses[:1], (witnesses[0], replace(witnesses[1], origin=Origin.MODEL)),
                       tuple(replace(w, origin=Origin.CPU_TRACE) for w in witnesses)):
            r = check(COPY, guard, latches=(latch,), visibility=(end,),
                      stop=stop, inventory=inventory, witnesses=proofs)
            self.assertIs(r.copy.state, CopyState.COMPLETED)
            self.assertIs(r.physical.state, PhysicalState.UNKNOWN)
            self.assertIn(inventory.members[1], r.physical.missing)
        r = check(COPY, stop=stop, witnesses=witnesses)
        self.assertIn("no_qualified_writer_inventory", r.physical.reasons)

    def test_stop_epoch_boot_generation_and_cut_can_not_be_replayed(self):
        stop, inv, (a, b) = physical_fixture()
        for changes in ({"stop_epoch": stop.stop_epoch + 1}, {"boot": "other-boot"}, {"at": stop.at - 1}):
            stale = replace(a, cut=replace(stop, **changes))
            r = check(COPY, stop=stop, inventory=inv, witnesses=(stale, b))
            self.assertIs(r.physical.state, PhysicalState.UNKNOWN)
        for generation in (None, "different-device-g"):
            stale = replace(a, member=replace(a.member, generation=generation))
            r = check(COPY, stop=stop, inventory=inv, witnesses=(stale, b))
            self.assertIs(r.physical.state, PhysicalState.UNKNOWN)
            if generation is None:
                self.assertIn("device_generation_unknown", r.physical.reasons)
        unknown_inventory = replace(inv, members=(replace(a.member, generation=None), b.member))
        self.assertIn("device_generation_unknown",
                      check(COPY, stop=stop, inventory=unknown_inventory).physical.reasons)

    def test_closed_gate_and_engine_idle_are_not_fabric_visibility(self):
        stop, inv, (a, b) = physical_fixture()
        for bad in (replace(a, gate_held_through=stop.at - 1),
                    replace(a, fabric_visible=Mark(a.engine_idle.seq + 1, "")),
                    replace(a, fabric_visible=Mark(a.engine_idle.seq - 1, "fixture/out-of-order"))):
            r = check(COPY, stop=stop, inventory=inv, witnesses=(bad, b))
            self.assertIs(r.physical.state, PhysicalState.UNKNOWN)
            self.assertIn("gate_idle_fabric_order_or_coverage_missing", r.physical.reasons)

    def test_omitted_prior_generation_and_conflicting_active_sample(self):
        guard, latch, _ = fixture()
        stop, inv, (a, b) = physical_fixture()
        new_a = replace(a, member=replace(a.member, generation="replacement-generation"))
        r = check(COPY, busy_prefix(guard), latches=(latch,), stop=stop,
                  inventory=replace(inv, members=(new_a.member, b.member)), witnesses=(new_a, b))
        self.assertIn("inventory_omits_observed_launch_generation", r.physical.reasons)
        a = replace(a, gate_closed=Mark(215, "fixture/gate"), engine_idle=Mark(219, "fixture/idle"))
        r = check(COPY, busy_prefix(guard), latches=(latch,), stop=stop, inventory=inv, witnesses=(a, b))
        self.assertIs(r.copy.state, CopyState.IN_FLIGHT)
        self.assertIn("active_sample_conflicts_with_platform_idle", r.physical.reasons)
        self.assertIs(r.physical.state, PhysicalState.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
