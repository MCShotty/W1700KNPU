import copy
import hashlib
import json
import unittest
from unittest.mock import patch

import hart3 as h

E, L, P = h.ENTRY, h.LINK, h.SITE
START, HELP, NEST = L - 4, 0x8400ea00, 0x8400eb00
NOP, RET, RESTORE = "0100", "8280", "8240"  # c.nop, c.jr ra, c.lwsp ra,0(sp)
ID, IMAGE = "synthetic-01", "1" * 64
LAYOUT = dict(schema="hart3-layout/v1", code_sha256=IMAGE, spans=[
    [L - 12, L + 12], [h.PUT, h.PUT + 8], [E, P + 8],
    [HELP, HELP + 16], [NEST, NEST + 16],
])


def jal(pc, target, rd=1):
    off = (target - pc) % (1 << 21)
    v = (0x6f | rd << 7 | (off & 0xff000) | ((off & 0x800) << 9)
         | ((off & 0x7fe) << 20) | ((off & 0x100000) << 11))
    return v.to_bytes(4, "little").hex()


def insn(pc, ra, word, nxt, **extra):
    return dict(pc=pc, ra=ra, word=word, next_pc=nxt, **extra)


def incoming():
    return insn(START, 0, jal(START, E), E)


def window(path, stop_ra, xlen=32):
    rows = []
    for i, row in enumerate(path):
        after = path[i + 1]["ra"] if i + 1 < len(path) else stop_ra
        rows.append(dict(row, hart=3, seq=10 + i, next_ra=after))
    stop = dict(hart=3, seq=10 + len(rows), ra=stop_ra, pc=rows[-1]["next_pc"], capture_id=ID)
    return dict(schema="hart3-retire/v1", capture_id=ID, code_sha256=IMAGE, xlen=xlen,
                physical=False, observer_writes=False, retired=rows, snapshot=stop)


class RetirementTests(unittest.TestCase):
    def test_incoming_edge_can_reach_entry_before_body_retires(self):
        out = h.classify(window([incoming()], L), LAYOUT)
        self.assertEqual((out["incoming_call"]["pc"], out["incoming_call"]["link"]), (START, L))
        self.assertEqual(out["snapshot"]["pc"], E)
        self.assertEqual(out["own_pcs"], [])
        self.assertEqual(out["child_calls"], [])
        self.assertEqual(out["return_status"], "pending-at-snapshot")
        # The same entry PC and RA after a linkless jump prove no call.
        with self.assertRaisesRegex(h.EvidenceError, "no witnessed incoming"):
            h.classify(window([insn(START, L, jal(START, E, 0), E)], L), LAYOUT)

    def test_compressed_indirect_incoming_requires_sampled_operand_and_link(self):
        # c.jalr x5 clears bit 0 of the sampled target and saves PC+2.
        row = insn(L - 2, 0, "8292", E, rs1=[5, E | 1])
        self.assertEqual(h.classify(window([row], L, 64), LAYOUT)["incoming_call"]["pc"], L - 2)
        with self.assertRaisesRegex(h.EvidenceError, "link/RA"):
            h.classify(window([row], L - 2, 64), LAYOUT)
        row["rs1"] = [6, E | 1]
        with self.assertRaisesRegex(h.EvidenceError, "rs1"):
            h.classify(window([row], L, 64), LAYOUT)

    def test_compressed_taken_branch_and_rv32_cjal(self):
        # c.beqz s0,+4; c.jal +0x600 from E+4 to HELP.
        path = [incoming(), insn(E, L, "11c0", E + 4), insn(E + 4, L, "0125", HELP)]
        out = h.classify(window(path, E + 6), LAYOUT)
        self.assertEqual(out["own_pcs"], [E, E + 4])
        self.assertEqual(out["child_calls"][0]["link"], E + 6)
        with self.assertRaisesRegex(h.EvidenceError, "successor"):
            h.classify(window(path, E + 6, 64), LAYOUT)

    def test_return_to_original_caller_requires_its_own_following_retirement(self):
        child_link = E + 4
        path = [incoming(), insn(E, L, jal(E, HELP), HELP), insn(HELP, child_link, RET, child_link),
                insn(child_link, child_link, RESTORE, child_link + 2),
                insn(child_link + 2, L, "67800000", L)]  # jalr x0,0(ra)
        at_link = h.classify(window(path, L), LAYOUT)
        self.assertEqual(at_link["return_status"], "returned-to-link-only")
        self.assertIsNone(at_link["caller_resume_seq"])
        resumed = h.classify(window(path + [insn(L, L, NOP, L + 2)], L), LAYOUT)
        self.assertEqual(resumed["return_status"], "returned-and-resumed")
        self.assertEqual(resumed["caller_resume_seq"], resumed["return_edge"]["seq"] + 1)
        self.assertEqual(resumed["own_pcs"], [E, child_link, child_link + 2])
        self.assertEqual(resumed["active_frames"], [])
        child, = resumed["child_calls"]
        self.assertEqual((child["site"], child["target"], child["link"], child["own_instruction_count"]),
                         (E, HELP, child_link, 1))
        self.assertEqual(child["status"], "returned-to-parent-link")
        self.assertEqual(resumed["listed_producer_edge"]["status"], "listed-not-seen-in-window")
        self.assertEqual(resumed["registration"], "not-established")
        with self.assertRaisesRegex(h.EvidenceError, "successor"):
            h.classify(window(path + [insn(L, L, NOP, L + 4)], L), LAYOUT)

    def test_snapshot_in_nested_child_is_not_root_return(self):
        path = [incoming(), insn(E, L, jal(E, HELP), HELP),
                insn(HELP, E + 4, jal(HELP, NEST), NEST), insn(NEST, HELP + 4, NOP, NEST + 2)]
        out = h.classify(window(path, HELP + 4), LAYOUT)
        self.assertEqual(out["return_status"], "pending-at-snapshot")
        self.assertEqual(out["active_frames"], [E, HELP, NEST])
        self.assertIsNone(out["return_edge"])
        self.assertEqual(out["own_pcs"], [E])
        child, = out["child_calls"]
        self.assertEqual((child["status"], child["own_instruction_count"]), ("pending-at-snapshot", 1))

    def test_listed_producer_needs_observed_call_not_just_site_arrival(self):
        path = [incoming(), insn(E, L, jal(E, P, 0), P)]
        before = h.classify(window(path, L), LAYOUT)
        self.assertEqual((before["matching_listed_calls"], before["child_calls"]), (0, []))
        seen = h.classify(window(path + [insn(P, L, "ef60efe8", h.PUT)], P + 4), LAYOUT)
        self.assertEqual(seen["matching_listed_calls"], 1)
        self.assertEqual(seen["listed_producer_edge"]["status"], "matched-in-window")
        child, = seen["child_calls"]
        self.assertEqual((child["target"], child["own_instruction_count"]), (h.PUT, 0))
        self.assertEqual(seen["registration"], "not-established")

    def test_fabricated_resume_from_fallthrough_or_unlinked_jump_is_rejected(self):
        for fake in (NOP, jal(E, L, 0)):
            with self.subTest(fake=fake), self.assertRaises(h.EvidenceError):
                h.classify(window([incoming(), insn(E, L, fake, L), insn(L, L, NOP, L + 2)], L), LAYOUT)

    def test_child_cannot_close_root_using_original_ra(self):
        # Transfer into HELP really installed its own link; this child later loads a wrong RA.
        fake = window([incoming(), insn(E, L, jal(E, HELP), HELP),
                       insn(HELP, E + 4, RESTORE, HELP + 2), insn(HELP + 2, L, RET, L)], L)
        with self.assertRaisesRegex(h.EvidenceError, "active frame link"):
            h.classify(fake, LAYOUT)

    def test_other_hart_call_is_not_counted_or_used_to_bridge_gap(self):
        # beq a0,x0,+0x284: hart 3 falls through, hart 5 takes it and calls the producer.
        branch = "63020528"
        focus = window([incoming(), insn(E, L, branch, E + 4)], L)
        other = window([incoming(), insn(E, L, branch, P), insn(P, L, h.SITE_WORD, h.PUT)], P + 4)
        focus["retired"][1:1] = [dict(row, hart=5) for row in other["retired"]]
        out = h.classify(focus, LAYOUT)
        self.assertEqual((out["own_pcs"], out["child_calls"], out["matching_listed_calls"]), ([E], [], 0))
        focus["retired"][-1]["hart"] = 5
        with self.assertRaisesRegex(h.EvidenceError, "gap"):
            h.classify(focus, LAYOUT)
        focus["retired"][0]["hart"] = 5
        with self.assertRaisesRegex(h.EvidenceError, "no hart 3"):
            h.classify(focus, LAYOUT)

    def test_other_hart_cannot_supply_caller_resumption(self):
        path = [incoming(), insn(E, L, RET, L), insn(L, L, NOP, L + 2)]
        fake = window(path, L)
        fake["retired"][-1]["hart"] = 5
        with self.assertRaisesRegex(h.EvidenceError, "gap"):
            h.classify(fake, LAYOUT)

    def test_snapshot_must_match_post_state_and_capture(self):
        good = window([incoming(), insn(E, L, NOP, E + 2)], L)
        for field, value in (("pc", L), ("seq", 20), ("ra", L + 4), ("hart", 5), ("capture_id", "other")):
            with self.subTest(field=field), self.assertRaises(h.EvidenceError):
                fake = copy.deepcopy(good)
                fake["snapshot"][field] = value
                h.classify(fake, LAYOUT)

    def test_unsupported_registration_and_resume_assertions_rejected(self):
        for where, field in (("top", "registration"), ("row", "registered"), ("snapshot", "resume")):
            with self.subTest(where=where), self.assertRaisesRegex(h.EvidenceError, "unsupported fields"):
                fake = window([incoming()], L)
                obj = {"top": fake, "row": fake["retired"][0], "snapshot": fake["snapshot"]}[where]
                obj[field] = True
                h.classify(fake, LAYOUT)

    def test_unscoped_child_not_credited(self):
        cap = window([incoming(), insn(E, L, jal(E, HELP), HELP)], E + 4)
        layout = dict(LAYOUT, spans=[span for span in LAYOUT["spans"] if span[0] != HELP])
        with self.assertRaisesRegex(h.EvidenceError, "unscoped child"):
            h.classify(cap, layout)


# Native-shape synthetic control. These are listing records, not firmware files.
EDGES = """
8f6e 8fae efb01fd6
8f6e 9008 efb07fd0
a3f6 a58c efa02ff8
aedc b03e 6f901fcd
b0a6 b100 ef901fc8 pop
b0a6 b408 ef907f90
b432 b4e0 ef901f8a pop
b6ba b766 ef90afe1 pop
b7e8 b894 ef90cfce pop
bd96 bda2 ef80fffd pop
bea8 beb4 ef80dfec pop
c284 c5ee ef800ff2
c284 c6d6 ef808fe3
c284 c6ee ef800fe2
c284 c7ec ef802fd2
c284 c90c ef802fc0
cb0e ccce ef800f84
cb0e cd08 ef806f80
e3fc e680 ef60efe8
"""


def archive_fixture():
    sites, edges = dict(h.PUBLIC), []
    for line in EDGES.strip().splitlines():
        a, b, word, *pop = line.split()
        owner, pc = h.BASE + int(a, 16), h.BASE + int(b, 16)
        edge = dict(owner=owner, pc=pc, rd=int(b != "b03e"), word=word,
                    target=0x84004d80 if pop else 0x84004d0e)
        edges.append(edge)
        sites.update({f"caller-{owner:08x}": owner, f"edge-{pc:08x}": pc})
    callers = dict(code=dict(h.CODES, selected="2" * 64), edges=edges, existing_hooks=[], listing="synthetic",
                   pair=h.PAIR, physical=False, public_arrivals={}, scope="synthetic archive fixture")
    raw = json.dumps(callers).encode()
    pin = hashlib.sha256(raw).hexdigest()
    visits = dict.fromkeys(sites, 0)
    visits.update({"caller-8400e3fc": 1, "caller-8400cb0e": 1})
    first = [[3, "caller-8400e3fc", E, L], [5, "caller-8400cb0e", 0x8400cb0e, 0x8400e800]]
    cohorts = {side: dict(pre=dict(code=dict(base=h.BASE, bytes=h.CODE_BYTES, sha256=sha), runtime_data={}),
                          first=first, visits=dict(visits), allocated_ids=2048, descriptor_effects=8192,
                          park={"parked": [1] * 8}, builder="", capacity="", inherited_cohort="")
               for side, sha in h.CODES.items()}
    boot = dict(caller_evidence=pin, pair=h.PAIR, physical=False, observer_writes=False, previous="synthetic",
                schema="w27-secondary-cold/v1", scope=h.COLD_SCOPE, sites=sites, cohorts=cohorts)
    return boot, raw, pin


class HistoricalTests(unittest.TestCase):
    def test_baseline_is_both_cohorts_zero_not_evidence_of_return_or_pending(self):
        boot, data, pin = archive_fixture()
        with patch.object(h, "CALLERS_SHA", pin):
            out = h.history(json.dumps(boot).encode(), data)
        self.assertEqual(out["listed_producer_edge"]["status"], "listed-only")
        for cohort in out["cohorts"].values():
            visits = cohort["producer_site_visits_all_harts"]
            self.assertEqual((len(visits), visits["edge-8400e680"], set(visits.values())), (19, 0, {0}))
            self.assertEqual(set(cohort["public_marker_visits_all_harts"].values()), {0})
            self.assertEqual(cohort["hart3_first_hit"], dict(pc=E, ra=L, visits=1))
        self.assertIsNone(out["incoming_call"])
        self.assertIsNone(out["own_pcs"])
        self.assertIsNone(out["child_calls"])
        self.assertEqual(out["return_status"], "unproven")

    def test_history_rejects_missing_mutated_and_boolean_counters(self):
        boot, data, pin = archive_fixture()
        for new_count in (None, 1, False):
            with self.subTest(count=new_count), patch.object(h, "CALLERS_SHA", pin):
                fake = copy.deepcopy(boot)
                counts = fake["cohorts"]["child"]["visits"]
                del counts["edge-8400e680"]
                if new_count is not None:
                    counts["edge-8400e680"] = new_count
                with self.assertRaisesRegex(h.EvidenceError, "counters"):
                    h.history(json.dumps(fake).encode(), data)

    def test_history_rejects_changed_callers_bytes_and_duplicate_json_keys(self):
        boot, data, pin = archive_fixture()
        with patch.object(h, "CALLERS_SHA", pin), self.assertRaisesRegex(h.EvidenceError, "referenced"):
            h.history(json.dumps(boot).encode(), data + b"\n")
        with self.assertRaisesRegex(h.EvidenceError, "duplicate"):
            h.parse(b'{"pc":2,"pc":4}')


if __name__ == "__main__":
    unittest.main()
