"""Synthetic observations only. No capture, firmware, or device is used."""

import json
import unittest

from txcheck import TraceError, _unique_object, verify


def _regs(state, *changes):
    result = state[:]
    for i, value in changes:
        result[i] = value
    return result


def nominal():
    # PCs of the caller and the synthetic tail witness are fixture choices;
    # neither is a recovered source address.
    events = []

    def add(kind, pc, step, ctx=1, **details):
        for key in ("x", "frame"):
            if key in details:
                details[key] = details[key][:]
        events.append(dict(kind=kind, pc=pc, ctx=ctx, seq=len(events), step=step, **details))

    cell, word = 0x3E90469C, 0x83D01234
    add("builder-zero", 0x84004F0A, 41, ctx=2, addr=cell, width=4, value=0)
    incoming = _regs(list(range(32)), (1, 0x84001232), (2, 0x10000), (8, 0x20000), (10, 0x30000))
    frame = [0x20000, 0x84001232]
    add("wrapper-entry", 0x8400FB84, 100, x=incoming)
    pre = _regs(incoming, (2, 0xFFF0), (8, 0x30000), (10, 0x8401D244), (11, 0x8401D0B4), (12, 190))
    add("prelog-call", 0x8400FBA0, 109, x=pre, insn=0xD55F40EF, frame=frame,
        format="%s:%d !!!!! \n", name="wifi_mail_set_wait_tx_buf_check_addr")
    diag = _regs(pre, (1, 0x8400FBA4))
    add("prelog-entry", 0x840048F4, 110, x=diag)
    after_diag = _regs(diag, (5, 0x777), (10, 0x333))
    add("prelog-return", 0x8400FBA4, 144, x=after_diag, insn=0x4408,
        addr=0x30008, value=word, width=4)
    call = _regs(after_diag, (10, word))
    add("setter-call", 0x8400FBA6, 145, x=call, insn=0xF68FE0EF)
    callee = _regs(call, (1, 0x8400FBAA))
    add("setter-entry", 0x8400E30E, 146, x=callee)
    store = _regs(callee, (14, 0x3E90431C), (15, word))
    add("setter-store", 0x8400E320, 153, x=store, insn=955719715,
        addr=cell, width=4, before=0, value=word)
    tail = _regs(store, (6, 0x840048F4), (10, 0x12340000), (11, word))
    add("tail-jump", 0x84008000, 158, x=tail, insn=0x00030067)  # synthetic jalr x0,0(t1)
    add("tail-entry", 0x840048F4, 159, x=tail)
    after_setter = _regs(tail, (10, 0x777))
    add("setter-return", 0x8400FBAA, 180, x=after_setter, insn=0x40B2, frame=frame)
    ret = _regs(after_setter, (1, 0x84001232), (8, 0x20000), (2, 0x10000), (10, 1))
    add("wrapper-ret", 0x8400FBB2, 184, x=ret, insn=0x8082)
    add("caller-resume", 0x84001232, 185, x=ret)
    add("native-wait", 0x8400420A, 54, ctx=2, argument=100)
    add("builder-recheck", 0x84004F16, 71, ctx=2, addr=cell, width=4, value=word)
    return {"schema": "txcheck-native/v1", "events": events}


def _at(trace, kind):
    return next(event for event in trace["events"] if event["kind"] == kind)


def _move_before(trace, moved, before):
    events = trace["events"]
    event = _at(trace, moved)
    events.remove(event)
    events.insert(events.index(_at(trace, before)), event)
    for i, sample in enumerate(events):
        sample["seq"] = 2 * i


class TXcheckTests(unittest.TestCase):
    def test_nominal_no_formatter_claim(self):
        self.assertEqual(verify(nominal()), {
            "pre_diagnostic_entry": "observed", "tail_diagnostic_entry": "observed-no-link",
            "formatter_execution": "not-established", "builder_recheck": "matches-store",
            "caller_return": "observed",
        })

    def test_core_profile_does_not_infer_tail_or_accept_partial_tail(self):
        trace = nominal()
        trace["events"].remove(_at(trace, "tail-jump"))
        with self.assertRaisesRegex(TraceError, "incomplete tail"):
            verify(trace, require_tail=False)
        trace["events"].remove(_at(trace, "tail-entry"))
        with self.assertRaisesRegex(TraceError, "no observed diagnostic tail"):
            verify(trace)
        self.assertEqual(verify(trace, require_tail=False)["tail_diagnostic_entry"], "not-established")

    def test_supported_no_link_witnesses(self):
        for site, insn in ((0x840058F4, 0x800FF06F),   # jal x0,-0x1000
                           (0x84008000, 0x8302),      # c.jr t1
                           (0x840049F4, 0xB701)):     # c.j -0x100
            with self.subTest(insn=insn):
                trace = nominal()
                _at(trace, "tail-jump").update(pc=site, insn=insn)
                self.assertEqual(verify(trace)["tail_diagnostic_entry"], "observed-no-link")

    def test_cross_context_order_is_constrained_by_store_not_wrapper_endpoints(self):
        trace = nominal()
        _move_before(trace, "builder-zero", "setter-store")
        _move_before(trace, "native-wait", "tail-jump")
        _move_before(trace, "builder-recheck", "tail-jump")
        self.assertEqual(verify(trace)["builder_recheck"], "matches-store")

    def test_wrong_chronology_even_with_renumbered_sequence(self):
        for moved, before in (("native-wait", "setter-store"), ("setter-store", "builder-zero"),
                              ("builder-recheck", "native-wait"), ("tail-entry", "setter-store")):
            with self.subTest(moved=moved, before=before):
                trace = nominal()
                _move_before(trace, moved, before)
                with self.assertRaises(TraceError):
                    verify(trace)

    def test_true_register_and_frame_states(self):
        for kind, index in (("prelog-call", 1), ("prelog-call", 12), ("prelog-entry", 1),
                            ("prelog-return", 9), ("setter-call", 1), ("setter-call", 10),
                            ("setter-entry", 1), ("tail-jump", 1), ("tail-entry", 11),
                            ("setter-return", 1), ("setter-return", 8), ("wrapper-ret", 2),
                            ("wrapper-ret", 8), ("caller-resume", 10)):
            with self.subTest(kind=kind, register=index):
                trace = nominal()
                _at(trace, kind)["x"][index] ^= 4
                with self.assertRaisesRegex(TraceError, kind):
                    verify(trace)
        for kind in ("prelog-call", "setter-return"):
            trace = nominal()
            _at(trace, kind)["frame"][1] ^= 2
            with self.assertRaisesRegex(TraceError, "saved"):
                verify(trace)

    def test_link_is_not_proof_of_direct_native_call(self):
        for kind, insn in (("prelog-return", 0x8522),  # different instruction, same PC
                           ("setter-call", 0x004000EF)):  # JAL writing the same RA, different target
            trace = nominal()
            _at(trace, kind)["insn"] = insn
            with self.assertRaisesRegex(TraceError, kind):
                verify(trace)
        trace = nominal()
        _at(trace, "setter-entry")["step"] += 1  # extra instruction between the two states
        with self.assertRaisesRegex(TraceError, "instruction distance"):
            verify(trace)

    def test_store_read_wait_and_resume_evidence(self):
        for kind, key, wrong in (("prelog-return", "addr", 0x30004),
                                  ("prelog-call", "format", "%s:%d !!!!!\n"),
                                  ("setter-store", "insn", 0x38F70023),
                                  ("setter-store", "value", 3),
                                  ("setter-store", "before", 1),
                                  ("setter-store", "width", 1),
                                  ("builder-zero", "value", 4),
                                  ("builder-recheck", "addr", 0x3E9046A0),
                                  ("builder-recheck", "value", 0x83D01238),
                                  ("native-wait", "argument", 99),
                                  ("caller-resume", "pc", 0x84001230)):
            with self.subTest(kind=kind, field=key):
                trace = nominal()
                _at(trace, kind)[key] = wrong
                with self.assertRaisesRegex(TraceError, kind):
                    verify(trace)
        trace = nominal()
        _at(trace, "setter-store")["x"][14] -= 4
        with self.assertRaisesRegex(TraceError, "effective address"):
            verify(trace)

    def test_linked_tail_and_wrong_tail_target_are_rejected(self):
        trace = nominal()
        _at(trace, "tail-jump")["insn"] = 0x000300E7  # JALR with rd=ra, not x0
        with self.assertRaisesRegex(TraceError, "no-link jump"):
            verify(trace, require_tail=False)
        trace = nominal()
        _at(trace, "tail-jump")["x"][6] += 2
        with self.assertRaisesRegex(TraceError, "edge to the known diagnostic"):
            verify(trace)

    def test_rejects_absent_duplicate_and_wrong_context_evidence(self):
        trace = nominal()
        trace["events"].remove(_at(trace, "setter-store"))
        with self.assertRaisesRegex(TraceError, "missing observations: setter-store"):
            verify(trace)
        trace = nominal()
        trace["events"].append(dict(_at(trace, "builder-recheck")))
        with self.assertRaisesRegex(TraceError, "duplicate observation"):
            verify(trace)
        trace = nominal()
        _at(trace, "builder-recheck")["ctx"] = 3
        with self.assertRaisesRegex(TraceError, "mixed execution contexts"):
            verify(trace)

    def test_not_a_formatter_or_hash_only_trace(self):
        trace = nominal()
        _at(trace, "prelog-entry")["kind"] = "formatter-entry"
        with self.assertRaisesRegex(TraceError, "unknown event kind"):
            verify(trace)
        trace = nominal()
        _at(trace, "builder-recheck")["value"] = "hash"
        with self.assertRaisesRegex(TraceError, "not a u32"):
            verify(trace)
        trace = nominal()
        _at(trace, "builder-zero")["value"] = False
        with self.assertRaisesRegex(TraceError, "not a u32"):
            verify(trace)

    def test_bad_global_seq_and_duplicate_json_keys(self):
        trace = nominal()
        _at(trace, "wrapper-entry")["seq"] = _at(trace, "builder-zero")["seq"]
        with self.assertRaisesRegex(TraceError, "sequence did not advance"):
            verify(trace)
        with self.assertRaisesRegex(TraceError, "duplicate JSON key"):
            json.loads('{"events":[],"events":[]}', object_pairs_hook=_unique_object)


if __name__ == "__main__":
    unittest.main()
