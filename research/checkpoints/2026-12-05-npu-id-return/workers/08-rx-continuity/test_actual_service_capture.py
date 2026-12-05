"""Standard-library adapter tests; only the opt-in test imports the actual runner."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
import os
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

import actual_service_capture as a
import test_w25_service_compare as baseline
import w25_service_compare as c


class BindingTests(unittest.TestCase):
    def test_checkpoint_pair_parent_trial_is_not_the_direct_parent(self):
        pair, old, new = baseline.documents()
        pair["build"]["parent"] = c.W24_PAIR
        selected = pair["loader"]["rows"]["parent"]
        selected.update(code=c.SELECTED_CODE, copied=c.SELECTED_CODE, data=c.SELECTED_DATA,
                        runtime_data=c.SELECTED_RUNTIME_DATA)
        old_bytes = baseline.as_json(old)

        def compare():
            pair_bytes = baseline.as_json(pair)
            receipt = dict(new, pair=sha256(pair_bytes).hexdigest(), w24_service=sha256(old_bytes).hexdigest())
            return c.compare(pair_bytes, old_bytes, baseline.as_json(receipt))

        report = compare()
        self.assertEqual(report["matched_cases"], 29)
        self.assertEqual(report["w24_code"], c.W24_CODE)
        self.assertNotEqual(report["w24_code"], selected["copied"])
        selected["runtime_data"] = baseline.digest("wrong selected DATA")
        with self.assertRaisesRegex(c.Reject, r"rows\.parent\.runtime_data"):
            compare()
        selected["runtime_data"] = c.SELECTED_RUNTIME_DATA
        del pair["build"]["parent"]
        with self.assertRaisesRegex(c.Reject, r"pair\.build\.parent"):
            compare()

    def test_views_reject_a_raw_data_swap_and_self_comparison(self):
        views = {"selected": (b"unused", b"unused"), "parent": (b"p", b"init p"), "child": (b"c", b"init c")}
        ids = {k: dict(code=sha256(v[0]).hexdigest(), runtime_data=sha256(v[1]).hexdigest())
               for k, v in views.items() if k != "selected"}
        self.assertEqual(a._bind_views(views, ids), ids)
        with self.assertRaisesRegex(a.CaptureError, "child: checked runtime_data view"):
            a._bind_views(dict(views, child=(b"c", b"raw c")), ids)
        with self.assertRaisesRegex(a.CaptureError, "parent: checked code view"):
            a._bind_views(dict(views, parent=views["selected"]), ids)
        with self.assertRaisesRegex(a.CaptureError, "W24-to-itself"):
            a._bind_views(dict(views, child=views["parent"]), dict(ids, child=ids["parent"]))

    def test_replays_compare_raw_order_and_whole_bytes_even_with_matching_rows(self):
        obs = a._Observation({"trace": {"entry_ra": 42}}, [("r", 12, 4, 1), ("w", 16, 4, 1)], {},
                             {"ram": b"a\x00"}, {(42, 2): 0x8082}, 18)
        a._match("fixture", obs, replace(obs))
        for item, error, diagnostic in (
            (replace(obs, events=list(reversed(obs.events))), a.CaptureError, "ordered external effects"),
            (replace(obs, final={"ram": b"a\x01"}), a.CaptureError, "whole fixture memory"),
            (replace(obs, words={(42, 2): 0x8002}), a.CaptureError, "transfer words differ"),
            (replace(obs, row={"trace": {"entry_ra": 44}}), c.Reject, "entry_ra"),
        ):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(error, diagnostic):
                a._match("fixture", obs, item)


# A scripted hook fixture, not a replacement VM or guest execution. It exercises
# the observer's sampling order and guard failures without importing runner code.
CALLER = 0x45001000
RESUME = CALLER + 8
POP, POP_END = c.HELPERS["pop"]
SITE = c.SITES["child"]["pop"][0]
RET = c.BODY + 38


def transfer(pc, target, rd, ret=False):
    return SimpleNamespace(pc=pc, target=target, rd=rd, ret=ret, fallthrough=pc + 4)


class HookFixture:
    def __init__(self, code, integrated, case, initial, body_size):
        if not integrated:
            raise AssertionError("both views use the integrated public service")
        self.src = code
        self.caller = b"\x13\x00\x00\x00" * 2
        self.regs = {i: 0x12340000 + i for i in range(32)}
        self.regs[2] = 0x46302000
        self.vm = SimpleNamespace(mem_read=self.read, emu_stop=Mock())
        self.previous = self.next_link = self.outer_call = self.active = self.result = self.error = None
        self.profile = Counter()
        self.delay_stores = []
        self.csr_resume = False
        self.caller_steps = 0

    def reg(self, i):
        return self.regs[i]

    def read(self, pc, size):
        buf, offset = (self.caller, pc - CALLER) if CALLER <= pc < RESUME else (self.src, pc - c.PUT)
        return buf[offset:offset + size]

    def code(self, vm, pc, size, data):
        self.pc = pc
        incoming, self.previous = self.previous, self.next_link
        if CALLER <= pc < RESUME:
            self.caller_steps += 1
        elif pc == c.PUBLIC:
            self.outer_call = self.link_from(incoming, pc)
        elif pc == POP:
            self.active = self.link_from(incoming, pc)
        elif pc == SITE + 4:
            self.returned_from(incoming, POP, POP_END, self.active, (), "pop")
            self.active = None
        elif pc == RESUME:
            self.returned_from(incoming, c.BODY, c.BODY_END, self.outer_call, (), "outer")
            self.result = 1
            vm.emu_stop()
            return
        self.profile["scripted", size] += 1

    def link_from(self, incoming, target):
        return incoming

    def returned_from(self, incoming, lo, hi, entry_call, saved, label):
        pass


class HookTests(unittest.TestCase):
    def setUp(self):
        service = SimpleNamespace(BASE=c.PUT, Runtime=HookFixture, ins=SimpleNamespace(CALLER=CALLER),
                                  HELPERS={POP: ("pop", 0, POP_END)})
        self.m = a._observer_type(service)(b"\x13" * (c.BODY_END - c.PUT), None, {}, c.BODY_END - c.BODY)

    def step(self, pc, sz, outgoing=None):
        self.m.next_link = outgoing
        self.m.code(self.m.vm, pc, sz, None)

    def drive(self, *, corrupt_frame=False, false_return=False):
        m = self.m
        self.step(CALLER, 4)
        self.step(CALLER + 4, 4, transfer(CALLER + 4, c.PUBLIC, 1))
        m.regs[1] = RESUME
        self.step(c.PUBLIC, 4, transfer(c.PUBLIC, c.DISPATCH, 0))
        self.step(c.DISPATCH, 4)
        self.step(c.DISPATCH + 4, 4)
        self.step(c.DISPATCH + 8, 4, transfer(c.DISPATCH + 8, c.BODY, 0))
        self.step(c.BODY, 4)
        m.regs[2] -= 64
        self.step(SITE, 4, transfer(SITE, POP, 1))
        m.regs[1] = SITE + 4
        self.step(POP, 4)
        self.step(POP + 4, 2, transfer(POP + 4, SITE + 4, 0, ret=True))
        self.step(SITE + 4, 4)
        m.regs[2] += 64
        m.regs[1] = RESUME
        self.step(RET, 2, transfer(RET, RESUME, 0, ret=not false_return))
        m.regs[8] += int(corrupt_frame)
        self.step(RESUME, 2)
        return m.receipt_trace()

    def test_observed_links_frames_widths_and_probes(self):
        trace = self.drive()
        self.assertEqual(trace["outer"]["call"], ["outer", CALLER + 4, c.PUBLIC, RESUME])
        self.assertEqual(trace["outer"]["entry_ra"], RESUME)
        self.assertEqual(trace["outer"]["leave"], [RET, 2, RESUME, 0])
        self.assertEqual(trace["outer"]["before"], trace["outer"]["after"])
        self.assertIsNot(trace["outer"]["before"], trace["outer"]["after"])
        helper, = trace["helpers"]
        self.assertEqual(helper["call"], ["pop", SITE, POP, SITE + 4])
        self.assertEqual(helper["before"][0], trace["outer"]["before"][0] - 64)
        self.assertEqual(helper["leave"], [POP + 4, 2, SITE + 4, 0])
        self.assertEqual(trace["selector_edges"], [[c.PUBLIC, c.DISPATCH, 0, RESUME],
                                                   [c.DISPATCH + 8, c.BODY, 0, RESUME]])
        self.assertEqual(trace["put_entry_hits"], 0)
        self.assertNotIn((c.PUT, 4), self.m.words)
        self.assertEqual(self.m.words[SITE, 4], 0x13131313)
        self.assertEqual(self.m.words[RET, 2], 0x1313)
        self.m.probe_visits -= 1
        with self.assertRaisesRegex(a.CaptureError, "entry probes did not cover"):
            self.m.receipt_trace()

    def test_reject_changed_live_frame(self):
        with self.assertRaisesRegex(a.CaptureError, "caller frame was not restored"):
            self.drive(corrupt_frame=True)

    def test_reject_transfer_without_a_real_return(self):
        with self.assertRaisesRegex(a.CaptureError, "no matching real return"):
            self.drive(false_return=True)

    def test_reject_changed_mapped_word(self):
        self.m.vm.mem_read = Mock(return_value=b"\xff" * 4)
        with self.assertRaisesRegex(a.CaptureError, "mapped instruction differs"):
            self.step(CALLER, 4)

    def test_put_probe_aborts_before_runtime_executes_it(self):
        with self.assertRaisesRegex(a.CaptureError, "observed native put entry"):
            self.step(c.PUT, 4)
        self.assertEqual(self.m.put_entry_hits, 1)
        self.assertEqual(self.m.profile, {})
        self.m.vm.emu_stop.assert_called_once()


@unittest.skipUnless(os.environ.get("W25_ACTUAL") == "1", "requires verified local loader publications")
class ActualInputsTests(unittest.TestCase):
    def test_capture_all_ordinary_cases_on_both_checked_images(self):
        report = a.actual_inputs()
        proof = report["capture"]
        self.assertEqual(report["matched_cases"], 29)
        self.assertEqual(report["legacy_complete_store_oracle_cases"], 15)
        self.assertEqual(report["public_entries"], list(c.ENTRIES))
        self.assertEqual(report["w25_pair"], a.W25_PAIR)
        self.assertEqual(proof["completed_runs"], {"parent": 29, "child": 29})
        self.assertEqual(proof["put_entry_hits"], {"parent": 0, "child": 0})
        self.assertEqual(proof["images"]["parent"], {"code": c.W24_CODE, "runtime_data":
                         "47d0b4887816d3ab0ff1fe851749c667f1dc133ab19f9852b905610182181cbd"})
        self.assertEqual(proof["images"]["child"], {"code": "f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1",
                         "runtime_data": "191d83a05f5ce7172ff3102571d9e951b30e101fe536c14c866dfb31acfbac79"})
        (role, site, public, resume), = proof["caller_links"]
        self.assertEqual((role, public, resume - site), ("outer", c.PUBLIC, 4))
        self.assertGreater(proof["bound_word_sites"], 5)
        self.assertGreater(proof["entry_probes_including_continuation"]["child"], 29)
        self.assertEqual(proof["entry_probes_including_continuation"]["parent"],
                         proof["entry_probes_including_continuation"]["child"])
        self.assertFalse(proof["natural_startup"])
        self.assertFalse(report["physical"])


if __name__ == "__main__":
    unittest.main()
