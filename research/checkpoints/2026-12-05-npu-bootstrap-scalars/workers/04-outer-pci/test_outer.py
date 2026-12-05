"""Synthetic ELF and proof inputs only; no firmware, transactions or harness."""

import json
import struct
import unittest
from dataclasses import replace
from hashlib import sha256

from outer import (INNER, MT76, SESSION, Audit, Body, CPU, Loaded, Plan, Point,
                   Step, VerificationError, Witness, check)

PRIMARY = ("radio", "fixture_primary_pci")
HELPER = ("radio", "fixture_path_helper")
MT = ("mt76", MT76)
SESSION_REF = ("provider", SESSION)
INNER_REF = ("provider", INNER)
CMD = ("provider", "airoha_npu_wlan_cmd_with_retry")
ROUTE = (PRIMARY, HELPER, MT, SESSION_REF, INNER_REF)
PC = dict(zip((*ROUTE, CMD), (0x4000, 0x4020, 0x3000, 0x2100, 0x2000, 0x2040)))
NOP, BLR_X30, RET_X30 = 0xd503201f, 0xd63f03c0, 0xd65f03c0
RUN = "fixture-run"


def words(*ops):
    return struct.pack(f"<{len(ops)}I", *ops)


def bl(source, dest):
    return 0x94000000 | (((dest - source) // 4) & 0x03ffffff)


def make_elf(functions, *, info=0x12, text_flags=6):
    """A minimal ELF64/ET_EXEC with PT_LOAD and section-backed named bodies."""
    base = min(pc for _, pc, _ in functions)
    text = bytearray(max(pc + len(code) - base for _, pc, code in functions))
    strings, symbols = bytearray(b"\0"), bytearray(24)
    for name, pc, code in functions:
        text[pc - base:pc - base + len(code)] = code
        symbols += struct.pack("<IBBHQQ", len(strings), info, 0, 1, pc, len(code))
        strings += name.encode() + b"\0"

    text_off = 0x100
    data = bytearray(text_off) + text
    data += bytes(-len(data) % 8)
    sym_off = len(data)
    data += symbols
    str_off = len(data)
    data += strings
    data += bytes(-len(data) % 8)
    shoff = len(data)
    for row in (
        (0,) * 10,
        (0, 1, text_flags, base, text_off, len(text), 0, 0, 4, 0),
        (0, 2, 0, 0, sym_off, len(symbols), 3, 1, 8, 24),
        (0, 3, 0, 0, str_off, len(strings), 0, 0, 1, 0),
    ):
        data += struct.pack("<IIQQQQIIQQ", *row)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<16sHHIQQQIHHHHHH", data, 0,
                     ident, 2, 183, 1, base, 64, shoff, 0, 64, 56, 1, 64, 4, 0)
    struct.pack_into("<IIQQQQQQ", data, 64,
                     1, 5, text_off, base, base, len(text), len(text), 0x100)
    return bytes(data)


def fixture(*, first=None, ret_word=RET_X30, cmd_tail=NOP, **elf_options):
    r, h, m, s, i, c = (PC[ref] for ref in (*ROUTE, CMD))
    first = bl(r + 4, h) if first is None else first
    help_word = bl(h, m)
    inner_word = bl(s + 8, i)
    code = {
        PRIMARY: words(NOP, first, NOP),
        HELPER: words(help_word, NOP),
        MT: words(0xd2800000 | (s << 5) | 30, BLR_X30, NOP),  # MOVZ X30, #s
        SESSION_REF: words(NOP, NOP, inner_word, NOP, NOP),
        INNER_REF: words(0xd2800000, ret_word),  # MOVZ X0, #0; RET X30
        CMD: words(NOP, cmd_tail),
    }
    images = {key: make_elf([(name, PC[(key, name)], b)
                             for (img, name), b in code.items() if img == key], **elf_options)
              for key in ("radio", "mt76", "provider")}
    pins = {ref: Body(PC[ref], len(b), sha256(b).hexdigest()) for ref, b in code.items()}
    plan = Plan({k: sha256(b).hexdigest() for k, b in images.items()}, pins, ROUTE)

    def cpu(tick, pc, lr, result=7):
        return CPU(Point(RUN, tick, pc), 0x9000, (result,) + (0,) * 29 + (lr,))

    calls = (
        Step(cpu(1, r + 4, 0), first, cpu(2, h, r + 8)),
        Step(cpu(2, h, r + 8), help_word, cpu(3, m, h + 4)),
        Step(cpu(4, m + 4, s), BLR_X30, cpu(5, s, m + 8)),
        Step(cpu(7, s + 8, m + 8), inner_word, cpu(8, i, s + 12)),
    )
    ret = Step(cpu(9, i + 4, s + 12, 0), ret_word, cpu(10, s + 12, s + 12, 0))
    entry = Point(RUN, 0, r)
    hits = (entry, calls[0].before.at, calls[0].after.at, calls[1].after.at,
            calls[2].before.at, calls[2].after.at, calls[3].before.at, calls[3].after.at,
            ret.before.at, ret.after.at)
    watched = frozenset({p.pc for p in hits} | {r + 8, h + 4, m + 8})
    audit = Audit(entry, ret.after.at, 10, True, True, (), watched, hits)
    return plan, images, Witness(Loaded(RUN, dict(pins)), calls, ret, audit)


def reg(cpu, index, value):
    return replace(cpu, x=cpu.x[:index] + (value,) + cpu.x[index + 1:])


def with_call(run, index, step):
    return replace(run, calls=run.calls[:index] + (step,) + run.calls[index + 1:])


class OuterTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.images, self.run_proof = fixture()

    def rejects(self, reason, *, run=None, plan=None, images=None):
        with self.assertRaisesRegex(VerificationError, reason):
            check(self.plan if plan is None else plan, self.images if images is None else images,
                  self.run_proof if run is None else run)

    def test_native_prefix(self):
        result = check(self.plan, self.images, self.run_proof)
        self.assertEqual(json.loads(json.dumps(result)), {
            "verified_bodies": 6, "direct_calls": 3, "indirect_calls": 1,
            "stopped_at_inner_resume": True,
        })

    def test_whole_elf_and_whole_symbol_pins_are_independent(self):
        # Change untouched code in a separately constructed well-formed synthetic ELF.
        new_plan, new_images, _ = fixture(cmd_tail=0xd2800000)
        self.rejects("ELF image identity", images=new_images)
        self.rejects("ELF function address, extent or digest", images=new_images,
                     plan=replace(self.plan, elf_hashes=new_plan.elf_hashes))

    def test_elf_label_not_enough(self):
        for options, reason in (({"info": 0x10}, "STT_FUNC"),
                                ({"text_flags": 2}, "allocated executable")):
            with self.subTest(options=options):
                with self.assertRaisesRegex(VerificationError, reason):
                    check(*fixture(**options))

    def test_installed_body_evidence_not_optional(self):
        run = self.run_proof
        bodies = dict(run.loaded.bodies)
        bodies[PRIMARY] = replace(bodies[PRIMARY], sha256="0" * 64)
        self.rejects("installed body identities", run=replace(run, loaded=Loaded(RUN, bodies)))
        self.rejects("primary entry in this run", run=replace(run, loaded=Loaded("other", self.plan.bodies)))

    def test_w29_style_root_or_missing_mt76_not_accepted(self):
        run = self.run_proof
        audit = replace(run.audit, entry=replace(run.audit.entry, pc=PC[SESSION_REF]))
        self.rejects("pinned primary entry", run=replace(run, audit=audit))
        self.rejects("independently pinned route", plan=replace(self.plan, route=(SESSION_REF, INNER_REF)))
        self.rejects("independently pinned route", plan=replace(self.plan, route=(PRIMARY, HELPER, SESSION_REF, INNER_REF)))
        self.rejects("missing or extra route calls", run=replace(run, calls=run.calls[1:]))

    def test_evaluates_direct_call_not_declared_target(self):
        # The measured word matches the ELF in each variant. B is not BL, and
        # the offset to PC+4 rather than PC would land one instruction early.
        r, h = PC[PRIMARY], PC[HELPER]
        for op, reason in ((bl(r + 4, h) ^ 0x80000000, "expected plain BL"),
                           (bl(r + 8, h), "evaluated branch target")):
            with self.subTest(op=op):
                with self.assertRaisesRegex(VerificationError, reason):
                    check(*fixture(first=op))

    def test_evaluates_indirect_source_operand_before_writing_link(self):
        run = self.run_proof
        step = run.calls[2]
        wrong_operand = reg(reg(step.before, 9, PC[SESSION_REF]), 30, PC[SESSION_REF] + 4)
        self.rejects("evaluated branch target", run=with_call(run, 2, replace(step, before=wrong_operand)))
        wrong_entry = replace(step.after, at=replace(step.after.at, pc=PC[SESSION_REF] + 4))
        self.rejects("pinned callee entry", run=with_call(run, 2, replace(
            step, before=reg(step.before, 30, wrong_entry.at.pc), after=wrong_entry)))
        self.rejects("effects or link", run=with_call(run, 2, replace(step, after=reg(step.after, 30, PC[MT]))))

    def test_fetch_and_source_are_bound_to_caller(self):
        run = self.run_proof
        step = run.calls[0]
        self.rejects("fetched edge word", run=with_call(run, 0, replace(step, word=NOP)))
        outside = replace(step.before, at=replace(step.before.at, pc=PC[HELPER]))
        self.rejects("outside its ELF symbol body", run=with_call(run, 0, replace(step, before=outside)))

    def test_ret_not_just_a_transfer_to_resume(self):
        with self.assertRaisesRegex(VerificationError, "expected plain BL"):
            check(*fixture(ret_word=0xd61f03c0))  # BR X30, not RET
        run = self.run_proof
        ret = run.inner_return
        different = ret.after.at.pc + 4
        wrong_resume = replace(reg(ret.after, 30, different), at=replace(ret.after.at, pc=different))
        for bad in (
            replace(ret, before=reg(ret.before, 30, different), after=wrong_resume),
            replace(ret, before=replace(ret.before, sp=0x9010), after=replace(ret.after, sp=0x9010)),
            replace(ret, before=reg(ret.before, 0, 1), after=reg(ret.after, 0, 1)),
        ):
            with self.subTest(bad=bad):
                self.rejects("its own call link, stack and zero result", run=replace(run, inner_return=bad))

    def test_no_skipped_or_spliced_retirements(self):
        run = self.run_proof
        step = run.calls[1]
        later = replace(step.after, at=replace(step.after.at, tick=step.after.at.tick + 1))
        self.rejects("one native retirement", run=with_call(run, 1, replace(step, after=later)))
        self.rejects("same boundary", run=with_call(run, 1, replace(
            step, before=reg(step.before, 0, 3), after=reg(step.after, 0, 3))))
        from_other_run = replace(step, before=replace(step.before, at=replace(step.before.at, run="other")),
                                 after=replace(step.after, at=replace(step.after.at, run="other")))
        self.rejects("cross runs", run=with_call(run, 1, from_other_run))

    def test_watch_guards_outer_continuations(self):
        run = self.run_proof
        audit = run.audit
        outer_link = PC[PRIMARY] + 8
        self.rejects("watched boundaries", run=replace(run, audit=replace(audit, watched=audit.watched - {outer_link})))
        early_resume = Point(RUN, 6, outer_link)  # distinct tick inside the audit window
        hits = tuple(sorted((*audit.hits, early_resume), key=lambda p: p.tick))
        self.rejects("watched boundaries", run=replace(run, audit=replace(audit, hits=hits)))
        self.rejects("watched boundaries", run=replace(run, audit=replace(audit, hits=audit.hits[:-1])))

    def test_halt_not_just_last_observed_pc(self):
        run = self.run_proof
        audit = run.audit
        for changes in ({"pre_instruction_halt": False}, {"retired": audit.retired + 1},
                        {"halt": run.inner_return.before.at}):
            with self.subTest(changes=changes):
                self.rejects("not halted before", run=replace(run, audit=replace(audit, **changes)))

    def test_refuses_missing_coverage_or_out_of_scope_events(self):
        run = self.run_proof
        self.rejects("incomplete or out-of-scope", run=replace(run, audit=replace(run.audit, complete=False)))
        for event in ("substitution", "steering", "request replay", "endpoint bind", "outer completion"):
            with self.subTest(event=event):
                self.rejects("incomplete or out-of-scope", run=replace(run, audit=replace(run.audit, deviations=(event,))))


if __name__ == "__main__":
    unittest.main()
