"""Typed offline transcripts transcribed from s2-s5; nothing is executed."""
from dataclasses import replace
from itertools import chain
import unittest

from w26_locks import (
    Access, Boundary, Endpoint, Fixture, HistoryError, Instruction, MAX_RETIRED,
    Mode, Registers, Validation, validate_history,
)

A, B = 0x3E901BA8, 0x3E901B9C


def _fixture(hart=5):
    return Fixture(table=0x46301000, descriptor_a_word=0xABCD00A9,
                   descriptor_b_word=0xBEEF00B5, hart=hart,
                   entry_sp=0x46400FC0, caller_pc=0x46510000, entry_s0=0x12345678)


def _jal(pc, target, rd=1):
    # Independent encoding for control edges; not the validator's word table.
    d = target - pc
    return (((d >> 20) & 1) << 31 | ((d >> 1) & 0x3FF) << 21 |
            ((d >> 11) & 1) << 20 | ((d >> 12) & 0xFF) << 12 | rd << 7 | 0x6F)


def _transcript(f, *, reverse_acquires=False, reverse_releases=False):
    """Construct records, not a lock model; order flags corrupt the records."""
    out = []
    caller, top = f.caller_pc, f.entry_sp
    body_sp = top - 16
    left = (A, f.descriptor_a_word)
    right = (B, f.descriptor_b_word)
    a, b = (right, left) if reverse_acquires else (left, right)
    first, last = (right, left) if reverse_releases else (left, right)
    tag = 256 * f.hart
    bank = 1024 * (f.hart % 4)

    def rs(ra, sp, a0=None, *, s0=f.entry_s0, a4=None, a5=None):
        return Registers(ra, sp, 0x3E9013A8, s0, a0, a4, a5)

    def rd(at, v):
        return (Access(Mode.READ, at, 4, v),)

    def wr(at, v, width=4):
        return (Access(Mode.WRITE, at, width, v),)

    def add(pc, words, data=None, regs=None):
        for token in words.split():
            word = int(token, 16)
            out.append(Instruction(pc, word, data.get(pc, ()) if data else (),
                                   regs.get(pc) if regs else None))
            pc += 4 if len(token) == 8 else 2

    def prologue(entry, link, parent_sp, ptr):
        sp, inner = parent_sp - 16, entry + 12
        add(entry, f"1141 c422 c606 842a {_jal(entry + 8, 0x84004212):08x}",
            {entry + 2: wr(sp + 8, f.entry_s0), entry + 4: wr(sp + 12, link)},
            {entry: rs(link, parent_sp, ptr), entry + 8: rs(link, sp, ptr, s0=ptr)})
        add(0x84004212, "f1402573 8082", regs={
            0x84004212: rs(inner, sp, ptr, s0=ptr),
            0x84004216: rs(inner, sp, f.hart, s0=ptr),
        })
        return sp

    def acquire(pair, link):
        ptr, desc = pair
        sp = prologue(0x840064B4, link, body_sp, ptr)
        lane = 4 * (desc % 32)
        status = 0x1EC03000 + bank + lane
        # Bit 16 and the owner byte match. Other bits are not fixed by s3.
        add(0x840064C0, """
            4014 65c1 6805 1ec037b7 15fd 068a 00851613 00a51713 c0080813
            07c6f693 8e6d 01077733 18078593 04066613 8dd5 8f55 8f5d c190
            431c 00f79713 00075f63 87a1 0ff7f793 40a78533 00a03533 40a00533
            40b2 4422 0141 8082
        """, {
            0x840064C0: rd(ptr, desc),
            0x840064F2: wr(0x1EC03180 + lane, tag + 0x40),
            0x840064F4: rd(status, 0x8021005B + tag),
            0x84006510: rd(sp + 12, link),
            0x84006512: rd(sp + 8, f.entry_s0),
        }, {
            0x840064C0: rs(0x840064C0, sp, f.hart, s0=ptr),
            0x840064F4: rs(0x840064C0, sp, f.hart, s0=ptr, a4=status),
            0x84006516: rs(link, body_sp, 0),
        })

    def release(pair, link, parent_sp):
        ptr, desc = pair
        sp = prologue(0x8400651C, link, parent_sp, ptr)
        at = 0x1EC03200 + bank + 4 * (desc % 32)
        add(0x84006528, """
            401c 6685 00a51713 078a c0068693 8f75 07c7f793 8fd9 6741 177d
            0522 8d79 1ec03737 40b2 4422 20070713 8fd9 c388 4501 0141 8082
        """, {
            0x84006528: rd(ptr, desc),
            0x8400654A: rd(sp + 12, link),
            0x8400654C: rd(sp + 8, f.entry_s0),
            0x84006554: wr(at, tag),
        }, {
            0x84006528: rs(0x84006528, sp, f.hart, s0=ptr),
            0x84006554: rs(link, sp, tag, a5=at),
            0x8400655A: rs(link, parent_sp, 0),
        })

    add(0x84004E1C, f"1141 ba8fd517 d8a50513 c606 {_jal(0x84004E28, 0x840064B4):08x}",
        {0x84004E26: wr(body_sp + 12, caller)},
        {0x84004E1C: rs(caller, top), 0x84004E28: rs(caller, body_sp, a[0])})
    acquire(a, 0x84004E2C)
    add(0x84004E2C, f"ba8fd517 d7050513 {_jal(0x84004E34, 0x840064B4):08x}",
        regs={0x84004E2C: rs(0x84004E2C, body_sp, 0),
              0x84004E34: rs(0x84004E2C, body_sp, b[0])})
    acquire(b, 0x84004E38)
    add(0x84004E38, "7e018793 4398 6691 4781", {0x84004E3C: rd(0x3E901B88, f.table)},
        {0x84004E38: rs(0x84004E38, body_sp, 0)})
    suffix = (Instruction(0x84004E46, 0x0785), Instruction(0x84004E48, 0x0709),
              Instruction(0x84004E4A, 0xFED79CE3))
    for i in range(16384):
        out.append(Instruction(0x84004E42, 0x00F71023, wr(f.table + 2 * i, i, 2)))
        out.extend(suffix)
    add(0x84004E4E,
        f"ba8fd517 d5a50513 ba8fd797 d4079723 7c019c23 {_jal(0x84004E62, 0x8400651C):08x}",
        {0x84004E5A: wr(0x3E901BA4, 0, 2), 0x84004E5E: wr(0x3E901B80, 0, 2)},
        {0x84004E62: rs(0x84004E38, body_sp, first[0])})
    release(first, 0x84004E66, body_sp)
    add(0x84004E66, f"40b2 ba8fd517 d3450513 0141 {_jal(0x84004E72, 0x8400651C, 0):08x}",
        {0x84004E66: rd(body_sp + 12, caller)},
        {0x84004E66: rs(0x84004E66, body_sp, 0), 0x84004E72: rs(caller, top, last[0])})
    release(last, caller, top)
    return tuple(out), Endpoint(caller, rs(caller, top, 0))


class W26LocksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = _fixture()
        cls.rows, cls.end = _transcript(cls.f)
        cls.sa, cls.sb = cls.indices(0x840064F4)
        cls.ra, cls.rb = cls.indices(0x84006554)

    @classmethod
    def indices(cls, pc):
        return [i for i, row in enumerate(cls.rows) if row.pc == pc]

    def cut_at(self, i):
        row = self.rows[i]
        return Endpoint(row.pc, row.before)

    def edited(self, i, **fields):
        return chain(self.rows[:i], (replace(self.rows[i], **fields),), self.rows[i + 1:])

    def test_complete_native_path_and_other_hart(self):
        for f, rows, end in ((self.f, self.rows, self.end),
                             (_fixture(0), *_transcript(_fixture(0)))):
            with self.subTest(hart=f.hart):
                self.assertEqual(MAX_RETIRED, 65689)
                result = validate_history(f, iter(rows), end, expected=Boundary.CALLER_RETURN)
                self.assertEqual(result, Validation(Boundary.CALLER_RETURN, f.caller_pc,
                                                    65689, 2, 16384, 2, 2))

    def test_four_exact_passive_prefixes(self):
        for i, label, count, acquired, stores, releases in (
            (self.sa, Boundary.BEFORE_STATUS_A, 30, 0, 0, 0),
            (self.sb, Boundary.BEFORE_STATUS_B, 70, 1, 0, 0),
            (self.ra, Boundary.BEFORE_RELEASE_A, 65652, 2, 16384, 0),
            (self.rb, Boundary.BEFORE_RELEASE_B, 65685, 2, 16384, 1),
        ):
            with self.subTest(label=label):
                end = self.cut_at(i)
                self.assertEqual(validate_history(self.f, self.rows[:i], end),
                                 Validation(label, end.pc, count, acquired, stores, releases, releases))

    def test_cut_has_not_retired_its_effect(self):
        for i in (self.sa, self.sb, self.ra, self.rb):
            with self.subTest(index=i), self.assertRaisesRegex(HistoryError, "truncated outside"):
                validate_history(self.f, self.rows[:i + 1], self.cut_at(i))
        # Ordinary truncation one instruction early is not a cut either.
        with self.assertRaisesRegex(HistoryError, "truncated outside"):
            validate_history(self.f, self.rows[:self.sa - 1], self.cut_at(self.sa - 1))

    def test_cut_checks_occurrence_and_pending_address(self):
        end = self.cut_at(self.sa)
        with self.assertRaisesRegex(HistoryError, "wrong boundary"):
            validate_history(self.f, self.rows[:self.sa], end, expected=Boundary.BEFORE_STATUS_B)
        for i, field in ((self.sb, "a4"), (self.rb, "a5")):
            original = self.cut_at(i)
            bad = replace(original, before=replace(original.before, **{field: 0}))
            with self.subTest(field=field), self.assertRaisesRegex(HistoryError, f"register {field}"):
                validate_history(self.f, self.rows[:i], bad)

    def test_reversed_acquire_order_is_not_a_native_history(self):
        rows, end = _transcript(self.f, reverse_acquires=True)
        with self.assertRaisesRegex(HistoryError, "0x84004e28: register a0"):
            validate_history(self.f, rows, end)

    def test_lifo_release_order_is_not_a_native_history(self):
        rows, end = _transcript(self.f, reverse_releases=True)
        with self.assertRaisesRegex(HistoryError, "0x84004e62: register a0"):
            validate_history(self.f, rows, end)

    def test_b_release_requires_nonlinking_jump_and_restored_frame(self):
        i, = self.indices(0x84004E72)
        row = self.rows[i]
        linked_word = _jal(row.pc, 0x8400651C, rd=1)
        for fields, diagnostic in (
            ({"word": linked_word}, "native word"),
            ({"before": replace(row.before, ra=0x84004E66)}, "register ra"),
            ({"before": replace(row.before, sp=self.f.entry_sp - 16)}, "register sp"),
        ):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(HistoryError, diagnostic):
                validate_history(self.f, self.edited(i, **fields), self.end)
        with self.assertRaisesRegex(HistoryError, "expected next PC"):
            validate_history(self.f, self.rows, replace(self.end, pc=0x84004E76))

    def test_helpers_cannot_be_skipped_and_csr_link_is_observed(self):
        first_entry = self.indices(0x840064B4)[0]
        first_cont, = self.indices(0x84004E2C)
        stubbed = chain(self.rows[:first_entry], self.rows[first_cont:])
        with self.assertRaisesRegex(HistoryError, "unexpected retired PC"):
            validate_history(self.f, stubbed, self.end)
        i = self.indices(0x84004212)[0]
        bad = replace(self.rows[i].before, ra=0x84004E2C)
        with self.assertRaisesRegex(HistoryError, "0x84004212: register ra"):
            validate_history(self.f, self.edited(i, before=bad), self.end)

    def test_exact_descriptor_and_matching_status(self):
        i = self.indices(0x840064C0)[0]
        (access,) = self.rows[i].accesses
        changed = (replace(access, value=access.value ^ 0x10000),)  # same lane, different word
        with self.assertRaisesRegex(HistoryError, "0x840064c0: wrong data access"):
            validate_history(self.f, self.edited(i, accesses=changed), self.end)
        i = self.sb
        (access,) = self.rows[i].accesses
        # A status word from a different healthy hart, misattributed in the log.
        wrong_owner = (access.value & ~0xFF00) | (6 << 8)
        for edit, diagnostic in ((replace(access, value=wrong_owner), "not normal and matching"),
                                 (replace(access, address=access.address ^ 0x400), "wrong status load")):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(HistoryError, diagnostic):
                validate_history(self.f, self.edited(i, accesses=(edit,)), self.end)

    def test_no_early_table_access_even_within_second_helper(self):
        i = self.sb - 2  # c.or before request B; A has returned, B has not
        for at, width, value in ((0x3E901B88, 4, self.f.table), (self.f.table, 2, 1)):
            with self.subTest(at=at), self.assertRaisesRegex(HistoryError, "data access count"):
                validate_history(self.f, self.edited(i, accesses=(Access(Mode.READ, at, width, value),)),
                                 self.end)

    def test_fill_is_exact_ordered_halfword_stores(self):
        for i in (self.indices(0x84004E42)[1], self.indices(0x84004E5E)[0]):
            (original,) = self.rows[i].accesses
            with self.subTest(pc=self.rows[i].pc), self.assertRaisesRegex(HistoryError, "wrong data access"):
                validate_history(self.f, self.edited(i, accesses=(replace(original, width=4),)), self.end)

    def test_reject_overrun_without_consuming_the_rest(self):
        def overrun():
            yield from self.rows
            yield self.rows[0]
            self.fail("read more than one record beyond the bounded native history")

        with self.assertRaisesRegex(HistoryError, "trailing instruction"):
            validate_history(self.f, overrun(), self.end)

    def test_fixture_rejects_aliasing_cpu_view_slots_and_ranges(self):
        for variant, diagnostic in (
            (replace(self.f, descriptor_b_word=self.f.descriptor_a_word ^ 0x10000), "distinct"),
            (replace(self.f, table=self.f.entry_sp - 16), "overlaps"),
        ):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(HistoryError, diagnostic):
                validate_history(variant, self.rows, self.end)


if __name__ == "__main__":
    unittest.main()
