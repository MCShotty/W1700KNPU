"""Unit controls use only inert, generated RV32 values."""
import unittest

import decision as d


def vector():
    return (0,) + tuple((0x91234567 * n) & 0xffffffff for n in range(1, 32))


def edit(regs, i, val):
    return regs[:i] + (val,) + regs[i+1:]


def points(site, word, regs=None):
    regs = vector() if regs is None else regs
    return d.Cutpoint(site, regs), d.Cutpoint(d.SPAN if word else d.WAIT,
                                             edit(regs, d.A5, word))


class FullRegisterTests(unittest.TestCase):
    def test_original_branch_senses_choose_same_pc(self):
        for word, outcome in ((0, "wait"), (0x80000000, "span")):
            for site in (d.FIRST, d.RETRY):
                with self.subTest(site=site, outcome=outcome):
                    self.assertEqual(d.verify_decision(site, *points(site, word), word),
                                     outcome)

    def test_every_non_destination_register_is_checked(self):
        before, after = points(d.FIRST, 0)
        for i in range(32):
            if i != d.A5:
                with self.subTest(register=i), self.assertRaises(d.VerificationError):
                    d.verify_decision(d.FIRST, before,
                                      d.Cutpoint(after.pc, edit(after.gpr, i, after.gpr[i] ^ 1)),
                                      0)
        with self.assertRaisesRegex(d.VerificationError, "loaded-a5"):
            d.verify_decision(d.FIRST, before,
                              d.Cutpoint(after.pc, edit(after.gpr, d.A5, 1)), 0)

    def test_32_unsigned_register_values_are_required(self):
        before, after = points(d.FIRST, 0)
        for bad in (before.gpr[1:], before.gpr + (0,), "not-a-vector",
                    edit(before.gpr, 31, -1), edit(before.gpr, 31, 1 << 32),
                    edit(before.gpr, 31, True)):
            with self.subTest(kind=type(bad)), self.assertRaises(d.VerificationError):
                d.verify_decision(d.FIRST, d.Cutpoint(before.pc, bad), after, 0)
        with self.assertRaises(d.MissingEvidence):
            d.verify_decision(d.FIRST, before, None, 0)
        with self.assertRaises(d.MissingEvidence):
            d.verify_decision(d.FIRST, before, after, None)

    def test_wrong_rejoin_fails_even_for_correct_values(self):
        for site in (d.FIRST, d.RETRY):
            before, after = points(site, 0)
            with self.assertRaisesRegex(d.VerificationError, "decision-rejoin-pc"):
                d.verify_decision(site, before, d.Cutpoint(d.SPAN, after.gpr), 0)

    def test_join_compares_entry_and_entire_rejoin_including_a5(self):
        p = points(d.RETRY, 1)
        self.assertEqual(d.verify_joined_site(d.RETRY, *p, 1, *p, 1), "span")
        for c, word in ((points(d.RETRY, 1, edit(vector(), 31, 0)), 1),
                        (points(d.RETRY, 2), 2)):
            with self.assertRaisesRegex(d.VerificationError, "cohort-cutpoint-registers"):
                d.verify_joined_site(d.RETRY, *p, 1, *c, word)


class TimingTests(unittest.TestCase):
    def test_delay_check_uses_actual_argument_link_and_resume(self):
        good = (d.DELAY_CALL, 100, d.RETRY, d.RETRY)
        d.verify_delay(*good)
        for i in range(len(good)):
            bad = good[:i] + (good[i] + 4,) + good[i+1:]
            with self.subTest(field=i), self.assertRaises(d.VerificationError):
                d.verify_delay(*bad)

    def test_c_return_pc_link_and_resumed_pc_are_distinct_checks(self):
        # Synthetic function/continuation PCs, not claimed W31 layout.
        ret, resume = d.ROUTE + 0x104, d.ROUTE + 0x20
        good = (resume, ret, resume)
        d.verify_c_return(*good, expected_return_pc=ret, expected_resume_pc=resume)
        for i in range(len(good)):
            bad = good[:i] + (good[i] + 2,) + good[i+1:]
            with self.subTest(field=i), self.assertRaises(d.VerificationError):
                d.verify_c_return(*bad, expected_return_pc=ret, expected_resume_pc=resume)

    def test_strict_local_order_not_just_presence(self):
        d.verify_order(0, 7, 8, 100)
        for bad in ((1, 2, 2), (1, 9, 8), (0, True, 2)):
            with self.subTest(order=bad), self.assertRaises(d.VerificationError):
                d.verify_order(*bad)
        with self.assertRaises(d.MissingEvidence):
            d.verify_order(1, None, 4)


if __name__ == "__main__":
    unittest.main()
