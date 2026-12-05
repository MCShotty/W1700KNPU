import unittest

from rx_pc_profile import CodeLayout, Counts, Extent, Iteration, Span, compare_profiles


PUBLIC, DISPATCH, BODY, POP, DELAY = 0x100, 0x120, 0x12C, 0x150, 0x160
C = b"\x01\x00"                      # c.nop
W = b"\x13\x00\x00\x00"              # nop (32-bit)


def fixture():
    parent_code = bytearray(C * 0x40)
    parent_code[:12] = W + C + W + C
    parent_code[POP - PUBLIC:POP - PUBLIC + 8] = C + W + C
    child_code = bytearray(parent_code)  # Stale native bytes are still present.
    child_code[DISPATCH - PUBLIC:BODY - PUBLIC + 8] = W * 3 + C + W + C
    helpers = (Extent("pop", POP, POP + 8), Extent("empty-delay", DELAY, DELAY + 4))
    parent = CodeLayout(bytes(parent_code), PUBLIC, PUBLIC, (Extent("outer", PUBLIC, PUBLIC + 12), *helpers))
    child = CodeLayout(bytes(child_code), PUBLIC, PUBLIC, (
        Extent("selector", PUBLIC, PUBLIC + 4), Extent("selector", DISPATCH, BODY),
        Extent("outer", BODY, BODY + 8), *helpers,
    ))
    return parent, child


P_TRACE = (
    Span(PUBLIC, PUBLIC + 6), Span(POP, POP + 8), Span.visit(PUBLIC + 6, 4),
    Span(POP, POP + 8), Span.visit(PUBLIC + 10, 2), Span(DELAY, DELAY + 4), Span.visit(PUBLIC + 10, 2),
)
C_TRACE = (
    Span.visit(PUBLIC, 4), Span(DISPATCH, BODY), Span.visit(BODY, 2),
    Span(POP, POP + 8), Span.visit(BODY + 2, 4), Span(POP, POP + 8),
    Span.visit(BODY + 6, 2), Span(DELAY, DELAY + 4), Span.visit(BODY + 6, 2),
)
P_MARKS = (Iteration("first", 1, 6), Iteration("second", 6, 10), Iteration("tail", 10, 13))
C_MARKS = (Iteration("first", 4, 9), Iteration("second", 9, 13), Iteration("tail", 13, 16))


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.parent, self.child = fixture()

    def test_relocation_widths_and_iteration_ownership(self):
        p = self.parent.profile(P_TRACE, returned=True, iterations=P_MARKS)
        c = self.child.profile(C_TRACE, returned=True, iterations=C_MARKS)
        self.assertNotEqual(p.code_sha256, c.code_sha256)
        self.assertEqual(p.invocation.by_role["outer"], Counts(3, 2))
        self.assertEqual(c.invocation.by_role["outer"], Counts(3, 1))
        self.assertEqual(c.invocation.by_role["selector"], Counts(0, 4))
        self.assertEqual(c.invocation.outer_exclusive, Counts(3, 5))
        self.assertEqual(c.invocation.by_role["pop"], Counts(4, 2))
        self.assertEqual(c.invocation.by_role["empty-delay"], Counts(2, 0))
        self.assertEqual(c.invocation.inclusive, Counts(9, 7))
        for it in (p.iterations["first"], c.iterations["first"]):
            self.assertEqual(it.outer_exclusive, Counts(1, 1))
            self.assertEqual(it.inclusive, Counts(3, 2))
        comparison = compare_profiles(p, c)
        self.assertEqual(comparison["child_minus_parent"]["outer_exclusive"], {"2": 0, "4": 3, "total": 3})
        self.assertEqual(comparison["iterations"]["first"]["child_minus_parent"]["inclusive"]["total"], 0)

    def test_old_tail_and_past_body_are_not_owned_by_child(self):
        for layout, pc in ((self.parent, BODY), (self.child, PUBLIC + 4), (self.child, BODY + 8)):
            with self.subTest(pc=pc), self.assertRaisesRegex(ValueError, "unowned PC"):
                layout.profile([Span.visit(PUBLIC, 4), Span.visit(pc, 2)])

    def test_upper_half_cut_or_wrong_width_is_not_a_visit(self):
        with self.assertRaisesRegex(ValueError, "not an instruction start"):
            self.parent.profile([Span.visit(PUBLIC, 4), Span.visit(PUBLIC + 2, 2)])
        with self.assertRaisesRegex(ValueError, "cuts an instruction"):
            self.parent.profile([Span(PUBLIC, PUBLIC + 2)])
        # Four bytes starting at DELAY would contain two narrow instructions.
        with self.assertRaisesRegex(ValueError, "observed width"):
            self.parent.profile([Span.visit(PUBLIC, 4), Span.visit(DELAY, 4)])

    def test_partial_helper_and_missing_iterations_are_distinct(self):
        p = self.parent.profile((*P_TRACE[:3], Span.visit(POP, 2)), iterations=P_MARKS)
        c = self.child.profile(C_TRACE, returned=True, iterations=C_MARKS)
        result = compare_profiles(p, c)
        self.assertEqual(result["parent"]["status"], "prefix")
        self.assertIsNone(result["child_minus_parent"])
        first, second, tail = (result["iterations"][k] for k in ("first", "second", "tail"))
        self.assertEqual(first["child_minus_parent"]["inclusive"]["total"], 0)
        self.assertEqual(second["parent"]["status"], "prefix")
        self.assertEqual(second["parent"]["inclusive"]["total"], 1)
        self.assertEqual(second["parent"]["outer_exclusive"]["total"], 0)
        self.assertIsNone(second["child_minus_parent"])
        self.assertEqual(tail["parent"]["status"], "missing")
        self.assertIsNone(tail["parent"]["by_role"])

    def test_absent_capture_is_not_an_empty_prefix_or_a_completed_zero_role(self):
        p = self.parent.profile((Span.visit(PUBLIC, 4),), returned=True)
        absent = compare_profiles(None, p)
        self.assertEqual(absent["parent"]["status"], "missing")
        self.assertEqual(absent["child"]["by_role"]["pop"]["total"], 0)
        self.assertIsNone(absent["child_minus_parent"])
        prefix = self.parent.profile(())
        self.assertEqual(prefix.invocation.status, "prefix")
        with self.assertRaisesRegex(ValueError, "empty capture"):
            self.parent.profile((), returned=True)
        # Last observed PC alone cannot certify either outer or iteration end.
        open_capture = self.parent.profile(P_TRACE, iterations=(Iteration("open", 10),))
        self.assertEqual(open_capture.invocation.status, "prefix")
        self.assertEqual(open_capture.iterations["open"].status, "prefix")

    def test_rejects_bad_layouts_and_marks(self):
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            CodeLayout(W, PUBLIC, PUBLIC, (Extent("outer", PUBLIC, PUBLIC + 4),), expected_sha256="0" * 64)
        with self.assertRaisesRegex(ValueError, "unsupported instruction length"):
            CodeLayout(b"\x1f\x00", PUBLIC, PUBLIC, (Extent("outer", PUBLIC, PUBLIC + 2),))
        with self.assertRaisesRegex(ValueError, "begin at the public"):
            self.parent.profile([Span.visit(POP, 2)])
        with self.assertRaisesRegex(ValueError, "non-overlapping"):
            self.parent.profile(P_TRACE, iterations=(Iteration("a", 1, 4), Iteration("b", 2, 6)))


if __name__ == "__main__":
    unittest.main()
