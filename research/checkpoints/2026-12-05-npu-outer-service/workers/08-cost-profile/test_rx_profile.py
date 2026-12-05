"""Standard-library tests of the accounting contract; all bytes are synthetic."""
import unittest

from rx_profile import (Count, Invocation, Layout, ProfileError, Region, RoleCount,
                        Span, compare_cases, compare_profiles, profile)


C_NOP = b"\x01\x00"
C_RET = b"\x82\x80"             # c.jr ra
RET = b"\x67\x80\x00\x00"      # jalr x0, 0(ra)
C_JAL_PLUS_16 = b"\x01\x28"
C_JALR_T0 = b"\x82\x92"
RESUME = 0x3000


class TraceTests(unittest.TestCase):
    def setUp(self):
        # At 1004: c.bnez s0, -2. Observing 1002 next denotes the taken edge.
        code = C_NOP + C_NOP + b"\x7d\xfc" + RET
        self.layout = Layout(0x1000, [Region("outer", 0x1000, code)],
                             iteration_pcs=[0x1002])
        self.runs = (Span(0x1000, 0x1006), Span(0x1002, 0x100A))
        self.full = Invocation(self.runs, RESUME, RESUME)

    def test_repeat_and_mixed_widths(self):
        result = profile(self.layout, self.full)
        self.assertTrue(result.invocation.complete)
        self.assertEqual(result.extents[0].static, Count(3, 1))
        self.assertEqual(result.prelude.total, Count(1, 0))
        self.assertEqual([it.anchor_pc for it in result.iterations], [0x1002, 0x1002])
        self.assertEqual([it.total for it in result.iterations], [Count(2, 0), Count(2, 1)])
        self.assertEqual(result.invocation.total, Count(5, 1))
        self.assertEqual(result.invocation.total.instructions, 6)
        self.assertEqual(result.invocation.total.instruction_bytes, 14)

    def test_rv32_backward_branch(self):
        # bne a0, zero, -2 at a halfword (not word) boundary.
        layout = Layout(0x1000, [Region("outer", 0x1000, C_NOP + b"\xe3\x1f\x05\xfe" + C_RET)])
        trace = Invocation([Span(0x1000, 0x1006), Span(0x1000, 0x1008)], RESUME, RESUME)
        self.assertEqual(profile(layout, trace).invocation.total, Count(3, 2))

    def test_prefix_comparison_preserves_only_closed_iteration_deltas(self):
        prefix = Invocation([self.runs[0], Span.step(0x1002, 2)], RESUME)
        comparison = compare_cases(self.layout, {"repeat": self.full},
                                   self.layout, {"repeat": prefix})["repeat"]
        self.assertEqual(comparison.invocation.child_state, "prefix")
        self.assertEqual(comparison.invocation.child.total, Count(4, 0))
        self.assertIsNone(comparison.invocation.delta)
        first, last = comparison.iterations
        self.assertEqual(first.child_state, "complete")
        self.assertEqual(first.delta["outer"], RoleCount(Count(0, 0), Count(0, 0)))
        self.assertEqual(last.child_state, "prefix")
        self.assertEqual(last.child.total, Count(1, 0))
        self.assertIsNone(last.delta)

    def test_no_iteration_is_distinct_from_unobserved_iteration(self):
        parent = profile(self.layout, self.full)
        first_only = [Span(0x1000, 0x100A)]
        for trace, state in ((Invocation(first_only, RESUME, RESUME), "no-iteration"),
                             (Invocation(first_only, RESUME), "unobserved-iteration")):
            with self.subTest(state=state):
                result = compare_profiles(parent, profile(self.layout, trace))
                self.assertEqual(result.iterations[1].child_state, state)
                self.assertIsNone(result.iterations[1].child)
                self.assertIsNone(result.iterations[1].delta)

    def test_return_opcode_alone_does_not_complete_invocation(self):
        result = profile(self.layout, Invocation(self.runs, RESUME))
        self.assertEqual(result.invocation.total, Count(5, 1))
        self.assertFalse(result.invocation.complete)
        self.assertFalse(result.iterations[-1].complete)
        with self.assertRaisesRegex(ProfileError, "does not match"):
            profile(self.layout, Invocation(self.runs, RESUME, RESUME + 2))
        with self.assertRaisesRegex(ProfileError, "lacks an outer return"):
            profile(self.layout, Invocation([Span.step(0x1000, 2)], RESUME, RESUME))

    def test_missing_internal_record_and_instruction_boundary_errors(self):
        for spans, reason in (
            ([Span.step(0x1000, 2), Span.step(0x1004, 2)], "missing or unordered"),
            ([Span.step(0x1000, 4)], "width/boundary"),  # two compressed ops, not one word
            ([Span(0x1000, 0x1008)], "width/boundary"),  # ends inside RET
            ([Span(0x1008, 0x100A)], "not a scoped instruction start"),
            ([None], "expected a Span"),
        ):
            with self.subTest(spans=spans), self.assertRaisesRegex(ProfileError, reason):
                profile(self.layout, Invocation(spans, RESUME))

    def test_bad_static_extents(self):
        for code, reason in ((b"\x1f\x00", "unsupported instruction length"),
                             (b"\x13\x00", "crosses extent end")):
            with self.subTest(code=code), self.assertRaisesRegex(ProfileError, reason):
                Layout(0x1000, [Region("outer", 0x1000, code)])
        with self.assertRaisesRegex(ProfileError, "overlapping"):
            Layout(0x1000, [Region("outer", 0x1000, RET), Region("helper", 0x1002, C_RET)])


class LinkageTests(unittest.TestCase):
    def setUp(self):
        self.layout = Layout(0x1000, [Region("outer", 0x1000, C_JAL_PLUS_16 + RET + C_NOP),
                                      Region("forward", 0x1010, C_JALR_T0 + C_RET),
                                      Region("record", 0x2020, RET)], iteration_pcs=[0x1000])
        self.spans = (Span.step(0x1000, 2), Span.step(0x1010, 2), Span.step(0x2020, 4),
                      Span.step(0x1012, 2), Span.step(0x1002, 4))

    def test_nested_links_and_returns_use_the_executed_width(self):
        result = profile(self.layout, Invocation(self.spans, RESUME, RESUME))
        counts = result.iterations[0].by_role
        self.assertEqual(counts["outer"], RoleCount(Count(1, 1), Count(3, 2)))
        self.assertEqual(counts["forward"], RoleCount(Count(2, 0), Count(2, 1)))
        self.assertEqual(counts["record"], RoleCount(Count(0, 1), Count(0, 1)))
        self.assertEqual(result.prelude.total.instructions, 0)
        self.assertEqual(sum(c.exclusive.instructions for c in counts.values()),
                         result.invocation.total.instructions)

    def test_target_and_return_link_mismatches(self):
        with self.assertRaisesRegex(ProfileError, "wrong direct transfer target"):
            profile(self.layout, Invocation([self.spans[0], self.spans[2]], RESUME))
        with self.assertRaisesRegex(ProfileError, "wrong helper return link"):
            profile(self.layout, Invocation((*self.spans[:4], Span.step(0x1006, 2)), RESUME))
        with self.assertRaisesRegex(ProfileError, "pending helper"):
            profile(self.layout, Invocation(self.spans[:3], RESUME, RESUME))
        prefix = profile(self.layout, Invocation(self.spans[:3], RESUME))
        self.assertFalse(prefix.iterations[0].complete)
        self.assertEqual(prefix.invocation.total, Count(2, 1))

    def test_same_role_link_does_not_double_count(self):
        layout = Layout(0x1000, [Region("outer", 0x1000, C_JAL_PLUS_16 + C_RET),
                                 Region("outer", 0x1010, RET)], iteration_pcs=[0x1010])
        spans = [Span.step(0x1000, 2), Span.step(0x1010, 4), Span.step(0x1002, 2)]
        result = profile(layout, Invocation(spans, RESUME, RESUME))
        self.assertEqual(result.invocation.by_role["outer"], RoleCount(Count(2, 1), Count(2, 1)))
        self.assertEqual(result.iterations[0].total, Count(1, 1))

    def test_absent_role_is_not_declared_unexecuted_role(self):
        root = Region("outer", 0x1000, C_RET)
        idle = Region("unused", 0x1002, C_RET)
        trace = Invocation([Span.step(root.start, 2)], RESUME, RESUME)
        result = compare_profiles(profile(Layout(root.start, [root, idle]), trace),
                                  profile(Layout(root.start, [root]), trace)).invocation
        self.assertEqual(result.parent.by_role["unused"].inclusive, Count(0, 0))
        self.assertNotIn("unused", result.child.by_role)
        self.assertIsNone(result.delta["unused"])


if __name__ == "__main__":
    unittest.main()
