"""In-memory project-address examples, not a W23/W24 execution or image test."""
import unittest
from unittest.mock import MagicMock

from rx_profile import Count, Invocation, Layout, ProfileError, RoleCount, Span, compare_cases, profile
from w24_layout import (BAND_RECORD, BAND_RECORD_END, BAND_SPECIAL, BAND_SPECIAL_END,
                        C_FORWARD, C_FORWARD_END, C_PUBLISH, C_PUBLISH_END,
                        PARENT_POP_CALL, PARENT_RX_END, POP, POP_END, PUBLIC_RX, W24_SOURCE,
                        elf_function, linked_helpers, w23_full_layout, w24_normal_layout)


C_NOP, C_RET = b"\x01\x00", b"\x82\x80"
NOP, RET = b"\x13\x00\x00\x00", b"\x67\x80\x00\x00"
PARENT_FORWARD_CALL, PARENT_PUBLISH_CALL = 0x84009EB6, 0x84009F58
RESUME = 0x10000  # synthetic caller continuation, not a project caller site


def jal(pc, target, rd=1):
    offset = target - pc
    assert offset % 2 == 0 and -(1 << 20) <= offset < (1 << 20)
    value = offset & ((1 << 21) - 1)
    word = (0x6F | rd << 7 | (value >> 12 & 0xFF) << 12 | (value >> 11 & 1) << 20
            | (value >> 1 & 0x3FF) << 21 | (value >> 20) << 31)
    return word.to_bytes(4, "little")


def text(start, end, *patches):
    result = bytearray(C_NOP * ((end - start) // 2))
    for pc, encoded in patches:
        assert start <= pc and pc + len(encoded) <= end
        result[pc - start:pc - start + len(encoded)] = encoded
    return bytes(result)


def example(*, include_record=True):
    # These tiny instruction paths use checkpoint bounds; they are not disassembly.
    helpers = linked_helpers(
        pop=text(POP, POP_END, (POP, NOP + C_RET)),
        forward=text(C_FORWARD, C_FORWARD_END, (C_FORWARD, C_NOP + RET)),
        publish=text(C_PUBLISH, C_PUBLISH_END,
                     (C_PUBLISH, C_NOP + jal(C_PUBLISH + 2, BAND_RECORD, 0))),
        record=text(BAND_RECORD, BAND_RECORD_END, (BAND_RECORD, NOP + C_RET)) if include_record else None,
        special=text(BAND_SPECIAL, BAND_SPECIAL_END, (BAND_SPECIAL, C_RET)),
    )
    a, b, c = PARENT_POP_CALL, PARENT_FORWARD_CALL, PARENT_PUBLISH_CALL
    original = text(PUBLIC_RX, PARENT_RX_END,
                    (PUBLIC_RX, jal(PUBLIC_RX, a, 0)),
                    (a, jal(a, POP) + jal(a + 4, b, 0)),
                    (b, jal(b, C_FORWARD) + jal(b + 4, c, 0)),
                    (c, jal(c, C_PUBLISH) + C_RET))
    body = (NOP + jal(W24_SOURCE + 4, POP) + jal(W24_SOURCE + 8, C_FORWARD)
            + jal(W24_SOURCE + 12, C_PUBLISH) + C_RET)
    parent = w23_full_layout(original, helpers)
    child = w24_normal_layout(jal(PUBLIC_RX, W24_SOURCE, 0), body, helpers,
                              iteration_pcs=(W24_SOURCE + 4,))
    pop = Span(POP, POP + 6)
    forward = Span(C_FORWARD, C_FORWARD + 6)
    publish = Span(C_PUBLISH, C_PUBLISH + 6)
    record = Span(BAND_RECORD, BAND_RECORD + 6)
    root = Span.step(PUBLIC_RX, 4)
    parent_trace = Invocation((root, Span.step(a, 4), pop, Span(a + 4, a + 8),
                               Span.step(b, 4), forward, Span(b + 4, b + 8),
                               Span.step(c, 4), publish, record, Span.step(c + 4, 2)), RESUME, RESUME)
    child_trace = Invocation((root, Span(W24_SOURCE, W24_SOURCE + 8), pop,
                              Span.step(W24_SOURCE + 8, 4), forward,
                              Span.step(W24_SOURCE + 12, 4), publish, record,
                              Span.step(W24_SOURCE + 16, 2)), RESUME, RESUME)
    return parent, parent_trace, child, child_trace


class ProjectAddressTests(unittest.TestCase):
    def test_distinct_outer_extents_and_nested_tail_counts(self):
        parent, p, child, c = example()
        row = compare_cases(parent, {"normal": p}, child, {"normal": c})["normal"]

        def extents(xs, role):
            return [(e.start, e.end) for e in xs if e.role == role]

        self.assertEqual(extents(row.parent_extents, "outer"), [(PUBLIC_RX, PARENT_RX_END)])
        self.assertEqual(extents(row.child_extents, "outer"),
                         [(PUBLIC_RX, PUBLIC_RX + 4), (W24_SOURCE, W24_SOURCE + 18)])
        self.assertEqual(extents(row.parent_extents, "forward"), [(0x84057400, 0x84057602)])
        self.assertEqual(extents(row.child_extents, "publish"), [(0x84057200, 0x84057230)])
        self.assertEqual(row.invocation.parent.by_role["outer"], RoleCount(Count(1, 6), Count(5, 10)))
        self.assertEqual(row.invocation.child.by_role["outer"], RoleCount(Count(1, 5), Count(5, 9)))
        self.assertEqual(row.prelude.delta["outer"].inclusive.instructions, 1)
        iteration, = row.iterations
        self.assertEqual(iteration.parent.anchor_pc, PARENT_POP_CALL)
        self.assertEqual(iteration.child.anchor_pc, W24_SOURCE + 4)
        self.assertEqual(iteration.parent.total.instructions, 14)
        self.assertEqual(iteration.child.total.instructions, 12)
        self.assertEqual(iteration.delta["outer"], RoleCount(Count(0, -2), Count(0, -2)))
        self.assertEqual(iteration.child.by_role["publish"], RoleCount(Count(1, 1), Count(2, 2)))
        self.assertEqual(iteration.child.by_role["record"], RoleCount(Count(1, 1), Count(1, 1)))
        self.assertEqual(iteration.child.by_role["special"].exclusive.instructions, 0)

    def test_missing_cases_do_not_become_zero_instruction_runs(self):
        parent, p, child, c = example()
        rows = compare_cases(parent, {"parent-only": p, "empty-child": p},
                             child, {"child-only": c, "empty-child": Invocation((), RESUME)})
        self.assertEqual(set(rows), {"parent-only", "child-only", "empty-child"})
        for name, side in (("parent-only", "child"), ("child-only", "parent")):
            with self.subTest(case=name):
                row = rows[name]
                self.assertEqual(getattr(row.invocation, side + "_state"), "missing-case")
                self.assertIsNone(getattr(row.invocation, side))
                self.assertIsNone(row.invocation.delta)
                self.assertIsNone(row.iterations[0].delta)
        empty = rows["empty-child"]
        self.assertEqual(empty.invocation.child_state, "prefix")
        self.assertEqual(empty.invocation.child.total.instructions, 0)
        self.assertEqual(empty.iterations[0].child_state, "unobserved-iteration")
        self.assertIsNone(empty.invocation.delta)

    def test_no_inherited_fallback_or_constants_and_requires_public_entry(self):
        _, _, child, _ = example()
        for pc in (PARENT_POP_CALL, C_FORWARD_END + 2):  # parent-only site and constants
            with self.subTest(pc=pc), self.assertRaisesRegex(ProfileError, "not a scoped instruction start"):
                profile(child, Invocation([Span.step(PUBLIC_RX, 4), Span.step(pc, 2)], RESUME))
        with self.assertRaisesRegex(ProfileError, "not the public entry"):
            profile(child, Invocation([Span.step(W24_SOURCE, 4)], RESUME))
        bypass = w24_normal_layout(C_RET, C_RET, (), iteration_pcs=())
        with self.assertRaisesRegex(ProfileError, "did not visit required PC"):
            profile(bypass, Invocation([Span.step(PUBLIC_RX, 2)], RESUME, RESUME))

    def test_traced_stationary_helper_needs_code_extent(self):
        _, _, child, c = example(include_record=False)
        with self.assertRaisesRegex(ProfileError, "0x8400f386 not a scoped instruction start"):
            profile(child, c)


class SymbolExtentTests(unittest.TestCase):
    def test_use_symbol_bytes_not_containing_section(self):
        # Exercise the adapter without pyelftools, a linker, or a file fixture.
        elf, section = MagicMock(), MagicMock()
        elf.elfclass, elf.little_endian = 32, True
        elf.__getitem__.side_effect = {"e_machine": "EM_RISCV", "e_type": "ET_EXEC"}.__getitem__
        section.__getitem__.side_effect = {"sh_addr": W24_SOURCE - 2, "sh_size": 8,
                                          "sh_type": "SHT_PROGBITS", "sh_flags": 6}.__getitem__
        section.data.return_value = C_NOP + RET + b"\x1f\x00"
        symbol = {"st_info": {"type": "STT_FUNC"}, "st_shndx": 1, "st_size": 4, "st_value": W24_SOURCE}
        elf.get_section_by_name.return_value.get_symbol_by_name.return_value = [symbol]
        elf.get_section.return_value = section
        region = elf_function(elf, "test_outer", "outer", expected_pc=W24_SOURCE)
        self.assertEqual((region.start, region.end, region.code), (W24_SOURCE, W24_SOURCE + 4, RET))
        self.assertEqual(Layout(region.start, [region]).extents[0].static, Count(0, 1))
        with self.assertRaisesRegex(ProfileError, "not 0x"):
            elf_function(elf, "test_outer", "outer", expected_pc=W24_SOURCE + 2)
        symbol["st_size"] = 0
        with self.assertRaisesRegex(ProfileError, "invalid symbol extent"):
            elf_function(elf, "test_outer", "outer")


if __name__ == "__main__":
    unittest.main()
