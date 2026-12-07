"""Synthetic reduced metadata only; no receipt format, device, or traffic fixtures."""
import json
import unittest
from dataclasses import replace

from inventory import (
    Accesses, Alignment, Catalogue, Code, EvidenceError, Execution, Function,
    PCSet, Reference, Scope, Slice, Span, check_inventory,
)

ORIGINAL = Code("original-image", "test-cpu-flat")
OTHER = Code("another-image", ORIGINAL.space)
WINDOW = Scope(ORIGINAL, "generation-one", "ordinary-prefix", True)
OTHER_WINDOW = replace(WINDOW, code=OTHER)
FUNCTIONS = (
    Function(0x160, "not visited", (Span(0x160, 0x166),), True),
    Function(0x108, "same display name", (Span(0x108, 0x110),), True),
    Function(0x100, "same display name", (Span(0x120, 0x126), Span(0x100, 0x108)), True),
    Function(0x140, "site only", (Span(0x140, 0x148),), True),
)
CATALOGUES = {
    "ba": Catalogue((Reference(0x160), Reference(0x100, 0x102),
                     Reference(0x108, 0x108), Reference(0x100, 0x102)), True),
    "pkt": Catalogue((Reference(0x100, 0x120), Reference(0x160)), True),
    "txcheck": Catalogue((), True),
    "txpkt": Catalogue((Reference(0x140, 0x140),), True),
}


def report(execution=None, accesses=None, alignment=None, *,
           functions=FUNCTIONS, catalogues=CATALOGUES):
    return check_inventory(original=ORIGINAL, functions=functions, catalogues=catalogues,
                           execution=execution, accesses=accesses, alignment=alignment)


def members(field, tag):
    group = field["sets"][tag]
    return None if group is None else group["entries"]


class InventoryTests(unittest.TestCase):
    def test_references_execution_and_actual_access_are_separate(self):
        execution = Execution(WINDOW, PCSet((0x126, 0x140, 0x102, 0x104, 0x108,
                                             0x122, 0x110, 0x102), True))
        watched = Accesses(WINDOW, {
            ("ba", "read"): PCSet((0x126, 0x104, 0x104), True),
            ("ba", "write"): PCSet((0x122,), True),
            ("pkt", "read"): PCSet((0x122,), True),
            ("txpkt", "read"): PCSet((), True),
            ("txpkt", "write"): PCSet((), True),
            ("txcheck", "write"): PCSet((0x140,), True),
        })
        result = report(execution, watched)
        ba, pkt, txcheck, txpkt = (result["fields"][f]
                                  for f in ("ba", "pkt", "txcheck", "txpkt"))
        self.assertEqual(members(ba, "reference"), [0x100, 0x108, 0x160])
        self.assertEqual(ba["references"][0],
                         dict(entry=0x100, site_pcs=[0x102], observed_site_pcs=[0x102]))
        self.assertEqual(ba["references"][1]["observed_site_pcs"], [0x108])
        self.assertEqual(members(ba, "executed"), [0x100, 0x108])
        self.assertEqual(members(ba, "read"), [0x100])
        self.assertEqual(members(ba, "write"), [0x100])
        self.assertEqual(members(ba, "unexecuted"), [0x160])
        self.assertEqual(ba["actual"]["read"], dict(
            coverage="complete", distinct_pc_count=2,
            by_function=[dict(entry=0x100, pcs=[0x104])], unmapped_pcs=[0x126]))
        self.assertEqual(result["execution"]["distinct_pc_count"], 7)
        self.assertEqual(result["execution"]["unmapped_pc_count"], 2)

        # A non-site PC in a function's second range can be an actual access.
        self.assertEqual(pkt["references"][0]["observed_site_pcs"], [])
        self.assertEqual(members(pkt, "read"), [0x100])
        self.assertIsNone(members(pkt, "write"))
        # A visit to the site itself proves neither kind of access.
        self.assertEqual(txpkt["references"][0]["observed_site_pcs"], [0x140])
        self.assertEqual(members(txpkt, "executed"), [0x140])
        self.assertEqual(members(txpkt, "read_or_write"), [])
        self.assertEqual(txpkt["actual"]["read"]["distinct_pc_count"], 0)
        # An access from a known body need not be a listed reference for that field.
        self.assertEqual(members(txcheck, "write"), [])
        self.assertEqual(txcheck["actual"]["write"]["by_function"],
                         [dict(entry=0x140, pcs=[0x140])])

        for tag, memberships, unique in (("reference", 6, 4), ("executed", 4, 3),
                                          ("read", 2, 1), ("write", 1, 1),
                                          ("read_or_write", 2, 1), ("unexecuted", 2, 1)):
            with self.subTest(tag=tag):
                total = result["totals"][tag]
                self.assertEqual(total["known_field_memberships"], memberships)
                self.assertEqual(total["known_unique_functions"], unique)
        self.assertEqual(json.loads(json.dumps(result)), result)

    def test_missing_and_partial_evidence_remain_distinct(self):
        catalogues = {"ba": replace(CATALOGUES["ba"], complete=False),
                      "txcheck": CATALOGUES["txcheck"]}
        watched = Accesses(WINDOW, {
            ("ba", "read"): PCSet((0x104,), True),
            ("ba", "write"): PCSet((), True),
            ("txpkt", "read"): PCSet((0x140,)),
        })
        for trace, coverage, count in ((None, "missing", None),
                                       (Execution(WINDOW, PCSet(())), "partial", 0)):
            with self.subTest(coverage=coverage):
                result = report(trace, watched, catalogues=catalogues)
                self.assertEqual(result["execution"]["coverage"], coverage)
                self.assertEqual(result["execution"]["distinct_pc_count"], count)
                self.assertEqual(result["functions"][0]["witness"], dict(
                    pc=0x104, original_pc=0x104, in_execution=False, in_access=True))
                ba = result["fields"]["ba"]
                self.assertEqual(ba["catalogue_coverage"], "partial")
                self.assertEqual(members(ba, "executed"), [0x100])
                self.assertEqual(members(ba, "unexecuted"), [])
                self.assertEqual(members(ba, "unknown_execution"), [0x108, 0x160])
                txpkt = result["fields"]["txpkt"]
                self.assertIsNone(txpkt["references"])
                self.assertIsNone(members(txpkt, "read"))
                self.assertEqual(txpkt["actual"]["read"]["coverage"], "partial")
                self.assertEqual(txpkt["actual"]["read"]["by_function"],
                                 [dict(entry=0x140, pcs=[0x140])])
                txcheck = result["fields"]["txcheck"]
                self.assertEqual(txcheck["catalogue_coverage"], "complete")
                self.assertEqual(members(txcheck, "reference"), [])
                self.assertIsNone(txcheck["actual"]["read"]["distinct_pc_count"])

    def test_negative_needs_a_complete_body_and_complete_instruction_coverage(self):
        functions = (FUNCTIONS[0], replace(FUNCTIONS[1], body_complete=False))
        catalogues = {"ba": Catalogue((Reference(0x160), Reference(0x108)), True)}
        static = report(functions=functions, catalogues=catalogues)
        self.assertIsNone(static["scope"])
        self.assertEqual(members(static["fields"]["ba"], "unknown_execution"), [0x108, 0x160])
        captured_empty = report(Execution(WINDOW, PCSet((), True)),
                                functions=functions, catalogues=catalogues)
        self.assertEqual(captured_empty["execution"]["distinct_pc_count"], 0)
        ba = captured_empty["fields"]["ba"]
        self.assertEqual(members(ba, "unexecuted"), [0x160])
        self.assertEqual(members(ba, "unknown_execution"), [0x108])
        self.assertIsNone(members(ba, "read"))

    def test_cross_image_correspondence_accounts_for_gaps(self):
        trace = Execution(OTHER_WINDOW, PCSet((0x100, 0x202, 0x204), True))
        watched = Accesses(OTHER_WINDOW, {("ba", "read"): PCSet((0x100, 0x202, 0x204), True)})
        without = report(trace, watched)
        self.assertEqual(without["alignment"], "missing")
        ba = without["fields"]["ba"]
        self.assertEqual(members(ba, "unknown_execution"), [0x100, 0x108, 0x160])
        self.assertEqual(ba["actual"]["read"]["unmapped_pcs"], [0x100, 0x202, 0x204])

        with_evidence = report(trace, watched, Alignment(ORIGINAL, OTHER, (
            Slice(0x100, Span(0x100, 0x104), 0x200),
            Slice(0x108, Span(0x108, 0x10C), 0x210),
            Slice(0x108, Span(0x10C, 0x110), 0x228),
            Slice(0x160, Span(0x160, 0x162), 0x240),
        )))
        self.assertEqual(with_evidence["alignment"], "explicit")
        ba = with_evidence["fields"]["ba"]
        self.assertEqual(members(ba, "read"), [0x100])
        self.assertEqual(members(ba, "executed"), [0x100])
        self.assertEqual(members(ba, "unexecuted"), [0x108])
        self.assertEqual(members(ba, "unknown_execution"), [0x160])
        self.assertEqual(ba["references"][0]["observed_site_pcs"], [0x102])
        self.assertEqual(ba["actual"]["read"]["unmapped_pcs"], [0x100, 0x204])
        self.assertEqual(with_evidence["functions"][0]["witness"]["pc"], 0x202)
        self.assertFalse(with_evidence["functions"][0]["all_listed_bytes_mapped"])

    def test_conflicting_scope_and_pc_sources_are_rejected(self):
        trace = Execution(WINDOW, PCSet((0x102,), True))
        for other in (replace(WINDOW, generation="generation-two"),
                      replace(WINDOW, window="another-window"), OTHER_WINDOW):
            with self.subTest(scope=other), self.assertRaisesRegex(EvidenceError, "scope mismatch"):
                report(trace, Accesses(other, {}))
        with self.assertRaisesRegex(EvidenceError, "ordinary scope"):
            report(Execution(replace(WINDOW, ordinary=False), PCSet((0x102,), True)))
        with self.assertRaisesRegex(EvidenceError, "PC space mismatch"):
            report(Execution(replace(WINDOW, code=Code(ORIGINAL.image, "another-cpu")), PCSet(())))
        # Contradiction even for a PC outside any supplied body.
        with self.assertRaisesRegex(EvidenceError, "absent from complete execution"):
            report(trace, Accesses(WINDOW, {("ba", "write"): PCSet((0x126,))}))

    def test_geometry_checks_owners_and_alignment(self):
        with self.assertRaisesRegex(EvidenceError, "overlapping original function"):
            report(functions=FUNCTIONS + (Function(0x104, "overlap", (Span(0x104, 0x108),)),))
        for site in (0x108, 0x110, 0x126):
            with self.subTest(site=site), self.assertRaisesRegex(EvidenceError, "site outside"):
                report(catalogues={"ba": Catalogue((Reference(0x100, site),))})
        trace = Execution(OTHER_WINDOW, PCSet((), True))
        with self.assertRaisesRegex(EvidenceError, "alignment image or space mismatch"):
            report(trace, alignment=Alignment(ORIGINAL, ORIGINAL, ()))
        with self.assertRaisesRegex(EvidenceError, "overlapping alignment runtime"):
            report(trace, alignment=Alignment(ORIGINAL, OTHER, (
                Slice(0x100, Span(0x100, 0x104), 0x200),
                Slice(0x108, Span(0x108, 0x10C), 0x202),
            )))
        with self.assertRaisesRegex(EvidenceError, "overlapping alignment source"):
            report(trace, alignment=Alignment(ORIGINAL, OTHER, (
                Slice(0x100, Span(0x100, 0x104), 0x200),
                Slice(0x100, Span(0x102, 0x108), 0x210),
            )))


if __name__ == "__main__":
    unittest.main()
