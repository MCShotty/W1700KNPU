"""Two-ELF checks, with an optional read-only run on the reviewed host files."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import actual_layout as actual
import test_w25_layout as fixture
import w25_layout as layout


BODY = 0x84058C18
CONTROLS = {
    "child-file-pin", "retained-original-delta", "c-elf-raw-mismatch", "outside-section-delta",
    "reference-elf-parent-mismatch", "overlapping-extents", "wrong-continuation-alias", "source-hash",
}


class ReviewedFixture(fixture.Fixture):
    """Synthetic reviewed receipts and ELFs, not approximations of the real CODE."""

    def __init__(self):
        super().__init__(c_pc=BODY)
        self.parent = fixture.change(self.parent, layout.HOOK - 4,
                                     fixture.jal(layout.HOOK - 4, layout.NATIVE["native_acquire"], 1))
        self.parent = fixture.change(self.parent, layout.HOOK, b"\x83\xd6\xc1\x7e")
        self.parent_pin = fixture.sha(self.parent)
        self.parts = [
            (".return_hook", layout.HOOK, fixture.jal(layout.HOOK, layout.WINDOW, 0), 6),
            (".return_select", layout.WINDOW, fixture.NOP * 2 +
             fixture.jal(layout.WINDOW + 8, BODY, 1) + fixture.NOP * 3, 6),
            (".return_text", BODY, fixture.NOP * 19 + b"\x01\0", 6),
        ]
        self.syms = [
            ("w25_after_acquire", layout.HOOK, 4, 2, 1), ("w25_select", layout.WINDOW, 24, 2, 2),
            ("w25_put_owned", BODY, 78, 2, 3),
            ("w25_original_epilogue", layout.EPILOGUE, 0, 0, layout.ABS),
            ("w25_original_next", layout.HOOK + 4, 0, 0, layout.ABS),
        ]
        self.overlay()
        self.elf = fixture.linked_elf(self.parts, self.syms)
        original = fixture.read(self.parent, layout.PUBLIC, 128)
        self.ref_parts = [(".original_fixture", layout.PUBLIC, original, 6)]
        self.ref_syms = [("assembled_view", layout.PUBLIC, len(original), 2, 1)]
        self.ref_elf = self.make_reference()
        self.sources = {name: ("synthetic " + name + "\n").encode("ascii")
                        for name in ("return.S", "return.c", "return.ld")}
        self.files = dict(parent_code=self.parent, child_code=self.child, elf=self.elf, reference_elf=self.ref_elf)
        build = dict(parent_code=self.parent_pin, code=fixture.sha(self.child), elf=fixture.sha(self.elf),
                     public=layout.PUBLIC, acquire_link=layout.HOOK, native_epilogue=layout.EPILOGUE,
                     source={n: fixture.sha(b) for n, b in self.sources.items()},
                     sections={n: dict(pc=pc, bytes=len(b), sha256=fixture.sha(b))
                               for n, pc, b, _ in self.parts})
        self.pair = actual.manifest_bytes(dict(build=build, loader=dict(rows=dict(candidate=dict(copied=build["code"])))))
        self.review = dict(actual._REVIEWED_REFERENCE, pair=fixture.sha(self.pair), elf=fixture.sha(self.ref_elf),
                           original=fixture.sha(original), candidate=fixture.sha(fixture.read(self.child, layout.PUBLIC, 128)),
                           linker=fixture.sha(b"synthetic reference linker"), source=fixture.sha(b"synthetic reference assembly"))
        self.receipt = actual.manifest_bytes(self.review)

    def make_reference(self, extra=()):
        # A different entry and section/symbol namespace from the implementation.
        return fixture.set_word(fixture.linked_elf(self.ref_parts, self.ref_syms, extra), 24, layout.PUBLIC)

    def reviewed(self, *, pair=None, receipt=None):
        return actual.reviewed_manifest(self.pair if pair is None else pair,
                                        self.receipt if receipt is None else receipt,
                                        self.parent, self.elf, self.ref_elf)

    def write_inputs(self, root):
        paths = {"W25_ROOT": str(root), "W25_HERE": str(root)}
        (root / "PAIR.json").write_bytes(self.pair)
        (root / "REFERENCE.json").write_bytes(self.receipt)
        for name, env in actual._FILE_ENV.items():
            path = root / name
            path.write_bytes(self.files[name])
            paths[env] = str(path)
        directory = root / "firmware" / "npu" / "id-return"
        directory.mkdir(parents=True)
        for name, data in self.sources.items():
            (directory / name).write_bytes(data)
        return paths


class Checks:
    def assert_accounting(self, report):
        totals, reference = report["totals"], report["reference"]
        self.assertEqual(totals["changed_entry_bytes"], 4)
        self.assertEqual(report["sections"]["entry"]["different_bytes"], 4)
        self.assertEqual(totals["selector_glue_bytes"], 24)
        self.assertEqual(totals["new_executable_c_bytes"], 78)
        self.assertEqual(totals["w25_footprint_bytes"], 106)
        self.assertEqual((totals["original_assembled_bytes"], totals["retained_original_bytes"]), (128, 124))
        self.assertEqual((reference["bytes"], reference["replaced_bytes"], reference["net_bytes"]), (128, 4, 124))
        self.assertEqual([(r["pc"], r["end"]) for r in reference["stationary"]],
                         [(layout.PUBLIC, layout.HOOK), (layout.HOOK + 4, layout.PUBLIC + 128)])
        self.assertEqual(totals["w25_plus_retained_original_bytes"], 230)
        self.assertEqual(totals["unique_stationary_bytes"], 514 + 124)
        self.assertEqual(totals["unique_accounted_bytes"], 514 + 230)
        self.assertNotIn((reference["pc"], reference["end"]),
                         {(r["pc"], r["end"]) for r in report["sections"].values()})
        by_pc = {call["pc"]: call for call in report["calls"]}
        selector_call = by_pc[0x84058C08]
        self.assertEqual((selector_call["owner"], selector_call["bytes"], selector_call["link"], selector_call["target"]),
                         ("selector", 4, 0x84058C0C, BODY))
        self.assertEqual(by_pc[layout.HOOK - 4]["link"], layout.HOOK)
        self.assertEqual({a["name"]: a["pc"] for a in report["aliases"]},
                         {"w25_original_next": layout.HOOK + 4, "w25_original_epilogue": layout.EPILOGUE})
        self.assertTrue(all(r["additional_implementation_bytes"] == 0 for r in report["calls"] + report["aliases"]))
        self.assertEqual(set(report["negative_controls"]), CONTROLS)
        self.assertIs(report["physical"], False)


class ReviewedLayoutTests(Checks, unittest.TestCase):
    def setUp(self):
        self.f = ReviewedFixture()
        for p in (self.f.synthetic_pins(), patch.object(actual, "_REVIEWED_REFERENCE", self.f.review)):
            p.start()
            self.addCleanup(p.stop)

    def test_path_adapter_and_redigested_controls(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            with patch.dict(os.environ, self.f.write_inputs(root)):
                result = actual.actual_inputs()
                self.assert_accounting(result)
                self.assertEqual(result["raw_base"], fixture.BASE)
                self.assertEqual(result["reference"]["section"], ".original_fixture")
                self.assertEqual(result["files"], {n: fixture.sha(b) for n, b in self.f.files.items()})
                self.assertEqual(result["sources"], {n: fixture.sha(b) for n, b in self.f.sources.items()})
                (root / "firmware" / "npu" / "id-return" / "return.S").write_bytes(b"different source")
                with self.assertRaisesRegex(layout.LayoutError, "SHA-256 mismatch: source return.S"):
                    actual.actual_inputs()

    def test_receipts_are_not_new_pins(self):
        with self.assertRaisesRegex(layout.LayoutError, "SHA-256 mismatch: W25 PAIR.json"):
            self.f.reviewed(pair=self.f.pair + b"\n")
        with self.assertRaisesRegex(layout.LayoutError, "unreviewed REFERENCE.json"):
            self.f.reviewed(receipt=actual.manifest_bytes(dict(self.f.review, bytes=126)))
        with self.assertRaisesRegex(layout.LayoutError, "duplicate JSON key"):
            self.f.reviewed(receipt=b'{"address": 1, "address": 2}')

    def test_reference_required_and_pinned(self):
        m = self.f.reviewed()
        self.assertEqual(m["reference"]["elf_entry"], layout.PUBLIC)
        files = dict(self.f.files)
        files.pop("reference_elf")
        with self.assertRaisesRegex(layout.LayoutError, "reference ELF required"):
            actual._verify(m, files, self.f.sources)
        with self.assertRaisesRegex(layout.LayoutError, "SHA-256 mismatch: reference_elf"):
            actual._verify(m, dict(self.f.files, reference_elf=self.f.ref_elf[:-1]), self.f.sources)

    def test_reference_exact_inventory_and_bounds(self):
        m = self.f.reviewed()
        ref = self.f.ref_elf
        body_offset = layout.Elf32(ref).sections[".original_fixture"].offset
        for data, reason in (
            (self.f.make_reference([(".extra", 0, b"", 6)]), "unexpected ELF section set"),
            (self.f.make_reference([(".extra", 0, fixture.NOP, 0)]), "unexpected ELF section set"),
            (fixture.set_word(ref, fixture.section_field(ref, 1, 5), 126), "permissions or exact range"),
            (fixture.set_word(ref, fixture.section_field(ref, 2, 4), body_offset), "overlap: ELF file ranges"),
        ):
            with self.subTest(reason=reason):
                resealed = dict(m, files=dict(m["files"], reference_elf=fixture.sha(data)))
                with self.assertRaisesRegex(layout.LayoutError, reason):
                    actual._verify(resealed, dict(self.f.files, reference_elf=data), self.f.sources)

    def test_reference_empty_text_is_not_another_payload(self):
        m = self.f.reviewed()
        metadata = m["reference"]["metadata"] + [".text"]
        for body in (b"", fixture.NOP):
            with self.subTest(size=len(body)):
                data = self.f.make_reference([(".text", layout.PUBLIC + 128, body, 6)])
                resealed = dict(m, files=dict(m["files"], reference_elf=fixture.sha(data)),
                                reference=dict(m["reference"], metadata=metadata))
                files = dict(self.f.files, reference_elf=data)
                if body:
                    with self.assertRaisesRegex(layout.LayoutError, "unexpected allocated or executable section: .text"):
                        actual._verify(resealed, files, self.f.sources)
                else:
                    result = actual._verify(resealed, files, self.f.sources)
                    self.assertEqual(result["reference_elf"]["retained_bytes"], 124)
                    self.assertEqual(result["totals"]["unique_accounted_bytes"], 744)

    def test_candidate_frame_hash_and_second_stationary_view(self):
        m = self.f.reviewed()
        unpinned = dict(m, reference=dict(m["reference"], child_sha256="0" * 64))
        with self.assertRaisesRegex(layout.LayoutError, "SHA-256 mismatch: candidate public frame"):
            actual._verify(unpinned, self.f.files, self.f.sources)
        pc = layout.HOOK + 4
        m["references"] = [dict(layer="overlapping_view", functions=[
            fixture.row("native_continuation_view", pc, fixture.read(self.f.parent, pc, 8))])]
        report = actual._verify(m, self.f.files, self.f.sources)
        self.assertEqual(report["reference_elf"]["net_bytes"], 124)
        self.assertEqual(report["references"][-1]["overlap_bytes"], 8)
        self.assertEqual(report["references"][-1]["net_bytes"], 0)
        self.assertEqual(report["totals"]["unique_accounted_bytes"], 744)


@unittest.skipUnless(os.environ.get("W25_ACTUAL") == "1", "set W25_ACTUAL=1 in the offline host sandbox")
class ActualInputTests(Checks, unittest.TestCase):
    def test_reviewed_files(self):
        result = actual.actual_inputs()
        self.assert_accounting(result)
        self.assertEqual(result["files"]["parent_code"], layout.W24_CODE_SHA256)
        self.assertEqual(result["files"]["child_code"], "f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1")
        self.assertEqual(result["files"]["elf"], "5e5a29da68bc5955e0d8c1d07fdde01d994bd4ac50030935f2d587ad537bdaa0")
        self.assertEqual(result["files"]["reference_elf"], actual._REVIEWED_REFERENCE["elf"])
        self.assertEqual(result["reference"]["parent_sha256"], actual._REVIEWED_REFERENCE["original"])
        self.assertEqual(result["reference"]["child_sha256"], actual._REVIEWED_REFERENCE["candidate"])
        self.assertEqual(set(result["sources"]), {"return.S", "return.c", "return.ld"})
        json.dumps(result)


if __name__ == "__main__":
    unittest.main()
