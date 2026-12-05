"""Role 11 qualification against the host's read-only W28 evidence (s1)."""
import json
import os
import unittest
from dataclasses import replace

import actual as a


def flipped(raw, offset):
    # Test a local immutable copy. Never write an input file or run a guest.
    return raw[:offset] + bytes((raw[offset] ^ 1,)) + raw[offset + 1:]


class TestActual(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dirs, cls.root, cls.pairs, cls.order, cls.production, cls.lock = a._receipts()
        cls.snapshots, cls.paths = a._snapshots()

    def test_real_qualification(self):
        report = a.check()
        self.assertLess(len(json.dumps(report).encode("utf-8")), 12 * 1024)
        self.assertFalse(report["physical"])
        self.assertFalse(report["production_selected"])
        self.assertEqual(report["source_lock_sha256"], a.LOCK_SHA)
        self.assertEqual(report["firmware_manifest"]["sha256"], a.MANIFEST_SHA)
        self.assertEqual(report["images"]["child"]["copied_code"], a.CODE_SHA)
        self.assertEqual(report["images"]["parent"]["copied_code"],
                         "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71")
        self.assertEqual(report["images"]["parent"]["runtime_data"],
                         "3686981540f71074b58d96354a16b319b86817b4e57fabd193cc05d9f541ebf6")
        self.assertEqual(report["rx_ordering"]["pcs"], [0x8405402E, 0x84054032, 0x84054034])
        self.assertEqual(report["rx_ordering"]["bytes"], 10)
        inherited = report["inherited_sections"]
        self.assertEqual({version: len(names) for version, names in inherited.items()},
                         {"W25": 3, "W26": 6, "W27": 3})
        self.assertIn(".hook_reset", inherited["W26"])
        self.assertEqual({name: row["bytes"] for name, row in report["setup_sections"].items()},
                         {".setup_leaf": 66, ".setup_builder": 212, ".setup_routes": 952, ".setup_text": 82})
        self.assertEqual((report["different_code_bytes"], report["stationary_changed"],
                          report["emitted_changed"]), (998, 24, 974))
        self.assertEqual(report["packets"]["component"], "packets")
        self.assertEqual(set(report["elf_sections_byte_verified"]), {
            side for side, key in (("selected", "W28_REFERENCE_ELF"), ("parent", "W28_PARENT_ELF"),
                                   ("child", "W28_ELF")) if key in os.environ
        })

    def test_cross_generation_data_refused(self):
        identities = a._identities(self.pairs, self.order, self.production)
        child, parent = self.snapshots["child"], self.snapshots["parent"]
        for field, label in (("raw_data", "raw DATA"), ("runtime_data", "runtime DATA")):
            with self.subTest(field=field):
                mixed = replace(child, **{field: getattr(parent, field)})
                with self.assertRaisesRegex(a.VerificationError, f"^child {label}: SHA-256 mismatch$"):
                    a._verify_snapshot("child", mixed, identities["child"])

    def test_inherited_sections_are_checked_independently_of_whole_code_pin(self):
        parent, child = self.snapshots["parent"].code, self.snapshots["child"].code
        for version, name in (("W25", ".return_text"), ("W26", ".hook_reset"), ("W27", ".put_select")):
            section = self.pairs[version]["build"]["sections"][name]
            modified = flipped(child, section["pc"] + section["bytes"] - 1 - a.p.BASE)
            with self.subTest(version=version, section=name):
                with self.assertRaisesRegex(a.VerificationError, f"child {version} {name}: SHA-256"):
                    a._verify_inherited(self.pairs, parent, modified)

    def test_delta_just_outside_full_stationary_section_refused(self):
        sections = self.pairs["W28"]["build"]["sections"]
        leaf = sections[".setup_leaf"]
        pc = leaf["pc"] + leaf["bytes"]
        parent, child = self.snapshots["parent"].code, self.snapshots["child"].code
        with self.assertRaisesRegex(a.VerificationError, f"unexpected W28 CODE delta at {pc:#010x}"):
            a._changes(parent, flipped(child, pc - a.p.BASE), sections)

    def test_packet_check_does_not_claim_unmapped_bytes_and_refuses_a_mapped_diff(self):
        manifest = a._manifest(self.dirs, self.root / "firmware", self.paths)
        report = a._packet_receipt("packets", self.lock, manifest, self.snapshots)
        if not report["extents"]:
            self.assertTrue(all(value is None for value in report["w28_delta_overlap"].values()))
        tested = set()
        for extent in report["extents"]:
            for field, span in extent["views"].items():
                if span == "unmapped":
                    self.assertIsNone(report["w28_delta_overlap"][field])
                if not isinstance(span, dict) or field in tested:
                    continue
                tested.add(field)
                self.assertGreater(span["bytes_equal"], 0)
                child = self.snapshots["child"]
                modified = replace(child, **{field: flipped(getattr(child, field), span["offset"])})
                with self.subTest(view=field):
                    with self.assertRaisesRegex(a.VerificationError, f"packets: W28 {field} delta"):
                        a._packet_receipt("packets", self.lock, manifest, dict(self.snapshots, child=modified))


if __name__ == "__main__":
    unittest.main()
