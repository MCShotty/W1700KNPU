"""Run the host's real static check and controls on in-memory copies of its data."""

from copy import deepcopy
import hashlib
import json
import os
import unittest
from unittest.mock import patch

import actual


def digest(data):
    return hashlib.sha256(data).hexdigest()


def flip(image, pc):
    off = pc - 0x84000000
    return image[:off] + bytes([image[off] ^ 1]) + image[off + 1:]


class ActualOwnershipTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = actual._load()  # no synthetic fallback or missing-input skip

    def verify(self, **updates):
        return actual._verify(**dict(self.inputs, **updates))

    def test_check_runs_on_measured_evidence(self):
        report = actual.check()
        self.assertTrue(report)
        self.assertEqual(json.loads(json.dumps(report, allow_nan=False)), report)
        self.assertEqual((report["owner_count"], report["earlier_section_count"],
                          report["intact_earlier_section_count"]), (6, 28, 27))
        for owner, receipt in self.inputs["owners"].items():
            expected = {name: {k: row[k] for k in ("pc", "bytes", "sha256")}
                        for name, row in receipt["build"]["sections"].items()
                        if (owner, name) != (actual.W28, ".setup_builder")}
            self.assertEqual(report["preserved_sections"][owner], expected)
        b = report["w28_setup_builder_supersession"]
        self.assertEqual((b["pc"], b["bytes"], b["changed"], b["unchanged_outside"]), (0x84004E76, 212, 8, 204))
        images = self.inputs["images"]
        before, after = [images[r][0x4E76:0x4E76 + 212] for r in ("w30", "w31")]
        self.assertEqual([i for i, (a, b) in enumerate(zip(before, after)) if a != b],
                         [148, 149, 150, 151, 160, 161, 162, 163])
        self.assertEqual((b["before"], b["after"]), (digest(before), digest(after)))
        self.assertEqual([(r["pc"], r["bytes"], r["target"], r["link_register"]) for r in b["spans"]],
                         [(0x84004F0A, 4, 0x8405D000, 0), (0x84004F16, 4, 0x8405D000, 0)])
        self.assertEqual(report["different_code_bytes"], 54)
        self.assertEqual(set(report["w31_sections"]), {".rw_first", ".rw_retry", ".rw_route", ".rw_text"})
        self.assertNotEqual(report["elf_sha256"]["canonical"], report["elf_sha256"]["independent"])
        self.assertEqual(report["loader"]["repeat_copied_sha256"], digest(images["repeat"]))
        self.assertEqual(report["code_sha256"]["repeat"], report["code_sha256"]["w31"])
        self.assertEqual(set(report["rx"]), {"w30", "w31", "shipping", "repeat"})
        for role, rx in report["rx"].items():
            body = images[role][0x5402C:0x5403C]
            self.assertEqual((rx["entry"], rx["first_fence"], rx["owner_store"], rx["second_fence"]),
                             (0x8405402C, 0x8405402E, 0x84054032, 0x84054034))
            self.assertEqual((rx["body_bytes"], rx["body_sha256"], rx["slice_sha256"]),
                             (16, digest(body), digest(body[2:12])))
            self.assertEqual(rx["hook"]["target"], rx["entry"])
        self.assertEqual((report["production"]["components"], report["production"]["linked_tests"]), (23, 25))
        self.assertIs(report["physical"], False)
        self.assertIs(report["production_selected"], False)

    def test_rehashed_owner_geometry_cannot_hide_a_changed_byte(self):
        for shift, field in ((2, "pc"), (0, "bytes")):
            with self.subTest(field=field):
                owners, ordering = deepcopy(self.inputs["owners"]), deepcopy(self.inputs["ordering"])
                row = owners[actual.W30]["build"]["sections"][".sc_force"]
                pc, size = row["pc"], row["bytes"]
                changed_pc = pc if shift else pc + size - 1
                images = dict(self.inputs["images"], w31=flip(self.inputs["images"]["w31"], changed_pc))
                start, n = pc + shift - actual.BASE, size - 2
                before, after = [images[k][start:start + n] for k in ("w30", "w31")]
                self.assertEqual(before, after)  # both forged cohort hashes would pass for this subrange
                row.update(pc=pc + shift, bytes=n, sha256=digest(before))
                for role in ("parent", "child"):
                    ordering["cohorts"][role]["prior_sections"][actual.W30][".sc_force"] = row["sha256"]
                with self.assertRaisesRegex(actual.VerificationError, rf"\[\.sc_force\]\.{field} mismatch"):
                    self.verify(images=images, owners=owners, ordering=ordering)

    def test_dropping_the_same_owner_from_every_receipt_does_not_remove_coverage(self):
        owners, ordering = dict(self.inputs["owners"]), deepcopy(self.inputs["ordering"])
        del owners[actual.W30]
        for role in ("parent", "child"):
            del ordering["cohorts"][role]["prior_sections"][actual.W30]
        with self.assertRaisesRegex(actual.VerificationError, "ancestor PAIRs coverage mismatch"):
            self.verify(owners=owners, ordering=ordering)

    def test_rehashed_supersession_cannot_authorize_a_ninth_byte(self):
        pair, order, source = [deepcopy(self.inputs[k]) for k in ("pair", "ordering", "source")]
        pc = 0x84004E76 + 211
        child = flip(self.inputs["images"]["w31"], pc)
        forged_hash = digest(child[0x4E76:0x4E76 + 212])
        for book in (pair["build"], order, source):
            book["superseded"].update(after=forged_hash, sites=[0x84004F0A, 0x84004F16, pc],
                                     changed=9, unchanged_outside=203)
        order["cohorts"]["child"]["prior_sections"][actual.W28][".setup_builder"] = forged_hash
        with self.assertRaisesRegex(actual.VerificationError, "W28 builder differs outside the two exact"):
            self.verify(images=dict(self.inputs["images"], w31=child), pair=pair, ordering=order, source=source)

    def test_reconciled_but_false_supersession_sites_are_rejected(self):
        pair, order, source = [deepcopy(self.inputs[k]) for k in ("pair", "ordering", "source")]
        for book in (pair["build"], order, source):
            book["superseded"]["sites"][0] += 2
        with self.assertRaisesRegex(actual.VerificationError, r"PAIR.build.superseded.sites mismatch"):
            self.verify(pair=pair, ordering=order, source=source)

    def test_cannot_use_the_historic_builder_hash_on_the_child(self):
        ordering = deepcopy(self.inputs["ordering"])
        cohorts = ordering["cohorts"]
        cohorts["child"]["prior_sections"][actual.W28][".setup_builder"] = (
            cohorts["parent"]["prior_sections"][actual.W28][".setup_builder"])
        with self.assertRaisesRegex(actual.VerificationError, r"ORDERING child digest mismatch: .*\.setup_builder"):
            self.verify(ordering=ordering)

    def test_both_hook_targets_and_links_are_checked_from_code(self):
        images = self.inputs["images"]
        for pc in (0x84004F0A, 0x84004F16):
            for bit in (7, 21):  # rd or JAL immediate; leaves all eight bytes different from the parent
                with self.subTest(pc=hex(pc), bit=bit):
                    off, child = pc - actual.BASE, images["w31"]
                    word = int.from_bytes(child[off:off + 4], "little") ^ (1 << bit)
                    wrong = child[:off] + word.to_bytes(4, "little") + child[off + 4:]
                    with self.assertRaisesRegex(actual.VerificationError, rf"W31 hook at {pc:#x} is not JAL x0"):
                        self.verify(images=dict(images, w31=wrong))

    def test_rx_digest_covers_both_ends_outside_the_ordered_slice(self):
        for off in (0, 15):
            with self.subTest(off=off):
                images = self.inputs["images"]
                wrong = flip(images["shipping"], 0x8405402C + off)
                self.assertEqual(wrong[0x5402E:0x54038], images["shipping"][0x5402E:0x54038])
                with self.assertRaisesRegex(actual.VerificationError, "shipping RX 16-byte body digest mismatch"):
                    self.verify(images=dict(images, shipping=wrong))

    def test_missing_aliased_and_wrong_repeat_are_not_accepted(self):
        with patch.dict(os.environ):
            del os.environ["W31_REPEAT_CODE"]
            with self.assertRaisesRegex(actual.VerificationError, "missing W31_REPEAT_CODE"):
                actual.check()
        with patch.dict(os.environ, {"W31_REPEAT_CODE": os.environ["W31_CHILD_CODE"]}):
            with self.assertRaisesRegex(actual.VerificationError, "W31_REPEAT_CODE must be a separate file"):
                actual.check()
        images = self.inputs["images"]
        with self.assertRaisesRegex(actual.VerificationError, "W31_REPEAT_CODE bytes differ"):
            self.verify(images=dict(images, repeat=flip(images["repeat"], 0x84000000)))

    def test_repeat_receipt_is_bound_to_the_separate_file(self):
        pair = deepcopy(self.inputs["pair"])
        pair["loader"]["rows"]["repeated"]["copied"] = digest(self.inputs["images"]["shipping"])
        with self.assertRaisesRegex(actual.VerificationError, r"repeat loader row repeated.copied mismatch"):
            self.verify(pair=pair)

    def test_original_elf_roles_are_not_interchangeable(self):
        elfs = self.inputs["elfs"]
        swapped = dict(elfs, canonical=elfs["independent"], independent=elfs["canonical"])
        with self.assertRaisesRegex(actual.VerificationError, "canonical ELF file SHA-256 mismatch"):
            self.verify(elfs=swapped)

    def test_production_component_and_linked_test_counts_are_checked(self):
        for field, wrong in (("components", 24), ("linked_tests", 26)):
            with self.subTest(field=field):
                with self.assertRaisesRegex(actual.VerificationError, rf"W30 PRODUCTION\.{field} mismatch"):
                    self.verify(production=dict(self.inputs["production"], **{field: wrong}))


if __name__ == "__main__":
    unittest.main()
