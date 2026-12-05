"""Assigned-artifact tests: python -B -m unittest -v test_inherit.

The positive test requires the actual local W30 evidence; missing inputs are
errors, not skips. Negatives change in-memory copies of metadata only. They
reuse the same read-only CODE and never create or execute a runtime case.
"""
from copy import deepcopy
from dataclasses import replace
import json
import unittest

from inherit import InheritanceError, W29_OWNER, check, load_inputs, verify


class InheritanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = load_inputs()

    def test_real_fixed_images_and_reproducible_check(self):
        first = verify(self.inputs)
        # check() rereads the predecessor maps and all three images, then
        # remeasures. This is not a claim of a second firmware run.
        second = check()
        self.assertEqual(first, second)
        json.dumps(second, allow_nan=False)
        self.assertEqual(set(first["image_sha256"]), {"child", "parent", "selected"})
        self.assertEqual(len(set(first["image_sha256"].values())), 3)
        self.assertEqual(first["shipping_code_sha256"], first["image_sha256"]["selected"])
        self.assertEqual(first["repeat"]["recorded_code_sha256"], first["image_sha256"]["child"])
        self.assertEqual((first["rx"]["body_bytes"], first["rx"]["hook_bytes"],
                          first["rx"]["slice_bytes"]), (16, 4, 10))
        islands = first["inherited_islands"]
        self.assertEqual({owner: len(sections) for owner, sections in islands.items()}, {
            "2026-12-05-npu-id-return": 3,
            "2026-12-05-npu-pool-init": 6,
            "2026-12-05-npu-secondary-return": 3,
            "2026-12-05-npu-pool-setup": 4,
            W29_OWNER: 8,
        })
        self.assertEqual(set(islands[W29_OWNER]), {
            ".cb_ba", ".cb_band0", ".cb_force", ".cb_pkt", ".cb_routes",
            ".cb_text", ".cb_txcheck", ".cb_txpkt",
        })
        txcheck = islands[W29_OWNER][".cb_txcheck"]
        self.assertEqual((txcheck["pc"], txcheck["bytes"]), (2214656900, 48))

    def test_inner_slice_hash_cannot_substitute_for_complete_body(self):
        ordering = deepcopy(self.inputs.ordering)
        child = ordering["cohorts"]["child"]
        child["ordered_body"] = child["ordered_slice"]
        with self.assertRaisesRegex(InheritanceError, r"child\.ordered_body"):
            verify(replace(self.inputs, ordering=ordering))

    def test_both_metadata_maps_can_agree_and_still_have_wrong_owner(self):
        ordering = deepcopy(self.inputs.ordering)
        for role in ("parent", "child"):
            sections = ordering["cohorts"][role]["prior_sections"]
            digest = sections[W29_OWNER].pop(".cb_force")
            sections["2026-12-05-npu-pool-setup"][".cb_force"] = digest
        with self.assertRaisesRegex(InheritanceError, r"prior_sections"):
            verify(replace(self.inputs, ordering=ordering))

    def test_alternate_shipping_metadata_is_rejected(self):
        for field in ("production_selected", "raw"):
            with self.subTest(field=field):
                production = deepcopy(self.inputs.production)
                if field == "production_selected":
                    production[field] = True
                else:
                    production[field]["CODE.bin"] = self.inputs.pair["build"]["code"]
                with self.assertRaisesRegex(InheritanceError, rf"W30 PRODUCTION\.{field}"):
                    verify(replace(self.inputs, production=production))

    def test_existing_repeat_cannot_report_another_image(self):
        pair = deepcopy(self.inputs.pair)
        pair["loader"]["rows"]["repeated"]["copied"] = self.inputs.production["raw"]["CODE.bin"]
        with self.assertRaisesRegex(InheritanceError, r"repeated\.copied"):
            verify(replace(self.inputs, pair=pair))


if __name__ == "__main__":
    unittest.main()
