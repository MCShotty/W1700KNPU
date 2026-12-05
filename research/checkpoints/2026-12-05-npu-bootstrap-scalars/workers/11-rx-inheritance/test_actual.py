"""Role 11 integration tests. Missing assigned files are errors, not skips."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import unittest

import actual
import inherit


class ActualTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = actual.check()
        cls.inputs, cls.ordering29, cls.pair29 = actual._load()
        cls.ranges = {
            owner: {name: (section["pc"], section["bytes"]) for name, section in sections.items()}
            for owner, sections in cls.report["inherited_islands"].items()
            if owner != inherit.W29_OWNER
        }

    def test_actual_images_repeat_and_complete_rx(self):
        self.assertEqual(json.loads(json.dumps(self.report, allow_nan=False)), self.report)
        self.assertEqual(self.report["image_sha256"], dict(
            child=actual.W30_SHA, parent=inherit.W29_SHA, selected=inherit.STOCK_RAW["CODE.bin"]))
        self.assertEqual(self.report["changed_child_bytes"], 225)
        self.assertEqual(self.report["repeat"], dict(
            recorded_code_sha256=actual.W30_SHA, separate_code_file_checked=True))
        rx = self.report["rx"]
        self.assertEqual({k: rx[k] for k in inherit.RX}, inherit.RX)
        self.assertEqual((rx["body_bytes"], rx["slice_bytes"], rx["hook_bytes"]), (16, 10, 4))
        self.assertEqual(rx["images_checked"], ["child", "parent", "selected"])
        self.assertEqual((rx["body_sha256"], rx["slice_sha256"]), (inherit.BODY_SHA, inherit.SLICE_SHA))
        for role in rx["images_checked"]:
            code = self.inputs.images[role].data
            for site, size, digest in (("entry", "body_bytes", "body_sha256"),
                                       ("first_fence", "slice_bytes", "slice_sha256"),
                                       ("hook", "hook_bytes", "hook_sha256")):
                with self.subTest(role=role, site=site):
                    off = rx[site] - inherit.BASE
                    self.assertEqual(sha256(code[off:off + rx[size]]).hexdigest(), rx[digest])

    def test_five_full_generation_layouts(self):
        islands = self.report["inherited_islands"]
        self.assertEqual(set(islands), set(inherit.EARLIER) | {inherit.W29_OWNER})
        self.assertEqual(len(islands), 5)
        self.assertEqual(sum(map(len, islands.values())), 24)
        self.assertEqual(islands[inherit.W29_OWNER], {
            name: dict(pc=pc, bytes=size, sha256=digest)
            for name, (pc, size, digest) in inherit.W29_SECTIONS.items()
        })
        for owner, sections in islands.items():
            if owner != inherit.W29_OWNER:
                self.assertEqual({name: sec["sha256"] for name, sec in sections.items()},
                                 inherit.EARLIER[owner])
            for name, section in sections.items():
                with self.subTest(owner=owner, section=name):
                    lo = section["pc"] - inherit.BASE
                    size = section["bytes"]
                    self.assertGreaterEqual(lo, 0)
                    self.assertEqual(lo % 2, 0)
                    self.assertGreater(size, 0)
                    self.assertLessEqual(lo + size, self.report["code_bytes"])
                    for role in ("parent", "child"):
                        payload = self.inputs.images[role].data[lo:lo + size]
                        self.assertEqual(sha256(payload).hexdigest(), section["sha256"])

    def test_truncated_earlier_extent_refused(self):
        ranges = deepcopy(self.ranges)
        section = ranges["2026-12-05-npu-pool-init"]
        pc, size = section[".pool_text"]
        self.assertGreater(size, 1)
        section[".pool_text"] = pc, size - 1
        with self.assertRaisesRegex(inherit.InheritanceError, r"\.pool_text: parent section hash mismatch"):
            inherit.verify(self.inputs, earlier_ranges=ranges)

    def test_rx_slice_does_not_substitute_for_full_body(self):
        ordering = deepcopy(self.inputs.ordering)
        ordering["body_bytes"] = ordering["slice_bytes"]
        with self.assertRaisesRegex(inherit.InheritanceError, r"W30 ORDERING\.body_bytes"):
            inherit.verify(replace(self.inputs, ordering=ordering), earlier_ranges=self.ranges)

    def test_loader_parent_is_shipping_not_w29(self):
        pair = deepcopy(self.inputs.pair)
        build = pair["build"]
        pair["loader"]["rows"]["parent"].update(
            code=build["parent_code"], copied=build["parent_code"], data=build["parent_data"],
            runtime_data=self.inputs.ordering["cohorts"]["parent"]["runtime_data"])
        with self.assertRaisesRegex(inherit.InheritanceError, r"W30 PAIR\.loader\.rows\.parent\.code"):
            actual._check_reports(replace(self.inputs, pair=pair), self.ordering29, self.pair29)

    def test_build_parent_raw_data_is_not_initialized_data(self):
        ordering = deepcopy(self.inputs.ordering)
        ordering["cohorts"]["parent"]["runtime_data"] = self.inputs.pair["build"]["parent_data"]
        with self.assertRaisesRegex(inherit.InheritanceError, r"W30 ORDERING\.cohorts\.parent\.runtime_data"):
            actual._check_reports(replace(self.inputs, ordering=ordering), self.ordering29, self.pair29)

    def test_production_proof(self):
        proof = self.report["production"]
        self.assertEqual((proof["components"], proof["linked_tests"]), (23, 25))
        self.assertIs(proof["production_selected"], False)
        self.assertIs(proof["physical"], False)
        self.assertEqual(proof["raw"], inherit.STOCK_RAW)
        self.assertEqual(proof["raw"]["CODE.bin"], self.report["shipping_code_sha256"])
        for key in ("components", "linked_tests"):
            with self.subTest(field=key):
                bad = dict(self.inputs.production, **{key: proof[key] - 1})
                with self.assertRaisesRegex(inherit.InheritanceError, rf"W30 PRODUCTION\.{key}"):
                    inherit.verify(replace(self.inputs, production=bad), earlier_ranges=self.ranges)


if __name__ == "__main__":
    unittest.main()
