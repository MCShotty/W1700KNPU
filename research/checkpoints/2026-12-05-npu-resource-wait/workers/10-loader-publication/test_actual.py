"""Exercise the mounted W31 evidence; negative controls alter only metadata or paths."""

import json
import os
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import actual


class ActualLoaderTests(unittest.TestCase):
    def test_real_capture(self):
        report = actual.check()
        self.assertEqual(json.loads(json.dumps(report, allow_nan=False)), report)
        self.assertEqual((report["cases"], report["binary_files"],
                          report["counter_files"], report["external_code_files"]), (8, 48, 8, 4))
        self.assertEqual((report["accepted"], report["refused"]), (3, 5))
        self.assertIs(report["physical"], False)
        self.assertIs(report["production_selected"], False)

        results, images = report["case_results"], report["image_digests"]
        accepted = {"candidate": "child", "previous": "parent", "repeated": "child"}
        refused = {"corrupt-data-payload", "mixed-code", "mixed-data",
                   "new-code-parent-data", "parent-code-new-data"}
        self.assertEqual(set(results), accepted.keys() | refused)
        self.assertEqual(set(images), {"parent", "child", "shipping"})
        for kind in ("code", "data"):
            self.assertEqual(len({image[kind] for image in images.values()}), 3)
        for case, role in accepted.items():
            with self.subTest(case=case):
                row = results[case]
                self.assertEqual(row["result"], 0)
                self.assertEqual(row["input_code_sha256"], images[role]["code"])
                self.assertEqual(row["copied_code_sha256"], images[role]["code"])
                self.assertIs(row["code_equals_input"], True)
                self.assertIs(row["code_unchanged"], False)
                self.assertIs(row["data_unchanged"], False)
                self.assertEqual(row["raw_data_sha256"], images[role]["data"])
                self.assertNotEqual(row["published_data_sha256"], row["raw_data_sha256"])
        for case in refused:
            with self.subTest(case=case):
                self.assertEqual(results[case]["result"], -22)
                self.assertIs(results[case]["code_unchanged"], True)
                self.assertIs(results[case]["data_unchanged"], True)

        self.assertEqual(len({row["run_id"] for row in results.values()}), 8)
        self.assertEqual(results["repeated"]["published_data_sha256"],
                         results["candidate"]["published_data_sha256"])
        self.assertIs(report["repeat_equal"], True)
        self.assertEqual(report["repeat_code_sha256"], results["repeated"]["copied_code_sha256"])
        fingerprints = report["counter_fingerprints"]
        self.assertEqual(set(fingerprints["W31"]), set(results))
        self.assertEqual(fingerprints["W31"], fingerprints["W30"])

    def test_repeated_run_mislabeled_as_candidate(self):
        here = Path(os.environ["W31_HERE"])
        obs = json.loads((here / "LOADER_OBS.json").read_bytes())
        cases = obs["cases"]
        # Leave the bytes, counters, ordinal and uniqueness intact. The wrong
        # case label must be caught even though candidate and repeat agree.
        cases["repeated"]["run_id"] = "w31-loader-08-candidate"
        self.assertEqual(len({row["run_id"] for row in cases.values()}), 8)
        with TemporaryDirectory() as root:
            shadow = Path(root)
            for filename in ("PAIR.json", "LOADER.json"):
                copyfile(here / filename, shadow / filename)
            (shadow / "LOADER_OBS.json").write_text(json.dumps(obs), encoding="utf-8")
            with patch.dict(os.environ, {"W31_HERE": root}):
                with self.assertRaisesRegex(actual.EvidenceError,
                                            r"W31 LOADER_OBS\.json\.cases\.repeated\.run_id: mismatch"):
                    actual.check()

    def test_separate_repeat_code_is_required_and_bound(self):
        with TemporaryDirectory() as root:
            missing = str(Path(root) / "not-present.bin")
            for path, message in ((missing, "required regular file missing"),
                                  (os.environ["W31_PARENT_CODE"], "wrong repeat CODE")):
                with self.subTest(control=message), patch.dict(os.environ, {"W31_REPEAT_CODE": path}):
                    with self.assertRaisesRegex(actual.EvidenceError, f"W31_REPEAT_CODE: {message}"):
                        actual.check()


if __name__ == "__main__":
    unittest.main()
